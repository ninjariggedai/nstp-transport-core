//! Server-assigned session handshake state machine.
//!
//! This module assumes a protected QUIC/TLS channel. The client must validate
//! the server certificate. Identity-aware acceptance binds a caller-resolved
//! application principal to each session; certificate verification and
//! principal policy remain at the transport/application boundary. This module
//! provides bounded session credentials and fixed-size wire messages.

use getrandom::getrandom;
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::session::{
    ParticipantId, SessionError, SessionId, SessionRegistry, SessionToken,
    ANONYMOUS_PARTICIPANT_ID_START,
};
use crate::Frame;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    RandomGenerationFailed,
    ParticipantIdExhausted,
    ReservedParticipantId,
    ParticipantRevoked,
    SessionIdExhausted,
    InvalidMessage,
    Session(SessionError),
}

impl From<SessionError> for HandshakeError {
    fn from(value: SessionError) -> Self {
        Self::Session(value)
    }
}

/// Client's fresh nonce. Generate a new value for every handshake attempt.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientHello {
    nonce: [u8; 32],
}

impl ClientHello {
    pub fn new() -> Result<Self, HandshakeError> {
        let mut nonce = [0u8; 32];
        getrandom(&mut nonce).map_err(|_| HandshakeError::RandomGenerationFailed)?;
        Ok(Self { nonce })
    }

    #[cfg(test)]
    fn from_nonce(nonce: [u8; 32]) -> Self {
        Self { nonce }
    }

    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    /// Encode the fixed-size client hello wire message (`NSH1` + 32-byte nonce).
    pub fn encode(&self) -> [u8; 36] {
        let mut message = [0u8; 36];
        message[..4].copy_from_slice(b"NSH1");
        message[4..].copy_from_slice(&self.nonce);
        message
    }

    /// Decode a client hello, rejecting any non-canonical length or magic.
    pub fn decode(message: &[u8]) -> Result<Self, HandshakeError> {
        if message.len() != 36 || &message[..4] != b"NSH1" {
            return Err(HandshakeError::InvalidMessage);
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&message[4..]);
        Ok(Self { nonce })
    }
}

impl std::fmt::Debug for ClientHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientHello([NONCE REDACTED])")
    }
}

/// Server-issued identity and bearer credential for one authenticated connection.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerWelcome {
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    participant_id: ParticipantId,
    session_id: SessionId,
    token: SessionToken,
}

impl ServerWelcome {
    pub fn participant_id(&self) -> ParticipantId {
        self.participant_id
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Confirm the response belongs to the outstanding client hello.
    pub fn matches_hello(&self, hello: &ClientHello) -> bool {
        bool::from(self.client_nonce.ct_eq(&hello.nonce))
    }

    pub fn server_nonce(&self) -> &[u8; 32] {
        &self.server_nonce
    }

    /// Clone the bearer credential for delivery over the already-authenticated
    /// encrypted control stream. Never log or expose it in diagnostics.
    pub fn session_token(&self) -> SessionToken {
        self.token.clone()
    }

    /// Encode the fixed-size server welcome. The token must travel only over
    /// the same authenticated, encrypted control stream as the client hello.
    pub fn encode(&self) -> Zeroizing<[u8; 124]> {
        let mut message = Zeroizing::new([0u8; 124]);
        message[..4].copy_from_slice(b"NSW1");
        message[4..36].copy_from_slice(&self.client_nonce);
        message[36..68].copy_from_slice(&self.server_nonce);
        message[68..76].copy_from_slice(&self.participant_id.0.to_be_bytes());
        message[76..92].copy_from_slice(&self.session_id.0.to_be_bytes());
        message[92..124].copy_from_slice(self.token.as_bytes());
        message
    }

    /// Decode a fixed-size server welcome. Call `matches_hello` before use.
    pub fn decode(message: &[u8]) -> Result<Self, HandshakeError> {
        if message.len() != 124 || &message[..4] != b"NSW1" {
            return Err(HandshakeError::InvalidMessage);
        }
        let mut client_nonce = [0u8; 32];
        let mut server_nonce = [0u8; 32];
        let mut token = [0u8; 32];
        client_nonce.copy_from_slice(&message[4..36]);
        server_nonce.copy_from_slice(&message[36..68]);
        let participant_id = ParticipantId(u64::from_be_bytes(
            message[68..76]
                .try_into()
                .map_err(|_| HandshakeError::InvalidMessage)?,
        ));
        let session_id = SessionId(u128::from_be_bytes(
            message[76..92]
                .try_into()
                .map_err(|_| HandshakeError::InvalidMessage)?,
        ));
        token.copy_from_slice(&message[92..124]);
        Ok(Self {
            client_nonce,
            server_nonce,
            participant_id,
            session_id,
            token: SessionToken::from_bytes(token),
        })
    }
}

impl Drop for ServerWelcome {
    fn drop(&mut self) {
        self.client_nonce.zeroize();
        self.server_nonce.zeroize();
    }
}

impl std::fmt::Debug for ServerWelcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerWelcome")
            .field("participant_id", &self.participant_id)
            .field("session_id", &self.session_id)
            .field("token", &"[REDACTED]")
            .field("nonces", &"[REDACTED]")
            .finish()
    }
}

/// Credentials and server-assigned identity resulting from one completed handshake.
/// Keep this value paired with the QUIC connection on which it was negotiated.
pub struct AuthenticatedSession {
    participant_id: ParticipantId,
    session_id: SessionId,
    token: SessionToken,
}

impl AuthenticatedSession {
    pub fn participant_id(&self) -> ParticipantId {
        self.participant_id
    }
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
    pub(crate) fn from_welcome(welcome: &ServerWelcome) -> Self {
        Self {
            participant_id: welcome.participant_id,
            session_id: welcome.session_id,
            token: welcome.session_token(),
        }
    }
}

impl std::fmt::Debug for AuthenticatedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedSession")
            .field("participant_id", &self.participant_id)
            .field("session_id", &self.session_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Maximum number of distinct principal revocation tombstones retained in memory.
const MAX_REVOKED_PARTICIPANTS: usize = 4096;

/// Allocates participant/session identities and stores the corresponding token.
pub struct HandshakeServer {
    registry: SessionRegistry,
    next_participant_id: u64,
    next_session_id: u128,
    revoked_participants: HashSet<ParticipantId>,
    deny_all_identity_principals: bool,
}

impl HandshakeServer {
    pub fn new(idle_timeout_ticks: u64, max_sessions: usize) -> Self {
        Self {
            registry: SessionRegistry::with_capacity(idle_timeout_ticks, max_sessions),
            next_participant_id: ANONYMOUS_PARTICIPANT_ID_START,
            next_session_id: 1,
            revoked_participants: HashSet::new(),
            deny_all_identity_principals: false,
        }
    }

    /// Accept a hello received over a protected QUIC/TLS channel. This does
    /// not authenticate the client's identity; the caller must apply its own
    /// identity and authorization policy before granting privileges. The
    /// returned credential must remain on this same encrypted connection.
    pub fn accept(
        &mut self,
        hello: &ClientHello,
        now: u64,
    ) -> Result<ServerWelcome, HandshakeError> {
        let participant_id = ParticipantId(self.next_participant_id);
        let next_participant_id = self
            .next_participant_id
            .checked_add(1)
            .ok_or(HandshakeError::ParticipantIdExhausted)?;
        let welcome = self.allocate_for_participant(hello, now, participant_id)?;
        self.next_participant_id = next_participant_id;
        Ok(welcome)
    }

    /// Allocate a session for an application principal resolved from a verified
    /// transport identity. The caller must only pass a principal after its
    /// certificate/credential policy has succeeded.
    pub fn accept_for_participant(
        &mut self,
        hello: &ClientHello,
        now: u64,
        participant_id: ParticipantId,
    ) -> Result<ServerWelcome, HandshakeError> {
        if participant_id.is_anonymous() {
            return Err(HandshakeError::ReservedParticipantId);
        }
        // This check and session insertion run under the same HandshakeServer
        // mutex as revoke_participant, so allocation and revocation are ordered.
        if self.deny_all_identity_principals || self.revoked_participants.contains(&participant_id)
        {
            return Err(HandshakeError::ParticipantRevoked);
        }
        self.allocate_for_participant(hello, now, participant_id)
    }

    fn allocate_for_participant(
        &mut self,
        hello: &ClientHello,
        now: u64,
        participant_id: ParticipantId,
    ) -> Result<ServerWelcome, HandshakeError> {
        let session_id = SessionId(self.next_session_id);
        let next_session_id = self
            .next_session_id
            .checked_add(1)
            .ok_or(HandshakeError::SessionIdExhausted)?;

        let token = SessionToken::generate()?;
        let mut server_nonce = [0u8; 32];
        getrandom(&mut server_nonce).map_err(|_| HandshakeError::RandomGenerationFailed)?;

        self.registry
            .insert(session_id, participant_id, token.clone(), now)?;
        self.next_session_id = next_session_id;

        Ok(ServerWelcome {
            client_nonce: *hello.nonce(),
            server_nonce,
            participant_id,
            session_id,
            token,
        })
    }

    /// Authorize a frame against the credentials created for this authenticated connection.
    pub fn authorize_frame(
        &mut self,
        session: &AuthenticatedSession,
        frame: &Frame,
        now: u64,
    ) -> Result<(), SessionError> {
        self.registry.authorize_frame(
            session.session_id,
            session.participant_id,
            session.token.as_bytes(),
            frame.sequence,
            now,
        )
    }

    /// Permanently deny future session allocations for this principal and
    /// immediately invalidate its existing sessions. Allocation checks and this
    /// update are serialized by the enclosing HandshakeServer lock.
    ///
    /// The tombstone set is bounded. If it fills, identity-bound allocations
    /// fail closed globally rather than allowing a revoked principal back in.
    /// Anonymous sessions remain unaffected.
    pub fn revoke_participant(&mut self, participant: ParticipantId) -> usize {
        if !self.revoked_participants.contains(&participant) {
            if self.revoked_participants.len() < MAX_REVOKED_PARTICIPANTS {
                self.revoked_participants.insert(participant);
            } else {
                self.deny_all_identity_principals = true;
            }
        }
        self.registry.revoke_participant(participant)
    }

    pub fn registry(&self) -> &SessionRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut SessionRegistry {
        &mut self.registry
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientHello, HandshakeError, HandshakeServer, ServerWelcome};
    use crate::session::{ParticipantId, SessionError, ANONYMOUS_PARTICIPANT_ID_START};

    #[test]
    fn handshake_assigns_unique_server_identity_and_token() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 4);
        let welcome = server.accept(&hello, 10).expect("server welcome");

        assert!(welcome.matches_hello(&hello));
        assert_eq!(
            welcome.participant_id(),
            ParticipantId(ANONYMOUS_PARTICIPANT_ID_START)
        );
        assert_eq!(server.registry().len(), 1);

        let token = welcome.session_token();
        assert_eq!(
            server.registry_mut().authorize_frame(
                welcome.session_id(),
                welcome.participant_id(),
                token.as_bytes(),
                0,
                11,
            ),
            Ok(())
        );
        assert!(format!("{welcome:?}").contains("[REDACTED]"));
        assert!(!format!("{welcome:?}").contains("SessionToken("));
    }

    #[test]
    fn handshake_capacity_failure_does_not_consume_identity() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 1);
        let first = server.accept(&hello, 0).expect("first welcome");
        assert!(server.accept(&hello, 1).is_err());
        assert_eq!(server.registry().len(), 1);
        assert_eq!(
            first.participant_id(),
            ParticipantId(ANONYMOUS_PARTICIPANT_ID_START)
        );
    }

    #[test]
    fn welcome_rejects_a_different_client_nonce() {
        let hello = ClientHello::from_nonce([1; 32]);
        let other = ClientHello::from_nonce([2; 32]);
        let mut server = HandshakeServer::new(60, 1);
        let welcome = server.accept(&hello, 0).expect("welcome");
        assert!(welcome.matches_hello(&hello));
        assert!(!welcome.matches_hello(&other));
    }

    #[test]
    fn handshake_wire_messages_round_trip_and_reject_malformed_input() {
        let hello = ClientHello::from_nonce([3; 32]);
        let decoded_hello = ClientHello::decode(&hello.encode()).unwrap();
        assert_eq!(decoded_hello, hello);
        assert_eq!(
            ClientHello::decode(b"bad"),
            Err(HandshakeError::InvalidMessage)
        );

        let mut server = HandshakeServer::new(60, 2);
        let welcome = server.accept(&hello, 1).unwrap();
        let encoded = welcome.encode();
        let decoded = ServerWelcome::decode(&encoded[..]).unwrap();
        assert!(decoded.matches_hello(&hello));
        assert_eq!(decoded.participant_id(), welcome.participant_id());
        assert_eq!(decoded.session_id(), welcome.session_id());
        assert_eq!(
            decoded.session_token().as_bytes(),
            welcome.session_token().as_bytes()
        );
        assert_eq!(
            ServerWelcome::decode(&encoded[..123]),
            Err(HandshakeError::InvalidMessage)
        );
    }

    #[test]
    fn identity_bound_handshakes_keep_stable_principal_without_consuming_anonymous_ids() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 4);
        let principal = ParticipantId(9001);
        let first = server.accept_for_participant(&hello, 1, principal).unwrap();
        let second = server.accept_for_participant(&hello, 2, principal).unwrap();
        assert_eq!(first.participant_id(), principal);
        assert_eq!(second.participant_id(), principal);
        assert_ne!(first.session_id(), second.session_id());

        let anonymous = server.accept(&hello, 3).unwrap();
        assert_eq!(
            anonymous.participant_id(),
            ParticipantId(ANONYMOUS_PARTICIPANT_ID_START)
        );
    }

    #[test]
    fn anonymous_and_certificate_principal_ids_use_disjoint_namespaces() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 4);
        let anonymous = server.accept(&hello, 0).expect("anonymous welcome");
        let mapped = server
            .accept_for_participant(&hello, 1, ParticipantId(1))
            .expect("mapped principal welcome");

        assert_eq!(
            anonymous.participant_id(),
            ParticipantId(ANONYMOUS_PARTICIPANT_ID_START)
        );
        assert_eq!(mapped.participant_id(), ParticipantId(1));
        assert_ne!(anonymous.participant_id(), mapped.participant_id());
        assert_eq!(
            server
                .accept_for_participant(&hello, 2, ParticipantId(ANONYMOUS_PARTICIPANT_ID_START))
                .unwrap_err(),
            HandshakeError::ReservedParticipantId
        );
    }

    #[test]
    fn revoked_principal_cannot_receive_a_session_after_waiting_handshake_resumes() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 4);
        let principal = ParticipantId(77);

        // A handshake has already resolved this principal and is waiting for
        // its ClientHello. Revocation wins the server-state lock first.
        server.revoke_participant(principal);

        assert_eq!(
            server
                .accept_for_participant(&hello, 10, principal)
                .unwrap_err(),
            HandshakeError::ParticipantRevoked
        );
        assert_eq!(server.registry().len(), 0);
    }

    #[test]
    fn revocation_tombstones_are_bounded_and_fail_closed_on_overflow() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 4);
        for id in 0..=4096 {
            server.revoke_participant(ParticipantId(id));
        }

        assert_eq!(
            server
                .accept_for_participant(&hello, 1, ParticipantId(9000))
                .unwrap_err(),
            HandshakeError::ParticipantRevoked
        );
        // Anonymous allocation remains independent of certificate principals.
        assert!(server.accept(&hello, 2).is_ok());
    }

    #[test]
    fn capacity_errors_are_reported_as_registry_errors() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 1);
        server.accept(&hello, 0).expect("first welcome");
        assert_eq!(
            server.accept(&hello, 1).unwrap_err(),
            HandshakeError::Session(SessionError::CapacityReached)
        );
    }
}
