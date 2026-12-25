//! Server-assigned session handshake state machine.
//!
//! This module operates only after the caller has established a trusted QUIC/TLS
//! connection and authenticated the remote endpoint. It does not authenticate
//! certificates or serialize messages onto a network stream.

use getrandom::getrandom;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::session::{ParticipantId, SessionError, SessionId, SessionRegistry, SessionToken};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    RandomGenerationFailed,
    ParticipantIdExhausted,
    SessionIdExhausted,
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

    pub fn from_nonce(nonce: [u8; 32]) -> Self {
        Self { nonce }
    }

    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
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

/// Allocates participant/session identities and stores the corresponding token.
pub struct HandshakeServer {
    registry: SessionRegistry,
    next_participant_id: u64,
    next_session_id: u128,
}

impl HandshakeServer {
    pub fn new(idle_timeout_ticks: u64, max_sessions: usize) -> Self {
        Self {
            registry: SessionRegistry::with_capacity(idle_timeout_ticks, max_sessions),
            next_participant_id: 1,
            next_session_id: 1,
        }
    }

    /// Accept a hello from a peer whose QUIC/TLS identity has already been
    /// authenticated by the caller. The returned credential must be sent only
    /// over that same encrypted, authenticated connection.
    pub fn accept(
        &mut self,
        hello: &ClientHello,
        now: u64,
    ) -> Result<ServerWelcome, HandshakeError> {
        let participant_id = ParticipantId(self.next_participant_id);
        let session_id = SessionId(self.next_session_id);
        let next_participant_id = self
            .next_participant_id
            .checked_add(1)
            .ok_or(HandshakeError::ParticipantIdExhausted)?;
        let next_session_id = self
            .next_session_id
            .checked_add(1)
            .ok_or(HandshakeError::SessionIdExhausted)?;

        let token = SessionToken::generate()?;
        let mut server_nonce = [0u8; 32];
        getrandom(&mut server_nonce).map_err(|_| HandshakeError::RandomGenerationFailed)?;

        self.registry
            .insert(session_id, participant_id, token.clone(), now)?;

        self.next_participant_id = next_participant_id;
        self.next_session_id = next_session_id;

        Ok(ServerWelcome {
            client_nonce: *hello.nonce(),
            server_nonce,
            participant_id,
            session_id,
            token,
        })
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
    use super::{ClientHello, HandshakeError, HandshakeServer};
    use crate::session::{ParticipantId, SessionError};

    #[test]
    fn handshake_assigns_unique_server_identity_and_token() {
        let hello = ClientHello::new().expect("client nonce");
        let mut server = HandshakeServer::new(60, 4);
        let welcome = server.accept(&hello, 10).expect("server welcome");

        assert!(welcome.matches_hello(&hello));
        assert_eq!(welcome.participant_id(), ParticipantId(1));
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
        assert_eq!(first.participant_id(), ParticipantId(1));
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
