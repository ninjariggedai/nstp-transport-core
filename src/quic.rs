//! QUIC adapter primitives for an already-authenticated Quinn connection.
//!
//! The caller is responsible for endpoint configuration and identity policy.
//! The client must validate the server certificate. The server must require and
//! validate client certificates (or another trusted credential) before treating
//! a peer as identified. The NSTP handshake itself does not authenticate client
//! identity; applications must map the verified TLS identity to a principal
//! before assigning privileges.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use quinn::{Connection, RecvStream, SendStream};
use zeroize::Zeroizing;

use crate::handshake::AuthenticatedSession;
use crate::{ClientHello, Frame, FrameCodec, FrameError, HandshakeError, HandshakeServer, ServerWelcome, SessionError, MAX_PAYLOAD_LEN};

/// Maximum encoded NSTP frame size (24-byte header plus maximum payload).
pub const MAX_ENCODED_FRAME_LEN: usize = 24 + MAX_PAYLOAD_LEN;
/// Maximum reliable control message accepted by this adapter.
pub const MAX_CONTROL_MESSAGE_LEN: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicTransportError {
    Transport(String),
    Io(String),
    Frame(FrameError),
    DatagramUnsupported,
    DatagramTooLarge { actual: usize, maximum: usize },
    ControlMessageTooLarge(usize),
    Handshake(String),
    Authorization(String),
    HandshakeTimeout,
    PeerIdentityUnavailable,
    UnsupportedPeerIdentity,
    PeerIdentityRejected,
}

impl From<FrameError> for QuicTransportError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

/// NSTP data-plane/control-plane operations over an established Quinn connection.
#[derive(Clone)]
pub struct QuicPeer {
    connection: Connection,
}

impl QuicPeer {
    /// Wrap an established connection. Authentication policy belongs to the
    /// endpoint setup and must be completed before calling this constructor.
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Return the TLS-authenticated peer certificate chain as DER bytes.
    ///
    /// This is available only when the configured TLS policy authenticated the
    /// peer (for example, when the server requires and validates client mTLS).
    /// Certificate presence is not application authorization; callers must map
    /// the verified leaf certificate to an allowed principal.
    pub fn peer_certificate_chain(&self) -> Result<Vec<Vec<u8>>, QuicTransportError> {
        let identity = self.connection.peer_identity()
            .ok_or(QuicTransportError::PeerIdentityUnavailable)?;
        let certificates = identity.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .map_err(|_| QuicTransportError::UnsupportedPeerIdentity)?;
        if certificates.is_empty() {
            return Err(QuicTransportError::PeerIdentityUnavailable);
        }
        Ok(certificates.iter().map(|certificate| certificate.as_ref().to_vec()).collect())
    }

    /// Open a bidirectional reliable stream for length-delimited control messages.
    pub async fn open_control_stream(&self) -> Result<ControlStream, QuicTransportError> {
        let (send, receive) = self.connection.open_bi().await
            .map_err(|error| QuicTransportError::Transport(error.to_string()))?;
        Ok(ControlStream { send, receive })
    }

    /// Accept the peer's reliable control stream.
    pub async fn accept_control_stream(&self) -> Result<ControlStream, QuicTransportError> {
        let (send, receive) = self.connection.accept_bi().await
            .map_err(|error| QuicTransportError::Transport(error.to_string()))?;
        Ok(ControlStream { send, receive })
    }

    /// Send one encoded NSTP frame as a single unreliable QUIC datagram.
    /// Frames are never fragmented; callers should keep payloads small.
    pub fn send_frame(&self, frame: &Frame) -> Result<(), QuicTransportError> {
        let encoded = FrameCodec::encode(frame)?;
        let maximum = self.connection.max_datagram_size()
            .ok_or(QuicTransportError::DatagramUnsupported)?;
        if encoded.len() > maximum {
            return Err(QuicTransportError::DatagramTooLarge {
                actual: encoded.len(),
                maximum,
            });
        }
        self.connection.send_datagram(Bytes::from(encoded))
            .map_err(|error| QuicTransportError::Transport(error.to_string()))
    }

    /// Receive and decode one unreliable QUIC datagram.
    pub async fn receive_frame(&self) -> Result<Frame, QuicTransportError> {
        let datagram = self.connection.read_datagram().await
            .map_err(|error| QuicTransportError::Transport(error.to_string()))?;
        if datagram.len() > MAX_ENCODED_FRAME_LEN {
            return Err(QuicTransportError::DatagramTooLarge {
                actual: datagram.len(),
                maximum: MAX_ENCODED_FRAME_LEN,
            });
        }
        Ok(FrameCodec::decode(&datagram)?)
    }

    /// Complete the client side of the NSTP handshake on this connection.
    /// The caller must already have validated the server's TLS identity.
    /// Complete the client handshake within the supplied overall timeout.
    pub async fn client_handshake(&self, timeout: Duration) -> Result<AuthenticatedQuicPeer, QuicTransportError> {
        let result = tokio::time::timeout(timeout, async {
            let hello = ClientHello::new().map_err(handshake_error)?;
            let mut control = self.open_control_stream().await?;
            control.send_message(&hello.encode()).await?;
            let response = Zeroizing::new(control.receive_message().await?);
            let welcome = ServerWelcome::decode(response.as_slice()).map_err(handshake_error)?;
            if !welcome.matches_hello(&hello) {
                return Err(QuicTransportError::Handshake("server welcome did not match client nonce".to_owned()));
            }
            let session = AuthenticatedSession::from_welcome(&welcome);
            Ok(AuthenticatedQuicPeer { peer: self.clone(), session })
        }).await;
        match result {
            Ok(Ok(peer)) => Ok(peer),
            Ok(Err(error)) => Err(error),
            Err(_) => {
                self.close(0x100, b"NSTP handshake timeout");
                Err(QuicTransportError::HandshakeTimeout)
            }
        }
    }

    /// Complete the server handshake within one overall timeout.
    /// The clock is sampled after the hello arrives, immediately before allocation.
    /// This assigns an anonymous session; authenticate the client separately
    /// before calling if the session will receive identity-based privileges.
    pub async fn server_handshake<F>(
        &self,
        server: &Mutex<HandshakeServer>,
        timeout: Duration,
        clock: F,
    ) -> Result<AuthenticatedQuicPeer, QuicTransportError>
    where
        F: FnOnce() -> u64,
    {
        let mut allocated_session: Option<crate::SessionId> = None;
        let result = tokio::time::timeout(timeout, async {
            let mut control = self.accept_control_stream().await?;
            let request = control.receive_message().await?;
            let hello = ClientHello::decode(&request).map_err(handshake_error)?;
            let now = clock();
            let welcome = lock(server)?.accept(&hello, now).map_err(handshake_error)?;
            allocated_session = Some(welcome.session_id());
            let encoded_welcome = welcome.encode();
            control.send_message(&encoded_welcome[..]).await?;
            let session = AuthenticatedSession::from_welcome(&welcome);
            Ok(AuthenticatedQuicPeer { peer: self.clone(), session })
        }).await;
        let result = match result {
            Ok(result) => result,
            Err(_) => {
                self.close(0x100, b"NSTP handshake timeout");
                Err(QuicTransportError::HandshakeTimeout)
            }
        };
        if result.is_err() {
            if let Some(session_id) = allocated_session {
                if let Ok(mut state) = server.lock() {
                    let _ = state.registry_mut().revoke(session_id);
                }
            }
        }
        result
    }

    /// Complete an identity-bound handshake using the bounded certificate registry.
    ///
    /// Load this registry from trusted application configuration before accepting
    /// connections. Revocation applies to subsequent handshakes; the application
    /// must also close existing sessions when policy requires immediate invalidation.
    pub async fn server_handshake_with_registry<F>(
        &self,
        server: &Mutex<HandshakeServer>,
        timeout: Duration,
        clock: F,
        identities: &crate::CertificateIdentityRegistry,
    ) -> Result<AuthenticatedQuicPeer, QuicTransportError>
    where
        F: FnOnce() -> u64,
    {
        self.server_handshake_with_identity(server, timeout, clock, |leaf_der| {
            identities.resolve_der(leaf_der)
        }).await
    }

    /// Complete an identity-bound server handshake.
    ///
    /// TLS must already have verified the peer certificate. The resolver receives
    /// the verified leaf certificate DER and must map it to an application
    /// principal (for example by a SHA-256 fingerprint allowlist). Returning
    /// no principal rejects the peer before any NSTP session is allocated.
    pub async fn server_handshake_with_identity<F, R>(
        &self,
        server: &Mutex<HandshakeServer>,
        timeout: Duration,
        clock: F,
        resolve_principal: R,
    ) -> Result<AuthenticatedQuicPeer, QuicTransportError>
    where
        F: FnOnce() -> u64,
        R: FnOnce(&[u8]) -> Option<crate::ParticipantId>,
    {
        let chain = self.peer_certificate_chain()?;
        let leaf = chain.first().ok_or(QuicTransportError::PeerIdentityUnavailable)?;
        let principal = resolve_principal(leaf)
            .ok_or(QuicTransportError::PeerIdentityRejected)?;
        let mut allocated_session: Option<crate::SessionId> = None;
        let result = tokio::time::timeout(timeout, async {
            let mut control = self.accept_control_stream().await?;
            let request = control.receive_message().await?;
            let hello = ClientHello::decode(&request).map_err(handshake_error)?;
            let welcome = lock(server)?
                .accept_for_participant(&hello, clock(), principal)
                .map_err(handshake_error)?;
            allocated_session = Some(welcome.session_id());
            let encoded_welcome = welcome.encode();
            control.send_message(&encoded_welcome[..]).await?;
            let session = AuthenticatedSession::from_welcome(&welcome);
            Ok(AuthenticatedQuicPeer { peer: self.clone(), session })
        }).await;
        let result = match result {
            Ok(result) => result,
            Err(_) => {
                self.close(0x100, b"NSTP handshake timeout");
                Err(QuicTransportError::HandshakeTimeout)
            }
        };
        if result.is_err() {
            if let Some(session_id) = allocated_session {
                if let Ok(mut state) = server.lock() {
                    let _ = state.registry_mut().revoke(session_id);
                }
            }
        }
        result
    }

    /// Invalidate all sessions for a principal across this server's registry.
    /// The embedding application must additionally close that principal's active
    /// QUIC connections if immediate transport teardown is required.
    pub fn revoke_principal_sessions(
        server: &Mutex<HandshakeServer>,
        participant: crate::ParticipantId,
    ) -> Result<usize, QuicTransportError> {
        Ok(lock(server)?.revoke_participant(participant))
    }

    /// Close the underlying QUIC connection with an application code.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.connection.close(code.into(), reason);
    }
}

fn lock(server: &Mutex<HandshakeServer>) -> Result<MutexGuard<'_, HandshakeServer>, QuicTransportError> {
    server.lock()
        .map_err(|_| QuicTransportError::Authorization("session state lock poisoned".to_owned()))
}

fn handshake_error(error: HandshakeError) -> QuicTransportError {
    QuicTransportError::Handshake(format!("{error:?}"))
}

/// A QUIC peer paired with the session negotiated on that exact connection.
/// The session token is intentionally not exposed through this wrapper.
pub struct AuthenticatedQuicPeer {
    peer: QuicPeer,
    session: AuthenticatedSession,
}

impl AuthenticatedQuicPeer {
    pub fn participant_id(&self) -> crate::ParticipantId { self.session.participant_id() }
    pub fn session_id(&self) -> crate::SessionId { self.session.session_id() }
    pub fn send_frame(&self, frame: &Frame) -> Result<(), QuicTransportError> { self.peer.send_frame(frame) }
    /// Receive a datagram and authorize its sequence against this connection's session.
    pub async fn receive_authorized_frame<F>(&self, server: &Mutex<HandshakeServer>, clock: F) -> Result<Frame, QuicTransportError>
    where
        F: FnOnce() -> u64,
    {
        let frame = self.peer.receive_frame().await?;
        let now = clock();
        lock(server)?.authorize_frame(&self.session, &frame, now)
            .map_err(|error: SessionError| QuicTransportError::Authorization(format!("{error:?}")))?;
        Ok(frame)
    }
    pub fn close(&self, code: u32, reason: &[u8]) { self.peer.close(code, reason); }

    /// Revoke this session before closing its QUIC connection.
    pub fn close_and_revoke(&self, server: &Mutex<HandshakeServer>, code: u32, reason: &[u8]) -> Result<(), QuicTransportError> {
        lock(server)?.registry_mut().close(self.session_id())
            .map_err(|error| QuicTransportError::Authorization(format!("{error:?}")))?;
        self.peer.close(code, reason);
        Ok(())
    }
}

/// A reliable, ordered control channel. Each message is prefixed by a
/// big-endian u32 length and bounded before allocation.
pub struct ControlStream {
    send: SendStream,
    receive: RecvStream,
}

impl ControlStream {
    pub async fn send_message(&mut self, message: &[u8]) -> Result<(), QuicTransportError> {
        if message.len() > MAX_CONTROL_MESSAGE_LEN {
            return Err(QuicTransportError::ControlMessageTooLarge(message.len()));
        }
        let length = u32::try_from(message.len())
            .map_err(|_| QuicTransportError::ControlMessageTooLarge(message.len()))?;
        self.send.write_all(&length.to_be_bytes()).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        self.send.write_all(message).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        Ok(())
    }

    pub async fn receive_message(&mut self) -> Result<Vec<u8>, QuicTransportError> {
        let mut prefix = [0u8; 4];
        self.receive.read_exact(&mut prefix).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        let length = u32::from_be_bytes(prefix) as usize;
        if length > MAX_CONTROL_MESSAGE_LEN {
            return Err(QuicTransportError::ControlMessageTooLarge(length));
        }
        let mut message = vec![0u8; length];
        self.receive.read_exact(&mut message).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        Ok(message)
    }

    pub async fn finish(&mut self) -> Result<(), QuicTransportError> {
        self.send.finish()
            .map_err(|error| QuicTransportError::Transport(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_CONTROL_MESSAGE_LEN, MAX_ENCODED_FRAME_LEN};

    #[test]
    fn frame_bound_matches_codec_header_and_payload_limits() {
        assert_eq!(MAX_ENCODED_FRAME_LEN, 24 + 4096);
    }

    #[test]
    fn control_message_limit_is_bounded() {
        assert_eq!(MAX_CONTROL_MESSAGE_LEN, 16 * 1024);
    }
}
