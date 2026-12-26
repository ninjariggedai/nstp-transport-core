//! NSTP transport primitives.
//!
//! This crate provides bounded framing, reordering, and in-memory session
//! validation and server-assigned handshake state. It does not implement audio
//! inference, cryptographic key exchange, QUIC/TLS endpoint setup, identity
//! verification, or biological/physical actuation.

pub mod codec;
pub mod handshake;
pub mod identity;
pub mod jitter;
pub mod peer;
pub mod quic;
pub mod session;
pub mod simulator;

pub use codec::{frame_flags, Frame, FrameCodec, FrameError, MAX_PAYLOAD_LEN};
pub use handshake::{
    AuthenticatedSession, ClientHello, HandshakeError, HandshakeServer, ServerWelcome,
};
pub use identity::{
    CertificateFingerprint, CertificateIdentityError, CertificateIdentityRegistry,
    MAX_CERTIFICATE_IDENTITIES,
};
pub use jitter::{JitterBuffer, JitterError, SemanticJitterBuffer};
pub use peer::{PeerEndpoint, PeerError, TwoPeerHarness};
pub use quic::{
    AuthenticatedQuicPeer, ControlStream, ManagedConnectionRegistry, QuicPeer, QuicTransportError,
    MAX_CONTROL_MESSAGE_LEN, MAX_ENCODED_FRAME_LEN, MAX_MANAGED_CONNECTIONS,
};
pub use session::{
    ParticipantId, SessionError, SessionId, SessionRegistry, SessionToken,
    ANONYMOUS_PARTICIPANT_ID_START, MAX_CERTIFICATE_PARTICIPANT_ID, MAX_SESSION_COUNT,
    REPLAY_WINDOW,
};
pub use simulator::{
    Delivery, DropReason, EnqueueError, NetworkEmulator, NetworkProfile, NetworkSimulator,
    NetworkStats, ProfileError, TrafficClass, Transmission,
};
