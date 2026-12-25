//! NSTP transport primitives.
//!
//! This crate provides bounded framing, reordering, and in-memory session
//! validation. It does not implement audio inference, cryptography, QUIC, TLS,
//! token issuance, or biological/physical actuation.

pub mod codec;
pub mod jitter;
pub mod peer;
pub mod session;
pub mod simulator;

pub use codec::{Frame, FrameCodec, FrameError, MAX_PAYLOAD_LEN};
pub use jitter::{JitterBuffer, JitterError};
pub use peer::{PeerEndpoint, PeerError, TwoPeerHarness};
pub use session::{ParticipantId, SessionError, SessionId, SessionRegistry, SessionToken};
pub use simulator::{Delivery, DropReason, EnqueueError, NetworkEmulator, NetworkProfile, NetworkSimulator, NetworkStats, ProfileError, Transmission};
