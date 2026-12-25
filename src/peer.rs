//! In-memory two-peer harness for exercising NSTP framing and sequencing.
//! This is a deterministic test adapter, not a network transport.

use crate::{Frame, FrameCodec, FrameError, JitterBuffer, JitterError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerError {
    Frame(FrameError),
    Reorder(JitterError),
}

impl From<FrameError> for PeerError {
    fn from(value: FrameError) -> Self { Self::Frame(value) }
}
impl From<JitterError> for PeerError {
    fn from(value: JitterError) -> Self { Self::Reorder(value) }
}

/// One side of a simulated full-duplex connection.
pub struct PeerEndpoint {
    next_outbound: u64,
    inbound: JitterBuffer<Frame>,
}

impl PeerEndpoint {
    pub fn new(first_inbound_sequence: u64, reorder_capacity: usize) -> Self {
        Self {
            next_outbound: 0,
            inbound: JitterBuffer::new(first_inbound_sequence, reorder_capacity),
        }
    }

    /// Encode a payload as a sequenced NSTP frame.
    pub fn send(&mut self, timestamp_micros: u64, payload: Vec<u8>) -> Result<Vec<u8>, FrameError> {
        let frame = Frame {
            flags: 0,
            sequence: self.next_outbound,
            timestamp_micros,
            payload,
        };
        let encoded = FrameCodec::encode(&frame)?;
        self.next_outbound = self.next_outbound.saturating_add(1);
        Ok(encoded)
    }

    /// Accept a wire frame. Delivery remains ordered until a gap is skipped.
    pub fn receive(&mut self, wire: &[u8]) -> Result<(), PeerError> {
        let frame = FrameCodec::decode(wire)?;
        self.inbound.push(frame.sequence, frame)?;
        Ok(())
    }

    pub fn pop_received(&mut self) -> Option<Frame> { self.inbound.pop_next() }

    /// Explicitly abandon one missing sequence after the caller's playout deadline.
    pub fn skip_missing(&mut self) { self.inbound.advance_missing(); }

    pub fn pending_received(&self) -> usize { self.inbound.pending_len() }
}

/// Two endpoints wired together in memory for deterministic integration tests.
pub struct TwoPeerHarness {
    pub alice: PeerEndpoint,
    pub bob: PeerEndpoint,
}

impl TwoPeerHarness {
    pub fn new(reorder_capacity: usize) -> Self {
        Self {
            alice: PeerEndpoint::new(0, reorder_capacity),
            bob: PeerEndpoint::new(0, reorder_capacity),
        }
    }

    pub fn alice_send(&mut self, timestamp_micros: u64, payload: Vec<u8>) -> Result<(), PeerError> {
        let wire = self.alice.send(timestamp_micros, payload)?;
        self.bob.receive(&wire)
    }

    pub fn bob_send(&mut self, timestamp_micros: u64, payload: Vec<u8>) -> Result<(), PeerError> {
        let wire = self.bob.send(timestamp_micros, payload)?;
        self.alice.receive(&wire)
    }
}
