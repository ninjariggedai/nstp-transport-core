//! In-memory two-peer harness for exercising NSTP framing and sequencing.
//! This is a deterministic test adapter, not a network transport.

use crate::{Frame, FrameCodec, FrameError, JitterBuffer, JitterError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerError {
    Frame(FrameError),
    Reorder(JitterError),
    SequenceExhausted,
}

impl From<FrameError> for PeerError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl From<JitterError> for PeerError {
    fn from(value: JitterError) -> Self {
        Self::Reorder(value)
    }
}

/// One side of a simulated full-duplex connection.
pub struct PeerEndpoint {
    next_outbound: Option<u64>,
    inbound: JitterBuffer<Frame>,
}

impl PeerEndpoint {
    pub fn new(first_inbound_sequence: u64, reorder_capacity: usize) -> Self {
        Self {
            next_outbound: Some(0),
            inbound: JitterBuffer::new(first_inbound_sequence, reorder_capacity),
        }
    }

    /// Encode a payload as a sequenced NSTP frame.
    ///
    /// The final sequence value may be sent once; subsequent sends fail rather
    /// than reusing a sequence number and creating an ambiguous replay.
    pub fn send(&mut self, timestamp_micros: u64, payload: Vec<u8>) -> Result<Vec<u8>, PeerError> {
        let sequence = self.next_outbound.ok_or(PeerError::SequenceExhausted)?;
        let frame = Frame {
            flags: 0,
            sequence,
            timestamp_micros,
            payload,
        };
        let encoded = FrameCodec::encode(&frame)?;
        self.next_outbound = sequence.checked_add(1);
        Ok(encoded)
    }

    /// Accept a wire frame. Delivery remains ordered until a gap is skipped.
    pub fn receive(&mut self, wire: &[u8]) -> Result<(), PeerError> {
        let frame = FrameCodec::decode(wire)?;
        self.inbound.push(frame.sequence, frame)?;
        Ok(())
    }

    pub fn pop_received(&mut self) -> Option<Frame> {
        self.inbound.pop_next()
    }

    /// Explicitly abandon one missing sequence after the caller's playout deadline.
    pub fn skip_missing(&mut self) {
        self.inbound.advance_missing();
    }

    pub fn pending_received(&self) -> usize {
        self.inbound.pending_len()
    }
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

#[cfg(test)]
mod tests {
    use super::{PeerEndpoint, PeerError};

    #[test]
    fn sequence_exhaustion_never_reuses_the_last_sequence() {
        let mut peer = PeerEndpoint::new(0, 1);
        peer.next_outbound = Some(u64::MAX);

        let wire = peer.send(0, vec![1]).unwrap();
        let frame = crate::FrameCodec::decode(&wire).unwrap();
        assert_eq!(frame.sequence, u64::MAX);
        assert_eq!(peer.send(1, vec![2]), Err(PeerError::SequenceExhausted));
    }

    #[test]
    fn exhausted_endpoint_does_not_encode_or_emit_another_frame() {
        let mut peer = PeerEndpoint::new(0, 1);
        peer.next_outbound = None;
        assert_eq!(peer.send(0, vec![]), Err(PeerError::SequenceExhausted));
    }
}
