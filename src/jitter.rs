use std::collections::BTreeMap;
use crate::codec::{frame_flags, Frame};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JitterError { Duplicate(u64), TooOld(u64), Full }

pub struct JitterBuffer<T> { next_sequence: u64, capacity: usize, pending: BTreeMap<u64, T> }
impl<T> JitterBuffer<T> {
    pub fn new(first_sequence: u64, capacity: usize) -> Self { Self { next_sequence: first_sequence, capacity: capacity.max(1), pending: BTreeMap::new() } }
    pub fn push(&mut self, sequence: u64, item: T) -> Result<(), JitterError> {
        if sequence < self.next_sequence { return Err(JitterError::TooOld(sequence)); }
        if self.pending.contains_key(&sequence) { return Err(JitterError::Duplicate(sequence)); }
        // Reserve one recovery slot for the exact frame currently blocking delivery.\n        if sequence != self.next_sequence && self.pending.len() >= self.capacity { return Err(JitterError::Full); }
        self.pending.insert(sequence, item); Ok(())
    }
    pub fn pop_next(&mut self) -> Option<T> {
        let item = self.pending.remove(&self.next_sequence)?;
        self.next_sequence = self.next_sequence.saturating_add(1); Some(item)
    }
    /// Skip the awaited sequence only when it has not already arrived.\n    pub fn advance_missing(&mut self) {\n        if !self.pending.contains_key(&self.next_sequence) {\n            self.next_sequence = self.next_sequence.saturating_add(1);\n        }\n    }
    pub fn pending_len(&self) -> usize { self.pending.len() }
    pub fn next_sequence(&self) -> u64 { self.next_sequence }
}

/// Frame-aware wrapper exposing semantic metadata without changing strict in-order delivery.
pub struct SemanticJitterBuffer { inner: JitterBuffer<Frame> }
impl SemanticJitterBuffer {
    pub fn new(first_sequence: u64, capacity: usize) -> Self { Self { inner: JitterBuffer::new(first_sequence, capacity) } }
    pub fn push(&mut self, frame: Frame) -> Result<(), JitterError> { self.inner.push(frame.sequence, frame) }
    pub fn pop_next(&mut self) -> Option<Frame> { self.inner.pop_next() }
    /// Policy hook; currently strict in-order, with no priority-based gap skipping.
    pub fn pop_prefer_semantic(&mut self) -> Option<Frame> { self.inner.pop_next() }
    pub fn pending_len(&self) -> usize { self.inner.pending_len() }
    pub fn next_sequence(&self) -> u64 { self.inner.next_sequence() }
    pub fn next_is_semantic(&self) -> Option<bool> { self.inner.pending.get(&self.inner.next_sequence()).map(|f| frame_flags::is_semantic(f.flags)) }
}

#[cfg(test)]
mod semantic_tests {
    use super::{JitterError, SemanticJitterBuffer};
    use crate::codec::{frame_flags, Frame};
    fn frame(sequence: u64, flags: u8) -> Frame { Frame { flags, sequence, timestamp_micros: sequence, payload: vec![sequence as u8] } }
    #[test]
    fn metadata_does_not_change_ordering_or_bounds() {
        let mut buffer = SemanticJitterBuffer::new(4, 2);
        buffer.push(frame(5, frame_flags::SEMANTIC)).unwrap();
        assert_eq!(buffer.next_is_semantic(), None);
        assert!(buffer.pop_prefer_semantic().is_none());
        buffer.push(frame(4, 0)).unwrap();
        assert_eq!(buffer.next_is_semantic(), Some(false));
        assert_eq!(buffer.pop_prefer_semantic().unwrap().sequence, 4);
        assert_eq!(buffer.next_is_semantic(), Some(true));
        assert_eq!(buffer.pop_next().unwrap().sequence, 5);
        assert_eq!(buffer.push(frame(5, 0)), Err(JitterError::TooOld(5)));
    }
}