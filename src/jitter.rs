use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JitterError {
    Duplicate(u64),
    TooOld(u64),
    Full,
}

pub struct JitterBuffer<T> {
    next_sequence: u64,
    capacity: usize,
    pending: BTreeMap<u64, T>,
}

impl<T> JitterBuffer<T> {
    pub fn new(first_sequence: u64, capacity: usize) -> Self {
        Self {
            next_sequence: first_sequence,
            capacity: capacity.max(1),
            pending: BTreeMap::new(),
        }
    }

    pub fn push(&mut self, sequence: u64, item: T) -> Result<(), JitterError> {
        if sequence < self.next_sequence {
            return Err(JitterError::TooOld(sequence));
        }
        if self.pending.contains_key(&sequence) {
            return Err(JitterError::Duplicate(sequence));
        }
        if self.pending.len() >= self.capacity {
            return Err(JitterError::Full);
        }
        self.pending.insert(sequence, item);
        Ok(())
    }

    pub fn pop_next(&mut self) -> Option<T> {
        let item = self.pending.remove(&self.next_sequence)?;
        self.next_sequence = self.next_sequence.saturating_add(1);
        Some(item)
    }

    pub fn advance_missing(&mut self) {
        self.next_sequence = self.next_sequence.saturating_add(1);
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }
}
