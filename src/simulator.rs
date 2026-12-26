//! Deterministic network impairment model for repeatable NSTP experiments.

use crate::codec::{frame_flags, FrameCodec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    RandomLoss,
    Blackout,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficClass {
    Semantic,
    Classical,
    Unclassified,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transmission {
    Dropped(DropReason),
    Scheduled { deliver_at: u64, payload: Vec<u8> },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    LossOutOfRange,
    JitterOutOfRange,
    InvalidBlackout,
}

/// Loss is expressed in permille (0..=1000), and time is in milliseconds.
#[derive(Debug, Clone)]
pub struct NetworkProfile {
    loss_per_mille: u16,
    max_jitter_ms: u32,
    blackout_ms: Option<(u64, u64)>,
}
impl NetworkProfile {
    pub fn new(
        loss_per_mille: u16,
        max_jitter_ms: u32,
        blackout_ms: Option<(u64, u64)>,
    ) -> Result<Self, ProfileError> {
        if loss_per_mille > 1000 {
            return Err(ProfileError::LossOutOfRange);
        }
        if max_jitter_ms > 60_000 {
            return Err(ProfileError::JitterOutOfRange);
        }
        if blackout_ms.is_some_and(|(start, end)| end < start) {
            return Err(ProfileError::InvalidBlackout);
        }
        Ok(Self {
            loss_per_mille,
            max_jitter_ms,
            blackout_ms,
        })
    }
    pub fn loss_per_mille(&self) -> u16 {
        self.loss_per_mille
    }
    pub fn max_jitter_ms(&self) -> u32 {
        self.max_jitter_ms
    }
}

/// Seeded xorshift is reproducible, but is not cryptographically secure.
pub struct NetworkSimulator {
    profile: NetworkProfile,
    state: u64,
}
impl NetworkSimulator {
    pub fn new(profile: NetworkProfile, seed: u64) -> Self {
        Self {
            profile,
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }
    fn next_random(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
    pub fn transmit(&mut self, now_ms: u64, payload: Vec<u8>) -> Transmission {
        if self
            .profile
            .blackout_ms
            .is_some_and(|(start, end)| (start..=end).contains(&now_ms))
        {
            return Transmission::Dropped(DropReason::Blackout);
        }
        if self.next_random() % 1000 < u64::from(self.profile.loss_per_mille) {
            return Transmission::Dropped(DropReason::RandomLoss);
        }
        let jitter = if self.profile.max_jitter_ms == 0 {
            0
        } else {
            self.next_random() % (u64::from(self.profile.max_jitter_ms) + 1)
        };
        Transmission::Scheduled {
            deliver_at: now_ms.saturating_add(jitter),
            payload,
        }
    }
}

/// Classify only valid NSTP frames. Arbitrary/malformed payloads remain unclassified.
fn classify(payload: &[u8]) -> TrafficClass {
    match FrameCodec::decode(payload) {
        Ok(frame) if frame_flags::is_semantic(frame.flags) => TrafficClass::Semantic,
        Ok(_) => TrafficClass::Classical,
        Err(_) => TrafficClass::Unclassified,
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub delivered_at: u64,
    pub payload: Vec<u8>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkStats {
    pub attempted: u64,
    pub scheduled: u64,
    pub dropped_random: u64,
    pub dropped_blackout: u64,
    pub rejected_queue_full: u64,
    pub delivered: u64,
    pub delivered_bytes: u64,
    pub semantic_attempted: u64,
    pub classical_attempted: u64,
    pub unclassified_attempted: u64,
    pub semantic_dropped: u64,
    pub classical_dropped: u64,
    pub unclassified_dropped: u64,
    pub semantic_delivered: u64,
    pub classical_delivered: u64,
    pub unclassified_delivered: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError {
    QueueFull,
}

/// Bounded end-to-end link model. Equal-time packets preserve submission order.
pub struct NetworkEmulator {
    simulator: NetworkSimulator,
    pending: Vec<(u64, u64, Vec<u8>, TrafficClass)>,
    capacity: usize,
    next_order: u64,
    stats: NetworkStats,
}
impl NetworkEmulator {
    pub fn new(simulator: NetworkSimulator, capacity: usize) -> Self {
        Self {
            simulator,
            pending: Vec::new(),
            capacity,
            next_order: 0,
            stats: NetworkStats::default(),
        }
    }
    pub fn send(&mut self, now_ms: u64, payload: Vec<u8>) -> Result<Transmission, EnqueueError> {
        if self.pending.len() >= self.capacity {
            self.stats.rejected_queue_full += 1;
            return Err(EnqueueError::QueueFull);
        }
        let class = classify(&payload);
        self.stats.attempted += 1;
        match class {
            TrafficClass::Semantic => self.stats.semantic_attempted += 1,
            TrafficClass::Classical => self.stats.classical_attempted += 1,
            TrafficClass::Unclassified => self.stats.unclassified_attempted += 1,
        }
        match self.simulator.transmit(now_ms, payload) {
            Transmission::Dropped(reason) => {
                match reason {
                    DropReason::RandomLoss => self.stats.dropped_random += 1,
                    DropReason::Blackout => self.stats.dropped_blackout += 1,
                }
                match class {
                    TrafficClass::Semantic => self.stats.semantic_dropped += 1,
                    TrafficClass::Classical => self.stats.classical_dropped += 1,
                    TrafficClass::Unclassified => self.stats.unclassified_dropped += 1,
                }
                Ok(Transmission::Dropped(reason))
            }
            Transmission::Scheduled {
                deliver_at,
                payload,
            } => {
                self.stats.scheduled += 1;
                self.pending
                    .push((deliver_at, self.next_order, payload.clone(), class));
                self.next_order = self.next_order.wrapping_add(1);
                Ok(Transmission::Scheduled {
                    deliver_at,
                    payload,
                })
            }
        }
    }
    pub fn poll_due(&mut self, now_ms: u64) -> Vec<Delivery> {
        self.pending.sort_by_key(|(at, order, _, _)| (*at, *order));
        let split = self.pending.partition_point(|(at, _, _, _)| *at <= now_ms);
        self.pending
            .drain(..split)
            .map(|(delivered_at, _, payload, class)| {
                self.stats.delivered += 1;
                self.stats.delivered_bytes += payload.len() as u64;
                match class {
                    TrafficClass::Semantic => self.stats.semantic_delivered += 1,
                    TrafficClass::Classical => self.stats.classical_delivered += 1,
                    TrafficClass::Unclassified => self.stats.unclassified_delivered += 1,
                }
                Delivery {
                    delivered_at,
                    payload,
                }
            })
            .collect()
    }
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
    pub fn stats(&self) -> NetworkStats {
        self.stats
    }
}

#[cfg(test)]
mod semantic_metrics_tests {
    use super::{NetworkEmulator, NetworkProfile, NetworkSimulator};
    use crate::{frame_flags, Frame, FrameCodec};
    fn encoded(flags: u8, sequence: u64) -> Vec<u8> {
        FrameCodec::encode(&Frame {
            flags,
            sequence,
            timestamp_micros: sequence,
            payload: vec![1, 2, 3],
        })
        .unwrap()
    }
    #[test]
    fn metrics_classify_semantic_and_classical_with_same_simulator() {
        let profile = NetworkProfile::new(0, 0, None).unwrap();
        let simulator = NetworkSimulator::new(profile, 123);
        let mut link = NetworkEmulator::new(simulator, 4);
        link.send(0, encoded(0, 1)).unwrap();
        link.send(0, encoded(frame_flags::SEMANTIC, 2)).unwrap();
        assert_eq!(link.stats().classical_attempted, 1);
        assert_eq!(link.stats().semantic_attempted, 1);
        assert_eq!(link.poll_due(0).len(), 2);
        let stats = link.stats();
        assert_eq!(stats.classical_delivered, 1);
        assert_eq!(stats.semantic_delivered, 1);
        assert_eq!(
            stats.delivered,
            stats.classical_delivered + stats.semantic_delivered + stats.unclassified_delivered
        );
    }
    #[test]
    fn invalid_frames_are_counted_as_unclassified_not_semantic() {
        let profile = NetworkProfile::new(0, 0, None).unwrap();
        let mut link = NetworkEmulator::new(NetworkSimulator::new(profile, 7), 2);
        link.send(0, b"not an NSTP frame".to_vec()).unwrap();
        assert_eq!(link.stats().unclassified_attempted, 1);
        link.poll_due(0);
        assert_eq!(link.stats().unclassified_delivered, 1);
    }
}
