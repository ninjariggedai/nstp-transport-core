//! Deterministic network impairment model for repeatable NSTP experiments.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason { RandomLoss, Blackout }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transmission {
    Dropped(DropReason),
    Scheduled { deliver_at: u64, payload: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError { LossOutOfRange, JitterOutOfRange, InvalidBlackout }

/// Loss is expressed in permille (0..=1000), and time is in milliseconds.
#[derive(Debug, Clone)]
pub struct NetworkProfile {
    loss_per_mille: u16,
    max_jitter_ms: u32,
    blackout_ms: Option<(u64, u64)>,
}

impl NetworkProfile {
    pub fn new(loss_per_mille: u16, max_jitter_ms: u32, blackout_ms: Option<(u64, u64)>) -> Result<Self, ProfileError> {
        if loss_per_mille > 1000 { return Err(ProfileError::LossOutOfRange); }
        if max_jitter_ms > 60_000 { return Err(ProfileError::JitterOutOfRange); }
        if blackout_ms.is_some_and(|(start, end)| end < start) { return Err(ProfileError::InvalidBlackout); }
        Ok(Self { loss_per_mille, max_jitter_ms, blackout_ms })
    }
    pub fn loss_per_mille(&self) -> u16 { self.loss_per_mille }
    pub fn max_jitter_ms(&self) -> u32 { self.max_jitter_ms }
}

/// Seeded xorshift is reproducible, but is not cryptographically secure.
pub struct NetworkSimulator { profile: NetworkProfile, state: u64 }

impl NetworkSimulator {
    pub fn new(profile: NetworkProfile, seed: u64) -> Self {
        Self { profile, state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed } }
    }
    fn next_random(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        self.state = x;
        x
    }
    /// Applies loss and delay to one packet.
    pub fn transmit(&mut self, now_ms: u64, payload: Vec<u8>) -> Transmission {
        if self.profile.blackout_ms.is_some_and(|(start, end)| (start..=end).contains(&now_ms)) {
            return Transmission::Dropped(DropReason::Blackout);
        }
        if self.next_random() % 1000 < u64::from(self.profile.loss_per_mille) {
            return Transmission::Dropped(DropReason::RandomLoss);
        }
        let jitter = if self.profile.max_jitter_ms == 0 { 0 } else {
            self.next_random() % (u64::from(self.profile.max_jitter_ms) + 1)
        };
        Transmission::Scheduled { deliver_at: now_ms.saturating_add(jitter), payload }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery { pub delivered_at: u64, pub payload: Vec<u8> }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkStats {
    pub attempted: u64,
    pub scheduled: u64,
    pub dropped_random: u64,
    pub dropped_blackout: u64,
    pub rejected_queue_full: u64,
    pub delivered: u64,
    pub delivered_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError { QueueFull }

/// Bounded end-to-end link model. Equal-time packets preserve submission order.
pub struct NetworkEmulator {
    simulator: NetworkSimulator,
    pending: Vec<(u64, u64, Vec<u8>)>,
    capacity: usize,
    next_order: u64,
    stats: NetworkStats,
}

impl NetworkEmulator {
    pub fn new(simulator: NetworkSimulator, capacity: usize) -> Self {
        Self { simulator, pending: Vec::new(), capacity, next_order: 0, stats: NetworkStats::default() }
    }

    pub fn send(&mut self, now_ms: u64, payload: Vec<u8>) -> Result<Transmission, EnqueueError> {
        if self.pending.len() >= self.capacity {
            self.stats.rejected_queue_full += 1;
            return Err(EnqueueError::QueueFull);
        }
        self.stats.attempted += 1;
        match self.simulator.transmit(now_ms, payload) {
            Transmission::Dropped(DropReason::RandomLoss) => {
                self.stats.dropped_random += 1;
                Ok(Transmission::Dropped(DropReason::RandomLoss))
            }
            Transmission::Dropped(DropReason::Blackout) => {
                self.stats.dropped_blackout += 1;
                Ok(Transmission::Dropped(DropReason::Blackout))
            }
            Transmission::Scheduled { deliver_at, payload } => {
                self.stats.scheduled += 1;
                self.pending.push((deliver_at, self.next_order, payload.clone()));
                self.next_order = self.next_order.wrapping_add(1);
                Ok(Transmission::Scheduled { deliver_at, payload })
            }
        }
    }

    /// Returns packets due at or before now_ms, ordered by delivery time.
    pub fn poll_due(&mut self, now_ms: u64) -> Vec<Delivery> {
        self.pending.sort_by_key(|(at, order, _)| (*at, *order));
        let split = self.pending.partition_point(|(at, _, _)| *at <= now_ms);
        self.pending.drain(..split).map(|(delivered_at, _, payload)| {
            self.stats.delivered += 1;
            self.stats.delivered_bytes += payload.len() as u64;
            Delivery { delivered_at, payload }
        }).collect()
    }

    pub fn pending_len(&self) -> usize { self.pending.len() }
    pub fn stats(&self) -> NetworkStats { self.stats }
}
