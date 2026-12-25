//! Deterministic network impairment model for repeatable NSTP experiments.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    RandomLoss,
    Blackout,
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
        Ok(Self { loss_per_mille, max_jitter_ms, blackout_ms })
    }

    pub fn loss_per_mille(&self) -> u16 {
        self.loss_per_mille
    }

    pub fn max_jitter_ms(&self) -> u32 {
        self.max_jitter_ms
    }
}

/// A seeded xorshift generator makes impairment scenarios reproducible.
/// It is deliberately not a cryptographic random number generator.
pub struct NetworkSimulator {
    profile: NetworkProfile,
    state: u64,
}

impl NetworkSimulator {
    pub fn new(profile: NetworkProfile, seed: u64) -> Self {
        Self { profile, state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed } }
    }

    fn next_random(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Applies loss and delay to one packet. Variable delay naturally creates
    /// reordering when callers submit packets at a fixed cadence.
    pub fn transmit(&mut self, now_ms: u64, payload: Vec<u8>) -> Transmission {
        if self.profile.blackout_ms.is_some_and(|(start, end)| {
            (start..=end).contains(&now_ms)
        }) {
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
