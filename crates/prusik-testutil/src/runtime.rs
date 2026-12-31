use std::sync::atomic::{AtomicU64, Ordering};

use prusik_ports::{Clock, Entropy, PortError};

/// Deterministic controllable [`Clock`] for tests.
#[derive(Debug)]
pub struct ManualClock {
    micros: AtomicU64,
}

impl ManualClock {
    pub fn new(start_micros: u64) -> Self {
        Self {
            micros: AtomicU64::new(start_micros),
        }
    }

    pub fn now_unix_micros(&self) -> u64 {
        self.micros.load(Ordering::SeqCst)
    }

    pub fn now_unix_secs(&self) -> i64 {
        (self.now_unix_micros() / 1_000_000) as i64
    }

    pub fn advance_secs(&self, secs: u64) {
        self.micros
            .fetch_add(secs.saturating_mul(1_000_000), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_micros(&self) -> u64 {
        Self::now_unix_micros(self)
    }
}

const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

const fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Deterministic PRNG implementing [`Entropy`] for reproducible tests.
#[derive(Debug)]
pub struct SeededEntropy {
    state: AtomicU64,
}

impl SeededEntropy {
    pub fn new(seed: u64) -> Self {
        Self {
            state: AtomicU64::new(seed),
        }
    }

    fn next_u64(&self) -> u64 {
        let z = self
            .state
            .fetch_add(GOLDEN_GAMMA, Ordering::SeqCst)
            .wrapping_add(GOLDEN_GAMMA);
        splitmix64(z)
    }
}

impl Entropy for SeededEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}
