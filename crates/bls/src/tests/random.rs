// Values for tests.

use crate::fp::Fp;
use crate::fp2::Fp2;
use crate::fp6::Fp6;
use crate::fp12::Fp12;
use crate::fr::Fr;
use hashes::sha256;

/// Hashes of a counter.
pub struct Random {
    state: [u8; 32],
}

impl Random {
    pub fn new(seed: u8) -> Random {
        Random {
            state: sha256(&[seed]),
        }
    }

    pub fn bytes(&mut self) -> [u8; 32] {
        self.state = sha256(&self.state);
        self.state
    }

    pub fn fr(&mut self) -> Fr {
        Fr::from_hash(&self.bytes())
    }

    pub fn fp(&mut self) -> Fp {
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&self.bytes());
        wide[32..].copy_from_slice(&self.bytes());
        Fp::from_wide_bytes(&wide)
    }

    pub fn fp2(&mut self) -> Fp2 {
        Fp2 {
            c0: self.fp(),
            c1: self.fp(),
        }
    }

    pub fn fp6(&mut self) -> Fp6 {
        Fp6 {
            c0: self.fp2(),
            c1: self.fp2(),
            c2: self.fp2(),
        }
    }

    pub fn fp12(&mut self) -> Fp12 {
        Fp12 {
            c0: self.fp6(),
            c1: self.fp6(),
        }
    }
}
