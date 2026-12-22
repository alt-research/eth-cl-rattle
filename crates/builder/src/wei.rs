// Amounts of wei, which take 256 bits. Bids have them little-endian, as SSZ does, and the
// Engine API's answers with the highest byte first.

/// Four parts of 64 bits, the lowest first.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Wei {
    pub parts: [u64; 4],
}

impl Wei {
    pub fn from_le(bytes: &[u8; 32]) -> Wei {
        let mut parts = [0u64; 4];
        for (i, part) in parts.iter_mut().enumerate() {
            let mut value = 0u64;
            for j in 0..8usize {
                let place = i.saturating_mul(8).saturating_add(7usize.saturating_sub(j));
                let byte = bytes.get(place).copied().unwrap_or(0);
                value = value.wrapping_shl(8) | byte as u64;
            }
            *part = value;
        }
        Wei { parts }
    }

    pub fn from_be(bytes: &[u8; 32]) -> Wei {
        let mut reversed = *bytes;
        reversed.reverse();
        Wei::from_le(&reversed)
    }

    pub fn from_gwei(gwei: u64) -> Wei {
        let product = (gwei as u128).wrapping_mul(1_000_000_000);
        Wei {
            parts: [product as u64, (product >> 64) as u64, 0, 0],
        }
    }

    pub fn to_le(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (i, part) in self.parts.iter().enumerate() {
            let at = i.saturating_mul(8);
            if let Some(place) = bytes.get_mut(at..at.saturating_add(8)) {
                place.copy_from_slice(&part.to_le_bytes());
            }
        }
        bytes
    }

    pub fn is_zero(&self) -> bool {
        self.parts == [0; 4]
    }

    pub fn is_less_than(&self, other: &Wei) -> bool {
        for i in (0..4usize).rev() {
            let (a, b) = (self.parts.get(i), other.parts.get(i));
            if a != b {
                return a < b;
            }
        }
        false
    }

    /// The amount divided by a number, rounded down. Nothing for zero.
    fn divided(&self, by: u64) -> Wei {
        let mut parts = [0u64; 4];
        if by == 0 {
            return Wei { parts };
        }
        let mut rest = 0u128;
        for i in (0..4usize).rev() {
            let part = self.parts.get(i).copied().unwrap_or(0);
            let now = (rest << 64) | part as u128;
            if let Some(place) = parts.get_mut(i) {
                *place = (now / by as u128) as u64;
            }
            rest = now % by as u128;
        }
        Wei { parts }
    }

    /// The amount times a number, and whether that took more than 256 bits.
    pub(crate) fn times(&self, by: u64) -> (Wei, bool) {
        let mut parts = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4usize {
            let part = self.parts.get(i).copied().unwrap_or(0);
            let now = (part as u128).wrapping_mul(by as u128).wrapping_add(carry);
            if let Some(place) = parts.get_mut(i) {
                *place = now as u64;
            }
            carry = now >> 64;
        }
        (Wei { parts }, carry != 0)
    }
}

/// Whether `local >= boost * (builder / 100)`, which can't overflow: what would need more
/// than 256 bits is more than any amount.
pub fn prefers_local(local: &Wei, builder: &Wei, boost: u64) -> bool {
    let (boosted, is_too_much) = builder.divided(100).times(boost);
    !is_too_much && !local.is_less_than(&boosted)
}
