// Eight numbers side by side, for builds by Cargo. Stable Rust has no vectors of its
// own yet, so this stands in for `std::simd::u32x8`, with the few operations that
// SHA-256 needs. The builds with proofs use the real one.

use std::ops::{Add, BitAnd, BitOr, BitXor, Shl, Shr};

#[derive(Clone, Copy)]
pub struct Lanes([u32; 8]);

impl Lanes {
    pub fn splat(value: u32) -> Lanes {
        Lanes([value; 8])
    }

    pub fn from_array(lanes: [u32; 8]) -> Lanes {
        Lanes(lanes)
    }
}

macro_rules! by_lane {
    ($trait:ident, $method:ident, |$a:ident, $b:ident| $result:expr) => {
        impl $trait for Lanes {
            type Output = Lanes;

            fn $method(self, other: Lanes) -> Lanes {
                let mut out = self.0;
                for (place, $b) in out.iter_mut().zip(other.0) {
                    let $a = *place;
                    *place = $result;
                }
                Lanes(out)
            }
        }
    };
}

by_lane!(Add, add, |a, b| a.wrapping_add(b));
by_lane!(BitAnd, bitand, |a, b| a & b);
by_lane!(BitOr, bitor, |a, b| a | b);
by_lane!(BitXor, bitxor, |a, b| a ^ b);

impl Shl<u32> for Lanes {
    type Output = Lanes;

    fn shl(self, amount: u32) -> Lanes {
        let mut out = self.0;
        for place in out.iter_mut() {
            *place = place.wrapping_shl(amount);
        }
        Lanes(out)
    }
}

impl Shr<u32> for Lanes {
    type Output = Lanes;

    fn shr(self, amount: u32) -> Lanes {
        let mut out = self.0;
        for place in out.iter_mut() {
            *place = place.wrapping_shr(amount);
        }
        Lanes(out)
    }
}

impl Lanes {
    /// Takes a lane from each in turn, and gives the first eight of those and then the rest.
    pub fn interleave(self, other: Lanes) -> (Lanes, Lanes) {
        let ([a, b, c, d, e, f, g, h], [i, j, k, l, m, n, o, p]) = (self.0, other.0);
        (
            Lanes([a, i, b, j, c, k, d, l]),
            Lanes([e, m, f, n, g, o, h, p]),
        )
    }
}

/// The eight words of a node, of which each has its highest byte first.
pub fn load(node: &[u8; 32]) -> Lanes {
    let mut out = [0; 8];
    for (word, bytes) in out.iter_mut().zip(node.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    Lanes(out)
}

/// The node with these words.
pub fn store(words: Lanes) -> [u8; 32] {
    let mut out = [0; 32];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words.0) {
        *bytes = word.to_be_bytes();
    }
    out
}
