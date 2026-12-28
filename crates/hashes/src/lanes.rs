// Numbers side by side, for builds by Cargo. Stable Rust has no vectors of its own yet, so
// `Lanes` stands in for `std::simd::u32x8`, with the few operations that SHA-256 needs, and
// `LongLanes` for `std::simd::u64x4`, with those of Keccak. The builds with proofs use the
// real ones.

use std::ops::{Add, BitAnd, BitOr, BitXor, Not, Shl, Shr};

/// Whether four messages side by side take Keccak less time than one after the other. With these
/// lanes they don't.
pub const FOUR_ARE_FASTER: bool = false;

#[derive(Clone, Copy)]
pub struct Lanes([u32; 8]);

#[derive(Clone, Copy)]
pub struct LongLanes([u64; 4]);

macro_rules! by_lane {
    ($Lanes:ident: $trait:ident, $method:ident, |$a:ident, $b:ident| $result:expr) => {
        impl $trait for $Lanes {
            type Output = $Lanes;

            fn $method(self, other: $Lanes) -> $Lanes {
                let mut out = self.0;
                for (place, $b) in out.iter_mut().zip(other.0) {
                    let $a = *place;
                    *place = $result;
                }
                $Lanes(out)
            }
        }
    };
}

macro_rules! shift_lanes {
    ($Lanes:ident: $trait:ident<$T:ident>, $method:ident, $shift:ident) => {
        impl $trait<$T> for $Lanes {
            type Output = $Lanes;

            fn $method(self, amount: $T) -> $Lanes {
                let mut out = self.0;
                for place in out.iter_mut() {
                    *place = place.$shift(amount as u32);
                }
                $Lanes(out)
            }
        }
    };
}

macro_rules! lanes {
    ($Lanes:ident: $T:ident $count:literal) => {
        impl $Lanes {
            pub fn splat(value: $T) -> $Lanes {
                $Lanes([value; $count])
            }

            pub fn from_array(lanes: [$T; $count]) -> $Lanes {
                $Lanes(lanes)
            }
        }

        by_lane!($Lanes: BitAnd, bitand, |a, b| a & b);
        by_lane!($Lanes: BitOr, bitor, |a, b| a | b);
        by_lane!($Lanes: BitXor, bitxor, |a, b| a ^ b);
        shift_lanes!($Lanes: Shl<$T>, shl, wrapping_shl);
        shift_lanes!($Lanes: Shr<$T>, shr, wrapping_shr);
    };
}

lanes!(Lanes: u32 8);
lanes!(LongLanes: u64 4);
by_lane!(Lanes: Add, add, |a, b| a.wrapping_add(b));

impl LongLanes {
    pub fn to_array(self) -> [u64; 4] {
        self.0
    }
}

impl Not for LongLanes {
    type Output = LongLanes;

    fn not(self) -> LongLanes {
        let mut out = self.0;
        for place in out.iter_mut() {
            *place = !*place;
        }
        LongLanes(out)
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
