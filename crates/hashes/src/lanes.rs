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

    pub fn to_array(self) -> [u32; 8] {
        self.0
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
