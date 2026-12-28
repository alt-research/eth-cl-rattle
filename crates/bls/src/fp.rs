// The base field of BLS12-381: numbers modulo a prime of 381 bits.

use crate::constants::{P, P_HALF, P_INVERSE, P_MINUS_TWO, P_RADIX, P_RADIX_SQUARED, P_ROOT};
use crate::field::{Field, Ring};
use crate::invert::invert;
use crate::limbs::{add_row6, is_at_least, read_limb, square6, write_limb};

/// An element `a`, as the limbs of `a * 2^384` modulo `P`.
///
/// They are below `P` unless a comment says "loose". Such values stay below
/// `2 P`, and may only go into products.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fp(pub [u64; 6]);

/// The sum, without its last carry.
#[inline(always)]
fn raw_add(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let (s0, c) = a[0].carrying_add(b[0], false);
    let (s1, c) = a[1].carrying_add(b[1], c);
    let (s2, c) = a[2].carrying_add(b[2], c);
    let (s3, c) = a[3].carrying_add(b[3], c);
    let (s4, c) = a[4].carrying_add(b[4], c);
    let (s5, _) = a[5].carrying_add(b[5], c);
    [s0, s1, s2, s3, s4, s5]
}

/// The difference, and whether it is below zero.
#[inline(always)]
pub fn raw_sub(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], bool) {
    let (d0, c) = a[0].borrowing_sub(b[0], false);
    let (d1, c) = a[1].borrowing_sub(b[1], c);
    let (d2, c) = a[2].borrowing_sub(b[2], c);
    let (d3, c) = a[3].borrowing_sub(b[3], c);
    let (d4, c) = a[4].borrowing_sub(b[4], c);
    let (d5, c) = a[5].borrowing_sub(b[5], c);
    ([d0, d1, d2, d3, d4, d5], c)
}

/// One of two numbers. With a mask instead of `if`, of which a compiler may make a jump, whose
/// time would say something about a secret key.
#[inline(always)]
fn pick(first: bool, a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mask = 0u64.wrapping_sub(first as u64);
    [
        b[0] ^ mask & (a[0] ^ b[0]),
        b[1] ^ mask & (a[1] ^ b[1]),
        b[2] ^ mask & (a[2] ^ b[2]),
        b[3] ^ mask & (a[3] ^ b[3]),
        b[4] ^ mask & (a[4] ^ b[4]),
        b[5] ^ mask & (a[5] ^ b[5]),
    ]
}

/// Takes `P` off a number below `2 P`, if that leaves at least zero.
#[inline(always)]
fn reduce(t: &[u64; 6]) -> Fp {
    let (less, below) = raw_sub(t, &P);
    Fp(pick(below, t, &less))
}

/// `t / 2^64` modulo `P`, for six limbs: adds the multiple of `P` that makes the lowest limb zero.
#[inline(always)]
fn without_lowest(t: &[u64; 6]) -> [u64; 6] {
    let scale = t[0].wrapping_mul(P_INVERSE);
    let (_, rest) = add_row6(t, &P, scale);
    rest
}

impl Fp {
    pub const ZERO: Fp = Fp([0; 6]);
    pub const ONE: Fp = Fp(P_RADIX);

    /// The sum of `a[k] * b[k]`.
    ///
    /// This is Montgomery multiplication, one limb of all the `b` at a time,
    /// and only one reduction for all of the products. See Longa, "Efficient
    /// algorithms for large prime characteristic fields and their application
    /// to bilinear pairings". With each `a[k] * b[k]` below `n[k] * P^2`, the
    /// sum of the `n[k]` can be up to 9, since `P` is below 2^384 / 9.8, and
    /// the `a[k]` can add up to at most `8 P`.
    #[inline(always)]
    pub fn sum_of_products<const N: usize>(a: [&Fp; N], b: [&Fp; N]) -> Fp {
        reduce(&Fp::loose_sum_of_products(a, b).0)
    }

    /// The same, loose: before the last step, which takes `P` off a result of `P` or more.
    /// Under the bounds above the result is below `2 P`, so a product of two loose
    /// values can be loose too.
    #[inline(always)]
    pub fn loose_sum_of_products<const N: usize>(a: [&Fp; N], b: [&Fp; N]) -> Fp {
        let mut t = [0u64; 6];
        let mut i = 0;
        while i < 6 {
            let mut top = 0u64;
            let mut k = 0;
            while k < N {
                let (low, rest) = add_row6(&t, &a[k].0, b[k].0[i]);
                t = [low, rest[0], rest[1], rest[2], rest[3], rest[4]];
                top = top.wrapping_add(rest[5]);
                k += 1;
            }
            let scale = t[0].wrapping_mul(P_INVERSE);
            let (_, rest) = add_row6(&t, &P, scale);
            t = [
                rest[0],
                rest[1],
                rest[2],
                rest[3],
                rest[4],
                rest[5].wrapping_add(top),
            ];
            i += 1;
        }
        Fp(t)
    }

    /// The product, loose.
    #[inline(always)]
    pub fn loose_mul(&self, other: &Fp) -> Fp {
        Fp::loose_sum_of_products([self], [other])
    }

    /// The square, loose, also of a loose value. It has the same limbs as `loose_mul` with
    /// itself, for 63 products of two limbs instead of 78.
    ///
    /// The low half of the square is brought down to at most `P`. The high half is below
    /// `4 P^2 / 2^384`, which is less than half of `P`, so the sum is below `2 P`.
    #[inline(always)]
    pub fn loose_square(&self) -> Fp {
        let (low, high) = square6(&self.0);
        let t = without_lowest(&low);
        let t = without_lowest(&t);
        let t = without_lowest(&t);
        let t = without_lowest(&t);
        let t = without_lowest(&t);
        let t = without_lowest(&t);
        Fp(raw_add(&t, &high))
    }

    /// The element for limbs that are below `2 P`.
    pub fn from_twice(limbs: &[u64; 6]) -> Fp {
        reduce(limbs)
    }

    /// The sum, loose.
    #[inline(always)]
    pub fn loose_add(&self, other: &Fp) -> Fp {
        Fp(raw_add(&self.0, &other.0))
    }

    /// The difference, loose.
    #[inline(always)]
    pub fn loose_sub(&self, other: &Fp) -> Fp {
        self.loose_add(&other.loose_neg())
    }

    /// The negation, which may be `P` itself.
    #[inline(always)]
    pub fn loose_neg(&self) -> Fp {
        Fp(raw_sub(&P, &self.0).0)
    }

    pub fn half(&self) -> Fp {
        // An odd number becomes even with P added, which is odd too.
        let mut t = self.0;
        if t[0] & 1 == 1 {
            t = raw_add(&t, &P);
        }
        Fp([
            t[0] >> 1 | t[1] << 63,
            t[1] >> 1 | t[2] << 63,
            t[2] >> 1 | t[3] << 63,
            t[3] >> 1 | t[4] << 63,
            t[4] >> 1 | t[5] << 63,
            t[5] >> 1,
        ])
    }

    /// Reads a number below `P`.
    pub fn from_bytes(bytes: &[u8; 48]) -> Option<Fp> {
        let mut limbs = [0u64; 6];
        let mut i = 0;
        while i < 6 {
            limbs[i] = read_limb(bytes, i);
            i += 1;
        }
        if is_at_least(&limbs, &P) {
            None
        } else {
            Some(Fp(P_RADIX_SQUARED).mul(&Fp(limbs)))
        }
    }

    /// Reads a number of 512 bits, modulo `P`.
    pub fn from_wide_bytes(bytes: &[u8]) -> Fp {
        let mut low = [0u64; 6];
        let mut i = 0;
        while i < 6 {
            low[i] = read_limb(bytes, i);
            i += 1;
        }
        let high = [read_limb(bytes, 6), read_limb(bytes, 7), 0, 0, 0, 0];
        // A product is right for any second factor of 384 bits. The high part
        // has to be multiplied by 2^384 once more.
        let square = Fp(P_RADIX_SQUARED);
        let shifted = square.mul(&square.mul(&Fp(high)));
        shifted.add(&square.mul(&Fp(low)))
    }

    pub fn to_bytes(&self) -> [u8; 48] {
        let limbs = self.number();
        let mut out = [0u8; 48];
        let mut i = 0;
        while i < 6 {
            write_limb(&mut out, i, limbs[i]);
            i += 1;
        }
        out
    }

    /// The number that this stands for.
    pub fn number(&self) -> [u64; 6] {
        self.mul(&Fp([1, 0, 0, 0, 0, 0])).0
    }

    pub fn is_odd(&self) -> bool {
        self.number()[0] & 1 == 1
    }

    /// Whether the number is more than half of `P`.
    pub fn is_large(&self) -> bool {
        is_at_least(&self.number(), &P_HALF)
    }

    /// `1 / sqrt(a)` for a square `a`. For any other, the square of the result
    /// is `-1 / a`.
    pub fn inverse_root(&self) -> Fp {
        self.pow(&P_ROOT)
    }

    /// Either square root, if there is one.
    pub fn sqrt(&self) -> Option<Fp> {
        let root = self.mul(&self.inverse_root());
        if root.square() == *self {
            Some(root)
        } else {
            None
        }
    }
}

impl Ring for Fp {
    fn zero() -> Fp {
        Fp::ZERO
    }

    fn one() -> Fp {
        Fp::ONE
    }

    fn add(&self, other: &Fp) -> Fp {
        reduce(&raw_add(&self.0, &other.0))
    }

    fn sub(&self, other: &Fp) -> Fp {
        let (difference, below) = raw_sub(&self.0, &other.0);
        Fp(pick(below, &raw_add(&difference, &P), &difference))
    }

    fn neg(&self) -> Fp {
        Fp::ZERO.sub(self)
    }

    fn mul(&self, other: &Fp) -> Fp {
        Fp::sum_of_products([self], [other])
    }

    fn square(&self) -> Fp {
        reduce(&self.loose_square().0)
    }

    fn mul_sub(&self, a: &Fp, b: &Fp, c: &Fp) -> Fp {
        Fp::sum_of_products([self, &b.loose_neg()], [a, c])
    }

    /// As in `Ring`, with every product loose but the result. Each takes a subtraction
    /// and a choice less, and the steps stay the same for every base. Square roots, which
    /// decompressing a key needs, are such powers.
    fn pow(&self, exponent: &[u64]) -> Fp {
        let mut table = [*self; 16];
        table[0] = Fp::ONE;
        let mut i = 2;
        while i < 16 {
            table[i] = table[i - 1].loose_mul(self);
            i += 1;
        }
        let mut result = Fp::ONE;
        let mut started = false;
        let mut limb = exponent.len();
        while limb > 0 {
            limb -= 1;
            let mut left = 16u32;
            while left > 0 {
                left -= 1;
                if started {
                    result = result
                        .loose_square()
                        .loose_square()
                        .loose_square()
                        .loose_square();
                }
                let digit = (exponent[limb] >> (4 * left) & 15) as usize;
                if digit != 0 {
                    result = result.loose_mul(&table[digit]);
                    started = true;
                }
            }
        }
        reduce(&result.0)
    }
}

impl Field for Fp {
    fn invert(&self) -> Fp {
        let inverse = invert(self);
        // The second way is only there in case of a mistake in the first.
        if self.mul(&inverse) == Fp::ONE || self.is_zero() {
            inverse
        } else {
            self.pow(&P_MINUS_TWO)
        }
    }
}
