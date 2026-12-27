// The group G1, of points over the base field.

use crate::batch::{WORTH_TOGETHER, are_in_subgroup};
use crate::constants::{BETA, G1_X, G1_Y, X_SQUARED, X_SQUARED_RECIPROCAL};
use crate::curve::{Affine, Jacobian};
use crate::field::Ring;
use crate::fp::Fp;
use crate::fr::Fr;

pub type G1Affine = Affine<Fp>;
pub type G1 = Jacobian<Fp>;

/// Splits the flags off the first byte of a compressed point. Gives whether
/// it is infinity and whether y is the larger root.
pub fn read_flags(first: u8) -> Option<(bool, bool)> {
    let is_infinity = first & 0x40 != 0;
    let is_large = first & 0x20 != 0;
    // Uncompressed points aren't accepted, and infinity has no sign.
    if first & 0x80 == 0 || (is_infinity && is_large) {
        None
    } else {
        Some((is_infinity, is_large))
    }
}

/// The first byte's flags for a point with such a y.
pub fn write_flags(is_infinity: bool, is_large: bool) -> u8 {
    0x80 | if is_infinity { 0x40 } else { 0 } | if is_large { 0x20 } else { 0 }
}

impl Affine<Fp> {
    pub fn generator() -> G1Affine {
        Affine { x: G1_X, y: G1_Y }
    }

    /// Decompresses a point of the curve, which may be infinity. It may also
    /// lie outside the subgroup, unlike with `from_bytes`.
    pub fn from_bytes_unchecked(bytes: &[u8; 48]) -> Option<G1Affine> {
        let (is_infinity, is_large) = read_flags(bytes[0])?;
        let mut rest = *bytes;
        rest[0] &= 0x1f;
        let x = Fp::from_bytes(&rest)?;
        if is_infinity {
            return if x.is_zero() {
                Some(Affine::infinity())
            } else {
                None
            };
        }
        let four = Fp::ONE.double().double();
        let mut y = x.square().mul(&x).add(&four).sqrt()?;
        if y.is_large() != is_large {
            y = y.neg();
        }
        Some(Affine { x, y })
    }

    /// Decompresses a point of G1, which may be infinity.
    pub fn from_bytes(bytes: &[u8; 48]) -> Option<G1Affine> {
        let point = Affine::<Fp>::from_bytes_unchecked(bytes)?;
        if point.is_in_subgroup() {
            Some(point)
        } else {
            None
        }
    }

    /// Decompresses many points of G1, any of which may be infinity. `None` unless all of them
    /// are such points, except that it takes a point outside G1 for one of them less than once
    /// in 2^128 times. With 640 points, each takes about 60 percent of the time.
    pub fn from_bytes_all(all: &[[u8; 48]]) -> Option<Vec<G1Affine>> {
        let mut points = Vec::with_capacity(all.len());
        for bytes in all {
            points.push(Affine::<Fp>::from_bytes_unchecked(bytes)?);
        }
        if points.len() >= WORTH_TOGETHER {
            if !are_in_subgroup(&points) {
                return None;
            }
            return Some(points);
        }
        for point in &points {
            if !point.is_in_subgroup() {
                return None;
            }
        }
        Some(points)
    }

    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = self.x.to_bytes();
        let is_infinity = self.is_infinity();
        out[0] |= write_flags(is_infinity, !is_infinity && self.y.is_large());
        out
    }

    /// Another point of the curve. For a point of G1, it is the point times
    /// minus the square of the curve's parameter x.
    pub fn endomorphism(&self) -> G1Affine {
        Affine {
            x: self.x.mul(&BETA),
            y: self.y,
        }
    }

    /// Whether a point of the curve is in G1, where the endomorphism acts as
    /// above and nowhere else. See Scott, "A note on group membership tests
    /// for G1, G2 and GT on BLS pairing-friendly curves".
    pub fn is_in_subgroup(&self) -> bool {
        self.mul_by_minus_x()
            .mul_by_minus_x()
            .is_same(&self.endomorphism().neg())
    }
}

/// Writes `k` as `low + high x^2`, where x is the curve's parameter. Both
/// parts are below `x^2`.
pub fn split(k: &Fr) -> (u128, u128) {
    let k = k.number();
    // `k / 2^127`, times `2^255 / x^2`, over `2^128`. Both are rounded down,
    // so the quotient may be a little too small.
    let shifted = (k[1] >> 63) as u128 | (k[2] as u128) << 1 | (k[3] as u128) << 65;
    let [_, _, q0, q1] = full_product(shifted, X_SQUARED_RECIPROCAL);
    let mut high = q0 as u128 | (q1 as u128) << 64;
    let taken = full_product(high, X_SQUARED);
    let (d0, c) = k[0].borrowing_sub(taken[0], false);
    let (d1, c) = k[1].borrowing_sub(taken[1], c);
    let (d2, _) = k[2].borrowing_sub(taken[2], c);
    let mut low = d0 as u128 | (d1 as u128) << 64;
    let mut above = d2;
    // The quotient is too small by less than three: the two factors were rounded down,
    // which takes off less than one each, and so was the result.
    for _ in 0..4 {
        if above == 0 && low < X_SQUARED {
            break;
        }
        if low < X_SQUARED {
            above = above.wrapping_sub(1);
        }
        low = low.wrapping_sub(X_SQUARED);
        high = high.wrapping_add(1);
    }
    (low, high)
}

fn full_product(a: u128, b: u128) -> [u64; 4] {
    let (a0, a1) = (a as u64 as u128, a >> 64);
    let (b0, b1) = (b as u64 as u128, b >> 64);
    // None of these sums overflows, since a product is at most
    // (2^64 - 1)^2.
    let low = a0.wrapping_mul(b0);
    let middle = a1.wrapping_mul(b0).wrapping_add(low >> 64);
    let other = a0.wrapping_mul(b1).wrapping_add(middle as u64 as u128);
    let high = a1
        .wrapping_mul(b1)
        .wrapping_add(middle >> 64)
        .wrapping_add(other >> 64);
    [low as u64, other as u64, high as u64, (high >> 64) as u64]
}

/// The digits of a number below 2^128 - 16, least significant first. Each is
/// zero or odd, and between -15 and 15, and at least four zeros follow any
/// that isn't zero.
fn sparse_digits(mut k: u128) -> [i8; 129] {
    let mut digits = [0i8; 129];
    let mut i = 0;
    while k > 0 && i < 129 {
        if k & 1 == 1 {
            let low = (k & 31) as i8;
            if low < 16 {
                digits[i] = low;
                k = k.wrapping_sub(low as u128);
            } else {
                digits[i] = low - 32;
                k = k.wrapping_add((32 - low) as u128);
            }
        }
        k >>= 1;
        i += 1;
    }
    digits
}

/// Adds the multiple of the point that a digit asks for, given its odd ones.
fn add_digit(sum: &G1, odd: &[G1; 8], digit: i8) -> G1 {
    match odd.get((digit.unsigned_abs() / 2) as usize) {
        Some(multiple) if digit > 0 => sum.add(multiple),
        Some(multiple) if digit < 0 => sum.add(&multiple.neg()),
        _ => *sum,
    }
}

impl Jacobian<Fp> {
    /// A point of G1 times a scalar. It has to be in the subgroup.
    pub fn mul_fr(&self, scalar: &Fr) -> G1 {
        let (low, high) = split(scalar);
        self.mul_split(low, high)
    }

    /// A point of G1 times `low + high x^2`, where x is the curve's parameter.
    /// Both parts have to be below 2^128 - 16.
    ///
    /// The endomorphism gives the multiple for `high`, so that both parts can
    /// share their doublings.
    pub fn mul_split(&self, low: u128, high: u128) -> G1 {
        let low_digits = sparse_digits(low);
        let high_digits = sparse_digits(high);
        let twice = self.double();
        let mut odd = [*self; 8];
        let mut i = 1;
        while i < 8 {
            odd[i] = odd[i - 1].add(&twice);
            i += 1;
        }
        let mut others = [*self; 8];
        i = 0;
        while i < 8 {
            others[i] = Jacobian {
                x: odd[i].x.mul(&BETA),
                y: odd[i].y.neg(),
                z: odd[i].z,
            };
            i += 1;
        }
        let mut result = Jacobian::infinity();
        i = 129usize.saturating_sub((low | high).leading_zeros() as usize);
        while i > 0 {
            i -= 1;
            result = result.double();
            result = add_digit(&result, &odd, low_digits[i]);
            result = add_digit(&result, &others, high_digits[i]);
        }
        result
    }
}
