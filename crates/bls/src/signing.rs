// A point times a secret number.
//
// Which steps are taken, in which order, and which memory they touch is the same for every
// number: four doublings and one sum for each four bits, with the same formulas for all
// points, and tables that are read as a whole. The formulas are algorithms 7 and 9 of Renes,
// Costello and Batina, "Complete addition formulas for prime order elliptic curves"
// (https://eprint.iacr.org/2015/1060). They are complete for the points of both groups.
//
// This is about the source. Neither Rust nor Rattle promises that a compiler keeps it so.

use crate::constants::P_MINUS_TWO;
use crate::curve::{Affine, Jacobian};
use crate::field::{Field, Ring};
use crate::fp::Fp;
use crate::fp2::Fp2;

/// The entries of a table, one for each value of four bits.
const ENTRIES: usize = 16;

/// What this needs from the coordinates.
pub trait Even: Field {
    /// Three times the curve's `b`, times this.
    fn times_3b(&self) -> Self;
    /// `self` if all bits of `mask` are zeros, and `other` if they are ones.
    fn or_if(&self, other: &Self, mask: u64) -> Self;
    /// The inverse, always with the same steps.
    fn invert_evenly(&self) -> Self;
}

fn times_12<F: Ring>(a: &F) -> F {
    let four = a.double().double();
    four.double().add(&four)
}

impl Even for Fp {
    fn times_3b(&self) -> Fp {
        times_12(self)
    }

    fn or_if(&self, other: &Fp, mask: u64) -> Fp {
        let (a, b) = (&self.0, &other.0);
        Fp([
            a[0] ^ mask & (a[0] ^ b[0]),
            a[1] ^ mask & (a[1] ^ b[1]),
            a[2] ^ mask & (a[2] ^ b[2]),
            a[3] ^ mask & (a[3] ^ b[3]),
            a[4] ^ mask & (a[4] ^ b[4]),
            a[5] ^ mask & (a[5] ^ b[5]),
        ])
    }

    fn invert_evenly(&self) -> Fp {
        // Only the exponent decides about the steps, and that is no secret.
        self.pow(&P_MINUS_TWO)
    }
}

impl Even for Fp2 {
    fn times_3b(&self) -> Fp2 {
        times_12(&self.mul_by_xi())
    }

    fn or_if(&self, other: &Fp2, mask: u64) -> Fp2 {
        Fp2 {
            c0: self.c0.or_if(&other.c0, mask),
            c1: self.c1.or_if(&other.c1, mask),
        }
    }

    fn invert_evenly(&self) -> Fp2 {
        self.conjugate().scale(&self.norm().invert_evenly())
    }
}

/// The point (x / z, y / z). Infinity is (0, 1, 0).
#[derive(Clone, Copy)]
struct Projective<F: Even> {
    x: F,
    y: F,
    z: F,
}

impl<F: Even> Projective<F> {
    fn infinity() -> Projective<F> {
        Projective {
            x: F::zero(),
            y: F::one(),
            z: F::zero(),
        }
    }

    /// The same point. Infinity becomes (0, y, 0).
    fn from_jacobian(point: &Jacobian<F>) -> Projective<F> {
        Projective {
            x: point.x.mul(&point.z),
            y: point.y,
            z: point.z.square().mul(&point.z),
        }
    }

    fn double(&self) -> Projective<F> {
        let yy = self.y.square();
        let yy8 = yy.double().double().double();
        let t = self.z.square().times_3b();
        let u = yy.sub(&t.double().add(&t));
        Projective {
            x: u.mul(&self.x.mul(&self.y)).double(),
            y: t.mul(&yy8).add(&u.mul(&yy.add(&t))),
            z: self.y.mul(&self.z).mul(&yy8),
        }
    }

    fn add(&self, other: &Projective<F>) -> Projective<F> {
        let xx = self.x.mul(&other.x);
        let yy = self.y.mul(&other.y);
        let zz = self.z.mul(&other.z);
        // x1 y2 + x2 y1, and so on.
        let xy = self.x.add(&self.y).mul(&other.x.add(&other.y));
        let xy = xy.sub(&xx.add(&yy));
        let yz = self.y.add(&self.z).mul(&other.y.add(&other.z));
        let yz = yz.sub(&yy.add(&zz));
        let xz = self.x.add(&self.z).mul(&other.x.add(&other.z));
        let xz = xz.sub(&xx.add(&zz)).times_3b();
        let xx3 = xx.double().add(&xx);
        let bzz = zz.times_3b();
        let plus = yy.add(&bzz);
        let minus = yy.sub(&bzz);
        Projective {
            x: xy.mul_sub(&minus, &yz, &xz),
            y: minus.mul(&plus).add(&xz.mul(&xx3)),
            z: plus.mul(&yz).add(&xx3.mul(&xy)),
        }
    }

    fn or_if(&self, other: &Projective<F>, mask: u64) -> Projective<F> {
        Projective {
            x: self.x.or_if(&other.x, mask),
            y: self.y.or_if(&other.y, mask),
            z: self.z.or_if(&other.z, mask),
        }
    }
}

/// All ones if two numbers below 2^63 are equal, and zero if not.
fn mask_if_equal(a: u64, b: u64) -> u64 {
    let is_zero = (a ^ b).wrapping_sub(1) >> 63;
    0u64.wrapping_sub(is_zero)
}

/// The entry of a table at a secret place. Reads all of them.
fn entry<F: Even>(table: &[Projective<F>; ENTRIES], place: u64) -> Projective<F> {
    let mut found = Projective::infinity();
    let mut i = 0u64;
    for one in table {
        found = found.or_if(one, mask_if_equal(i, place));
        i = i.wrapping_add(1);
    }
    found
}

/// A point of one of the groups, but not infinity, times a secret little-endian number that
/// isn't a multiple of the group's order.
pub fn mul_secret<F: Even>(point: &Jacobian<F>, scalar: &[u64; 4]) -> Affine<F> {
    let point = Projective::from_jacobian(point);
    let mut table = [Projective::infinity(); ENTRIES];
    let mut last = Projective::infinity();
    for one in table.iter_mut() {
        *one = last;
        last = last.add(&point);
    }
    let mut result = Projective::infinity();
    for limb in [scalar[3], scalar[2], scalar[1], scalar[0]] {
        for i in 0..16u32 {
            result = result.double().double().double().double();
            let digit = limb >> (60 - 4 * i) & 15;
            result = result.add(&entry(&table, digit));
        }
    }
    let inverse = result.z.invert_evenly();
    Affine {
        x: result.x.mul(&inverse),
        y: result.y.mul(&inverse),
    }
}
