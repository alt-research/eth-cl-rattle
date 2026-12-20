// Points of curves y^2 = x^3 + b, for either group. No formula here needs b.
//
// Both curves have an odd number of points, so none of them has y = 0. That
// spot is free to stand for infinity.

use crate::constants::MINUS_X;
use crate::field::{Field, invert_all};

/// A point in affine coordinates. Infinity is all zeros.
///
/// The fields are public for tables and tests. A point that comes from
/// outside has to go through `from_bytes`, which checks it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Affine<F: Field> {
    pub x: F,
    pub y: F,
}

/// A point in Jacobian coordinates: x / z^2 and y / z^3. It is at infinity if
/// z is zero.
#[derive(Clone, Copy, Debug)]
pub struct Jacobian<F: Field> {
    pub x: F,
    pub y: F,
    pub z: F,
}

impl<F: Field> Affine<F> {
    pub fn infinity() -> Affine<F> {
        Affine {
            x: F::zero(),
            y: F::zero(),
        }
    }

    pub fn is_infinity(&self) -> bool {
        self.y.is_zero()
    }

    pub fn neg(&self) -> Affine<F> {
        Affine {
            x: self.x,
            y: self.y.neg(),
        }
    }

    pub fn to_jacobian(&self) -> Jacobian<F> {
        Jacobian {
            x: self.x,
            y: self.y,
            z: if self.is_infinity() {
                F::zero()
            } else {
                F::one()
            },
        }
    }

    /// The point times minus the curve's parameter x.
    pub fn mul_by_minus_x(&self) -> Jacobian<F> {
        let mut result = self.to_jacobian();
        let mut i = 63u32;
        while i > 0 {
            i -= 1;
            result = result.double();
            if (MINUS_X >> i) & 1 == 1 {
                result = result.add_affine(self);
            }
        }
        result
    }
}

impl<F: Field> Jacobian<F> {
    pub fn infinity() -> Jacobian<F> {
        Jacobian {
            x: F::one(),
            y: F::one(),
            z: F::zero(),
        }
    }

    pub fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    pub fn neg(&self) -> Jacobian<F> {
        Jacobian {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
        }
    }

    pub fn double(&self) -> Jacobian<F> {
        let yy2 = self.y.square().double();
        let yy4 = yy2.double();
        let s = self.x.mul(&yy4);
        let xx = self.x.square();
        let m = xx.double().add(&xx);
        let x = m.square().sub(&s.double());
        Jacobian {
            x,
            y: m.mul_sub(&s.sub(&x), &yy4, &yy2),
            z: self.y.mul(&self.z).double(),
        }
    }

    pub fn add(&self, other: &Jacobian<F>) -> Jacobian<F> {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let zz1 = self.z.square();
        let zz2 = other.z.square();
        let u1 = self.x.mul(&zz2);
        let u2 = other.x.mul(&zz1);
        let s1 = self.y.mul(&other.z).mul(&zz2);
        let s2 = other.y.mul(&self.z).mul(&zz1);
        if u1 == u2 {
            return if s1 == s2 {
                self.double()
            } else {
                Jacobian::infinity()
            };
        }
        let h = u2.sub(&u1);
        chord(&u1, &s1, &h, &s2.sub(&s1), &self.z.mul(&other.z))
    }

    pub fn add_affine(&self, other: &Affine<F>) -> Jacobian<F> {
        if other.is_infinity() {
            return *self;
        }
        if self.is_infinity() {
            return other.to_jacobian();
        }
        let zz = self.z.square();
        let u2 = other.x.mul(&zz);
        let s2 = other.y.mul(&self.z).mul(&zz);
        if u2 == self.x {
            return if s2 == self.y {
                self.double()
            } else {
                Jacobian::infinity()
            };
        }
        let h = u2.sub(&self.x);
        chord(&self.x, &self.y, &h, &s2.sub(&self.y), &self.z)
    }

    /// Whether the two stand for the same point.
    pub fn is_same(&self, other: &Affine<F>) -> bool {
        if self.is_infinity() || other.is_infinity() {
            return self.is_infinity() && other.is_infinity();
        }
        let zz = self.z.square();
        other.x.mul(&zz) == self.x && other.y.mul(&zz).mul(&self.z) == self.y
    }

    pub fn to_affine(&self) -> Affine<F> {
        self.scale_back(&self.z.invert())
    }

    /// The affine point, given the inverse of z or zero at infinity.
    fn scale_back(&self, inverse: &F) -> Affine<F> {
        let square = inverse.square();
        Affine {
            x: self.x.mul(&square),
            y: self.y.mul(&square).mul(inverse),
        }
    }

    /// The point times minus the curve's parameter x.
    pub fn mul_by_minus_x(&self) -> Jacobian<F> {
        let mut result = *self;
        let mut i = 63u32;
        while i > 0 {
            i -= 1;
            result = result.double();
            if (MINUS_X >> i) & 1 == 1 {
                result = result.add(self);
            }
        }
        result
    }

    /// The point times a little-endian number, four bits at a time.
    pub fn mul(&self, scalar: &[u64]) -> Jacobian<F> {
        let mut table = [Jacobian::infinity(); 16];
        let mut i = 1;
        while i < 16 {
            table[i] = table[i - 1].add(self);
            i += 1;
        }
        let mut result = Jacobian::infinity();
        let mut limb = scalar.len();
        while limb > 0 {
            limb -= 1;
            let mut left = 16u32;
            while left > 0 {
                left -= 1;
                if !result.is_infinity() {
                    result = result.double().double().double().double();
                }
                let digit = (scalar[limb] >> (4 * left) & 15) as usize;
                result = result.add(&table[digit]);
            }
        }
        result
    }
}

/// The sum of two points whose x differ. With both scaled to the same z, they
/// are (u, s) and (u + h, s + r).
#[inline(always)]
fn chord<F: Field>(u: &F, s: &F, h: &F, r: &F, z: &F) -> Jacobian<F> {
    let hh = h.square();
    let hhh = h.mul(&hh);
    let v = u.mul(&hh);
    let x = r.square().sub(&hhh).sub(&v.double());
    Jacobian {
        x,
        y: r.mul_sub(&v.sub(&x), s, &hhh),
        z: z.mul(h),
    }
}

/// Converts many points at the price of one inversion.
pub fn to_affine_all<F: Field>(points: &[Jacobian<F>]) -> Vec<Affine<F>> {
    let mut inverses = Vec::with_capacity(points.len());
    for point in points {
        inverses.push(point.z);
    }
    invert_all(&mut inverses);
    let mut out = Vec::with_capacity(points.len());
    let mut i = 0;
    while i < points.len() && i < inverses.len() {
        out.push(points[i].scale_back(&inverses[i]));
        i += 1;
    }
    out
}
