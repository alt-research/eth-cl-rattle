// The cubic extension of Fp2 by a root v of xi = 1 + u.

use crate::field::{Field, Ring};
use crate::fp2::Fp2;

/// `c0 + c1 v + c2 v^2`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fp6 {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

impl Fp6 {
    pub const ZERO: Fp6 = Fp6 {
        c0: Fp2::ZERO,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };
    pub const ONE: Fp6 = Fp6 {
        c0: Fp2::ONE,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };

    pub fn add(&self, other: &Fp6) -> Fp6 {
        Fp6 {
            c0: self.c0.add(&other.c0),
            c1: self.c1.add(&other.c1),
            c2: self.c2.add(&other.c2),
        }
    }

    pub fn sub(&self, other: &Fp6) -> Fp6 {
        Fp6 {
            c0: self.c0.sub(&other.c0),
            c1: self.c1.sub(&other.c1),
            c2: self.c2.sub(&other.c2),
        }
    }

    pub fn neg(&self) -> Fp6 {
        Fp6 {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
            c2: self.c2.neg(),
        }
    }

    /// The product with v.
    pub fn mul_by_v(&self) -> Fp6 {
        Fp6 {
            c0: self.c2.mul_by_xi(),
            c1: self.c0,
            c2: self.c1,
        }
    }

    /// Nine products in Fp2, but only six reductions in Fp.
    pub fn mul(&self, other: &Fp6) -> Fp6 {
        let (a, b) = (self, other);
        let xi1 = b.c1.mul_by_xi();
        let xi2 = b.c2.mul_by_xi();
        Fp6 {
            c0: Fp2::sum_of_three([&a.c0, &a.c1, &a.c2], [&b.c0, &xi2, &xi1]),
            c1: Fp2::sum_of_three([&a.c0, &a.c1, &a.c2], [&b.c1, &b.c0, &xi2]),
            c2: Fp2::sum_of_three([&a.c0, &a.c1, &a.c2], [&b.c2, &b.c1, &b.c0]),
        }
    }

    pub fn square(&self) -> Fp6 {
        let twice0 = self.c0.double();
        let twice1 = self.c1.double();
        let xi2 = self.c2.mul_by_xi();
        Fp6 {
            c0: self.c0.square_plus(&twice1, &xi2),
            c1: Fp2::sum_of_two([&twice0, &self.c2], [&self.c1, &xi2]),
            c2: self.c1.square_plus(&twice0, &self.c2),
        }
    }

    /// The inverse, or zero for zero.
    pub fn invert(&self) -> Fp6 {
        let (x, y, z) = (&self.c0, &self.c1, &self.c2);
        let t0 = x.mul_sub(x, &y.mul_by_xi(), z);
        let t1 = z.mul_by_xi().mul_sub(z, x, y);
        let t2 = y.mul_sub(y, x, z);
        let cross = Fp2::sum_of_two([z, y], [&t1, &t2]);
        let scale = x.mul(&t0).add(&cross.mul_by_xi()).invert();
        Fp6 {
            c0: t0.mul(&scale),
            c1: t1.mul(&scale),
            c2: t2.mul(&scale),
        }
    }
}
