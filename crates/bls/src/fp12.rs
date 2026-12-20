// The quadratic extension of Fp6 by a root w of v, where pairings take their
// values. So w^6 is xi = 1 + u.

use crate::constants::{FROBENIUS, FROBENIUS_SQUARED};
use crate::field::Ring;
use crate::fp2::Fp2;
use crate::fp6::Fp6;

/// `c0 + c1 w`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fp12 {
    pub c0: Fp6,
    pub c1: Fp6,
}

impl Fp12 {
    pub const ONE: Fp12 = Fp12 {
        c0: Fp6::ONE,
        c1: Fp6::ZERO,
    };

    pub fn mul(&self, other: &Fp12) -> Fp12 {
        let low = self.c0.mul(&other.c0);
        let high = self.c1.mul(&other.c1);
        let cross = self.c0.add(&self.c1).mul(&other.c0.add(&other.c1));
        Fp12 {
            c0: low.add(&high.mul_by_v()),
            c1: cross.sub(&low).sub(&high),
        }
    }

    pub fn square(&self) -> Fp12 {
        let low = self.c0.square();
        let high = self.c1.square();
        let cross = self.c0.add(&self.c1).square();
        Fp12 {
            c0: low.add(&high.mul_by_v()),
            c1: cross.sub(&low).sub(&high),
        }
    }

    /// The product with `l0 + l1 v + l4 v w`, the shape that lines have.
    pub fn mul_by_line(&self, l0: &Fp2, l1: &Fp2, l4: &Fp2) -> Fp12 {
        let (a, b) = (&self.c0, &self.c1);
        let xa2 = a.c2.mul_by_xi();
        let xb1 = b.c1.mul_by_xi();
        let xb2 = b.c2.mul_by_xi();
        let line = [l0, l1, l4];
        Fp12 {
            c0: Fp6 {
                c0: Fp2::sum_of_three([&a.c0, &xa2, &xb1], line),
                c1: Fp2::sum_of_three([&a.c1, &a.c0, &xb2], line),
                c2: Fp2::sum_of_three([&a.c2, &a.c1, &b.c0], line),
            },
            c1: Fp6 {
                c0: Fp2::sum_of_three([&b.c0, &xb2, &xa2], line),
                c1: Fp2::sum_of_three([&b.c1, &b.c0, &a.c0], line),
                c2: Fp2::sum_of_three([&b.c2, &b.c1, &a.c1], line),
            },
        }
    }

    /// The power `P^6`, which negates w.
    pub fn conjugate(&self) -> Fp12 {
        Fp12 {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }

    /// The inverse, or zero for zero.
    pub fn invert(&self) -> Fp12 {
        let norm = self.c0.square().sub(&self.c1.square().mul_by_v());
        let inverse = norm.invert();
        Fp12 {
            c0: self.c0.mul(&inverse),
            c1: self.c1.neg().mul(&inverse),
        }
    }

    /// The power `P`.
    pub fn frobenius(&self) -> Fp12 {
        let (a, b) = (&self.c0, &self.c1);
        Fp12 {
            c0: Fp6 {
                c0: a.c0.conjugate(),
                c1: a.c1.conjugate().mul(&FROBENIUS[1]),
                c2: a.c2.conjugate().mul(&FROBENIUS[3]),
            },
            c1: Fp6 {
                c0: b.c0.conjugate().mul(&FROBENIUS[0]),
                c1: b.c1.conjugate().mul(&FROBENIUS[2]),
                c2: b.c2.conjugate().mul(&FROBENIUS[4]),
            },
        }
    }

    /// The power `P^2`.
    pub fn frobenius_squared(&self) -> Fp12 {
        let (a, b) = (&self.c0, &self.c1);
        Fp12 {
            c0: Fp6 {
                c0: a.c0,
                c1: a.c1.scale(&FROBENIUS_SQUARED[1]),
                c2: a.c2.scale(&FROBENIUS_SQUARED[3]),
            },
            c1: Fp6 {
                c0: b.c0.scale(&FROBENIUS_SQUARED[0]),
                c1: b.c1.scale(&FROBENIUS_SQUARED[2]),
                c2: b.c2.scale(&FROBENIUS_SQUARED[4]),
            },
        }
    }

    /// The square of an element whose order divides `P^4 - P^2 + 1`. The
    /// result is wrong for others.
    ///
    /// See Granger and Scott, "Faster squaring in the cyclotomic subgroup of
    /// sixth degree extensions". With Fp4 for the extension of Fp2 by w^3,
    /// the element is `a + b w + c w^2`, and its square follows from those of
    /// a, b and c.
    pub fn cyclotomic_square(&self) -> Fp12 {
        let (a0, a1) = square_fp4(&self.c0.c0, &self.c1.c1);
        let (b0, b1) = square_fp4(&self.c1.c0, &self.c0.c2);
        let (c0, c1) = square_fp4(&self.c0.c1, &self.c1.c2);
        Fp12 {
            c0: Fp6 {
                c0: triple_minus(&a0, &self.c0.c0),
                c1: triple_minus(&b0, &self.c0.c1),
                c2: triple_minus(&c0, &self.c0.c2),
            },
            c1: Fp6 {
                c0: triple_plus(&c1.mul_by_xi(), &self.c1.c0),
                c1: triple_plus(&a1, &self.c1.c1),
                c2: triple_plus(&b1, &self.c1.c2),
            },
        }
    }
}

/// The square of `a + b s`, where `s^2` is xi.
fn square_fp4(a: &Fp2, b: &Fp2) -> (Fp2, Fp2) {
    (a.square_plus(&b.mul_by_xi(), b), a.double().mul(b))
}

/// `3 a - 2 b`.
fn triple_minus(a: &Fp2, b: &Fp2) -> Fp2 {
    a.sub(b).double().add(a)
}

/// `3 a + 2 b`.
fn triple_plus(a: &Fp2, b: &Fp2) -> Fp2 {
    a.add(b).double().add(a)
}
