// The quadratic extension of the base field, by a root u of minus one.

use crate::field::{Field, Ring};
use crate::fp::Fp;

/// `c0 + c1 u`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

impl Fp2 {
    pub const ZERO: Fp2 = Fp2 {
        c0: Fp::ZERO,
        c1: Fp::ZERO,
    };
    pub const ONE: Fp2 = Fp2 {
        c0: Fp::ONE,
        c1: Fp::ZERO,
    };

    pub fn conjugate(&self) -> Fp2 {
        Fp2 {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }

    pub fn scale(&self, by: &Fp) -> Fp2 {
        Fp2 {
            c0: self.c0.mul(by),
            c1: self.c1.mul(by),
        }
    }

    /// The product with 1 + u, which the higher extensions are built on.
    #[inline(always)]
    pub fn mul_by_xi(&self) -> Fp2 {
        Fp2 {
            c0: self.c0.sub(&self.c1),
            c1: self.c0.add(&self.c1),
        }
    }

    /// `c0^2 + c1^2`.
    pub fn norm(&self) -> Fp {
        Fp::sum_of_products([&self.c0, &self.c1], [&self.c0, &self.c1])
    }

    /// `a[0] * b[0] + a[1] * b[1] + a[2] * b[2]`.
    pub fn sum_of_three(a: [&Fp2; 3], b: [&Fp2; 3]) -> Fp2 {
        let n0 = a[0].c1.loose_neg();
        let n1 = a[1].c1.loose_neg();
        let n2 = a[2].c1.loose_neg();
        Fp2 {
            c0: Fp::sum_of_products(
                [&a[0].c0, &n0, &a[1].c0, &n1, &a[2].c0, &n2],
                [&b[0].c0, &b[0].c1, &b[1].c0, &b[1].c1, &b[2].c0, &b[2].c1],
            ),
            c1: Fp::sum_of_products(
                [&a[0].c0, &a[0].c1, &a[1].c0, &a[1].c1, &a[2].c0, &a[2].c1],
                [&b[0].c1, &b[0].c0, &b[1].c1, &b[1].c0, &b[2].c1, &b[2].c0],
            ),
        }
    }

    /// `a[0] * b[0] + a[1] * b[1]`.
    pub fn sum_of_two(a: [&Fp2; 2], b: [&Fp2; 2]) -> Fp2 {
        let n0 = a[0].c1.loose_neg();
        let n1 = a[1].c1.loose_neg();
        Fp2 {
            c0: Fp::sum_of_products(
                [&a[0].c0, &n0, &a[1].c0, &n1],
                [&b[0].c0, &b[0].c1, &b[1].c0, &b[1].c1],
            ),
            c1: Fp::sum_of_products(
                [&a[0].c0, &a[0].c1, &a[1].c0, &a[1].c1],
                [&b[0].c1, &b[0].c0, &b[1].c1, &b[1].c0],
            ),
        }
    }

    /// `self^2 + a * b`.
    pub fn square_plus(&self, a: &Fp2, b: &Fp2) -> Fp2 {
        let sum = self.c0.loose_add(&self.c1);
        let difference = self.c0.loose_sub(&self.c1);
        let twice = self.c0.loose_add(&self.c0);
        let minus = a.c1.loose_neg();
        Fp2 {
            c0: Fp::sum_of_products([&sum, &a.c0, &minus], [&difference, &b.c0, &b.c1]),
            c1: Fp::sum_of_products([&twice, &a.c0, &a.c1], [&self.c1, &b.c1, &b.c0]),
        }
    }

    /// A square root of an element that has one, given a root of its norm.
    ///
    /// With `s` for that root, `(c0 + s) / 2` or `(c0 - s) / 2` is the square
    /// of the result's first half. Their product is `-c1^2 / 4`, so one power
    /// gives the root of whichever is a square.
    pub fn root_by_norm(&self, norm_root: &Fp) -> Fp2 {
        let mut half = self.c0.add(norm_root).half();
        if half.is_zero() {
            // Then c1 is zero too, and the other sign gives c0 itself.
            half = self.c0;
        }
        let inverse = half.inverse_root();
        let root = half.mul(&inverse);
        let other = self.c1.half().mul(&inverse);
        if root.mul(&inverse) == Fp::ONE {
            Fp2 {
                c0: root,
                c1: other,
            }
        } else {
            Fp2 {
                c0: other,
                c1: root.neg(),
            }
        }
    }

    /// Either square root, if there is one.
    pub fn sqrt(&self) -> Option<Fp2> {
        // The norm of a square is a square.
        let root = self.root_by_norm(&self.norm().sqrt()?);
        if root.square() == *self {
            Some(root)
        } else {
            None
        }
    }

    /// The sign of RFC 9380, section 4.1: the parity of the first half that
    /// isn't zero.
    pub fn is_odd(&self) -> bool {
        if self.c0.is_zero() {
            self.c1.is_odd()
        } else {
            self.c0.is_odd()
        }
    }

    /// Whether this comes after its negation, comparing `c1` first.
    pub fn is_large(&self) -> bool {
        if self.c1.is_zero() {
            self.c0.is_large()
        } else {
            self.c1.is_large()
        }
    }
}

impl Ring for Fp2 {
    fn zero() -> Fp2 {
        Fp2::ZERO
    }

    fn one() -> Fp2 {
        Fp2::ONE
    }

    fn add(&self, other: &Fp2) -> Fp2 {
        Fp2 {
            c0: self.c0.add(&other.c0),
            c1: self.c1.add(&other.c1),
        }
    }

    fn sub(&self, other: &Fp2) -> Fp2 {
        Fp2 {
            c0: self.c0.sub(&other.c0),
            c1: self.c1.sub(&other.c1),
        }
    }

    fn neg(&self) -> Fp2 {
        Fp2 {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
        }
    }

    fn mul(&self, other: &Fp2) -> Fp2 {
        let minus = self.c1.loose_neg();
        Fp2 {
            c0: Fp::sum_of_products([&self.c0, &minus], [&other.c0, &other.c1]),
            c1: Fp::sum_of_products([&self.c0, &self.c1], [&other.c1, &other.c0]),
        }
    }

    fn square(&self) -> Fp2 {
        let sum = self.c0.loose_add(&self.c1);
        let difference = self.c0.loose_sub(&self.c1);
        let twice = self.c0.loose_add(&self.c0);
        Fp2 {
            c0: sum.mul(&difference),
            c1: twice.mul(&self.c1),
        }
    }

    fn mul_sub(&self, a: &Fp2, b: &Fp2, c: &Fp2) -> Fp2 {
        let minus0 = b.c0.loose_neg();
        let minus1 = b.c1.loose_neg();
        let minus = self.c1.loose_neg();
        Fp2 {
            c0: Fp::sum_of_products(
                [&self.c0, &minus, &minus0, &b.c1],
                [&a.c0, &a.c1, &c.c0, &c.c1],
            ),
            c1: Fp::sum_of_products(
                [&self.c0, &self.c1, &minus0, &minus1],
                [&a.c1, &a.c0, &c.c1, &c.c0],
            ),
        }
    }
}

impl Field for Fp2 {
    fn invert(&self) -> Fp2 {
        self.conjugate().scale(&self.norm().invert())
    }
}
