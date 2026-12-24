// The optimal ate pairing, with the points of G2 taken apart into lines
// first.

use crate::constants::MINUS_X;
use crate::curve::Affine;
use crate::field::Ring;
use crate::fp2::Fp2;
use crate::fp12::Fp12;
use crate::g1::G1Affine;
use crate::g2::{G2Affine, mul_by_b};

/// A line through points of the twist, before a point (x, y) of G1 goes in:
/// `constant - by_x x v + by_y y v w`. Factors from Fp2 don't matter, since
/// the final exponentiation removes them.
#[derive(Clone, Copy)]
struct Line {
    constant: Fp2,
    by_x: Fp2,
    by_y: Fp2,
}

/// All lines of Miller's loop for a point of G2. There are none for infinity.
#[derive(Clone)]
pub struct PreparedG2 {
    lines: Vec<Line>,
}

/// A point of the twist as x / z and y / z.
struct Homogeneous {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

impl Homogeneous {
    /// Doubles the point, and gives the tangent that it had. Follows Costello,
    /// Lange and Naehrig, "Faster pairing computations on curves with
    /// high-degree twists".
    fn double(&mut self) -> Line {
        let xx = self.x.square();
        let yy = self.y.square();
        let bzz = mul_by_b(&self.z.square());
        let e = bzz.double().add(&bzz);
        let f = e.double().add(&e);
        let h = self.y.mul(&self.z).double();
        let g = yy.add(&f);
        let ee = e.square().double().double();
        self.x = self.x.mul(&self.y).double().mul(&yy.sub(&f));
        self.y = g.square().sub(&ee.double().add(&ee));
        self.z = yy.mul(&h).double().double();
        Line {
            constant: yy.sub(&e),
            by_x: xx.double().add(&xx),
            by_y: h,
        }
    }

    /// Adds another point, and gives the line through both.
    fn add(&mut self, q: &G2Affine) -> Line {
        let theta = self.y.sub(&q.y.mul(&self.z));
        let lambda = self.x.sub(&q.x.mul(&self.z));
        let line = Line {
            constant: theta.mul_sub(&q.x, &lambda, &q.y),
            by_x: theta,
            by_y: lambda,
        };
        let d = lambda.square();
        let e = d.mul(&lambda);
        let f = self.z.mul(&theta.square());
        let g = self.x.mul(&d);
        let h = e.add(&f).sub(&g.double());
        self.x = lambda.mul(&h);
        self.y = theta.mul_sub(&g.sub(&h), &e, &self.y);
        self.z = self.z.mul(&e);
        line
    }
}

impl PreparedG2 {
    pub fn new(q: &G2Affine) -> PreparedG2 {
        let mut lines = Vec::new();
        if !q.is_infinity() {
            lines.reserve(68);
            let mut t = Homogeneous {
                x: q.x,
                y: q.y,
                z: Fp2::ONE,
            };
            let mut i = 63u32;
            while i > 0 {
                i -= 1;
                lines.push(t.double());
                if (MINUS_X >> i) & 1 == 1 {
                    lines.push(t.add(q));
                }
            }
        }
        PreparedG2 { lines }
    }
}

/// Multiplies `f` by line `at` of every pair. Each point of G1 comes with x
/// negated.
fn multiply_lines(mut f: Fp12, pairs: &[(G1Affine, &PreparedG2)], at: usize) -> Fp12 {
    let mut i = 0;
    while i < pairs.len() {
        let (p, q) = &pairs[i];
        if let Some(line) = q.lines.get(at) {
            let l1 = line.by_x.scale(&p.x);
            let l4 = line.by_y.scale(&p.y);
            f = f.mul_by_line(&line.constant, &l1, &l4);
        }
        i += 1;
    }
    f
}

/// Miller's loop for all pairs at once, so that they share its squarings.
/// Pairs with infinity don't change the result.
///
/// The loop counts to minus x, where the pairing has x, so this is the inverse
/// of the usual result, up to factors that the final exponentiation removes.
fn miller_loop(pairs: &[(G1Affine, &PreparedG2)]) -> Fp12 {
    let mut used = Vec::with_capacity(pairs.len());
    let mut i = 0;
    while i < pairs.len() {
        let (p, q) = pairs[i];
        if !p.is_infinity() && !q.lines.is_empty() {
            let flipped = Affine {
                x: p.x.neg(),
                y: p.y,
            };
            used.push((flipped, q));
        }
        i += 1;
    }
    let mut f = Fp12::ONE;
    if used.is_empty() {
        return f;
    }
    let mut at = 0;
    i = 63;
    while i > 0 {
        i -= 1;
        f = multiply_lines(f.square(), &used, at);
        at += 1;
        if (MINUS_X >> i) & 1 == 1 {
            f = multiply_lines(f, &used, at);
            at += 1;
        }
    }
    f
}

/// An element that conjugation inverts, to the power of the parameter x.
fn power_of_x(f: &Fp12) -> Fp12 {
    let mut result = *f;
    let mut i = 63u32;
    while i > 0 {
        i -= 1;
        result = result.cyclotomic_square();
        if (MINUS_X >> i) & 1 == 1 {
            result = result.mul(f);
        }
    }
    result.conjugate()
}

/// The power `3 (P^12 - 1) / ORDER`.
///
/// Its second part is `(x - 1)^2 (x + P) (x^2 + P^2 - 1) + 3`, from Hayashida,
/// Hayasaka and Teruya, "Efficient final exponentiation via cyclotomic
/// structure for pairings over families of elliptic curves". The factor of
/// three doesn't divide the order, so the pairing stays one.
fn final_power(f: &Fp12) -> Fp12 {
    let first = f.conjugate().mul(&f.invert());
    let f = first.frobenius_squared().mul(&first);
    let a = power_of_x(&f).mul(&f.conjugate());
    let a = power_of_x(&a).mul(&a.conjugate());
    let b = power_of_x(&a).mul(&a.frobenius());
    let c = power_of_x(&power_of_x(&b))
        .mul(&b.frobenius_squared())
        .mul(&b.conjugate());
    c.mul(&f.cyclotomic_square()).mul(&f)
}

/// The product of the pairings of all pairs. The points have to be in their
/// subgroups.
pub fn pairing_product(pairs: &[(G1Affine, &PreparedG2)]) -> Fp12 {
    final_power(&miller_loop(pairs).conjugate())
}

/// Whether the product of the pairings of all pairs is one. The points have
/// to be in their subgroups.
pub fn pairing_check(pairs: &[(G1Affine, &PreparedG2)]) -> bool {
    final_power(&miller_loop(pairs)) == Fp12::ONE
}
