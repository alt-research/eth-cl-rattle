// Inversion in the base field by a binary gcd, several times as fast as a
// power. Follows Pornin, "Optimized binary GCD for modular inversion".

use crate::constants::{P, P_INVERSE, P_INVERT};
use crate::field::Ring;
use crate::fp::Fp;
use crate::limbs::add_row6;

/// How many bits a round takes off the two numbers together, and how many
/// rounds it takes until nothing can be left of them.
const BITS: u32 = 31;
const ROUNDS: usize = 25;

/// Two linear combinations of the numbers a and b, which get the factors
/// `(f, g)`. Each factor is at most 2^31 in size.
struct Step {
    a: (i64, i64),
    b: (i64, i64),
}

/// The low 31 bits of both numbers below their highest 33, counted from the
/// top of the larger one. If both fit into 64 bits, that is all of them.
fn approximate(a: &[u64; 6], b: &[u64; 6]) -> (u64, u64) {
    let mut top = 5;
    while top > 0 && (a[top] | b[top]) == 0 {
        top -= 1;
    }
    if top == 0 {
        return (a[0], b[0]);
    }
    let shift = (a[top] | b[top]).leading_zeros();
    (
        squeeze(a[top], a[top - 1], a[0], shift),
        squeeze(b[top], b[top - 1], b[0], shift),
    )
}

/// The low 31 bits of `low`, below the highest 33 of `high` and `next` once these are
/// moved up by `shift` bits, which is less than 64.
fn squeeze(high: u64, next: u64, low: u64, shift: u32) -> u64 {
    let mask = (1u64 << BITS) - 1;
    // This moves by 63 - shift bits.
    let below = (next >> 1).wrapping_shr(!shift);
    (high.wrapping_shl(shift) | below) & !mask | low & mask
}

/// Runs `BITS` steps of the binary gcd on the approximations.
///
/// A step makes x even by taking y off if it is odd, after a swap if y is the
/// larger one, and halves x. The factors are for twice as much with each
/// step, so it is y's that double.
fn steps(a: &[u64; 6], b: &[u64; 6]) -> Step {
    let (mut x, mut y) = approximate(a, b);
    let zeros = x.trailing_zeros().min(BITS);
    x >>= zeros;
    let (mut fx, mut gx, mut fy, mut gy) = (1i64, 0i64, 0i64, 1i64 << zeros);
    let mut left = BITS - zeros;
    while left > 0 {
        if x < y {
            (x, y) = (y, x);
            (fx, fy) = (fy, fx);
            (gx, gy) = (gy, gx);
        }
        // Both are odd, so this is even.
        x = x.wrapping_sub(y);
        fx = fx.wrapping_sub(fy);
        gx = gx.wrapping_sub(gy);
        let zeros = x.trailing_zeros().max(1).min(left);
        x >>= zeros;
        fy <<= zeros;
        gy <<= zeros;
        left -= zeros;
    }
    Step {
        a: (fx, gx),
        b: (fy, gy),
    }
}

/// The size of `a f + b g`, over 2^31, and whether the sum is below zero.
/// Only the low 31 bits may get lost.
fn combine(a: &[u64; 6], b: &[u64; 6], f: i64, g: i64) -> ([u64; 6], bool) {
    let (p0, p) = add_row6(&[0; 6], a, f.unsigned_abs());
    let (q0, q) = add_row6(&[0; 6], b, g.unsigned_abs());
    let p = [p0, p[0], p[1], p[2], p[3], p[4], p[5]];
    let q = [q0, q[0], q[1], q[2], q[3], q[4], q[5]];
    let mut sum = [0u64; 7];
    let mut is_negative = f < 0;
    let mut i = 0;
    let mut carry = false;
    if (f < 0) == (g < 0) {
        while i < 7 {
            (sum[i], carry) = p[i].carrying_add(q[i], carry);
            i += 1;
        }
    } else {
        while i < 7 {
            (sum[i], carry) = p[i].borrowing_sub(q[i], carry);
            i += 1;
        }
        if carry {
            is_negative = !is_negative;
            i = 0;
            carry = false;
            while i < 7 {
                (sum[i], carry) = 0u64.borrowing_sub(sum[i], carry);
                i += 1;
            }
        }
    }
    let mut out = [0u64; 6];
    i = 0;
    while i < 6 {
        out[i] = sum[i] >> BITS | sum[i + 1] << (64 - BITS);
        i += 1;
    }
    (out, is_negative)
}

/// `(u f + v g) / 2^64` modulo `P`.
fn combine_inverses(u: &Fp, v: &Fp, f: i64, g: i64) -> Fp {
    let u = if f < 0 { u.neg() } else { *u };
    let v = if g < 0 { v.neg() } else { *v };
    let (low, rest) = add_row6(&[0; 6], &u.0, f.unsigned_abs());
    let t = [low, rest[0], rest[1], rest[2], rest[3], rest[4]];
    let (low, more) = add_row6(&t, &v.0, g.unsigned_abs());
    let t = [low, more[0], more[1], more[2], more[3], more[4]];
    let (_, mut out) = add_row6(&t, &P, low.wrapping_mul(P_INVERSE));
    out[5] = out[5].wrapping_add(rest[5]).wrapping_add(more[5]);
    Fp::from_twice(&out)
}

/// The inverse, or zero for zero.
pub fn invert(x: &Fp) -> Fp {
    // Always, up to the same power of two: a is u x, and b is v x.
    let (mut a, mut b) = (x.0, P);
    let (mut u, mut v) = (Fp([1, 0, 0, 0, 0, 0]), Fp::ZERO);
    let mut round = 0;
    while round < ROUNDS {
        round += 1;
        if a == [0; 6] {
            // Only v's power of two still has to keep up.
            v = combine_inverses(&Fp::ZERO, &v, 0, 1 << BITS);
            continue;
        }
        let mut step = steps(&a, &b);
        let (next_a, a_flips) = combine(&a, &b, step.a.0, step.a.1);
        let (next_b, b_flips) = combine(&a, &b, step.b.0, step.b.1);
        if a_flips {
            step.a = (step.a.0.wrapping_neg(), step.a.1.wrapping_neg());
        }
        if b_flips {
            step.b = (step.b.0.wrapping_neg(), step.b.1.wrapping_neg());
        }
        let next_u = combine_inverses(&u, &v, step.a.0, step.a.1);
        v = combine_inverses(&u, &v, step.b.0, step.b.1);
        (a, b, u) = (next_a, next_b, next_u);
    }
    // Now b is one, unless x is zero.
    v.mul(&Fp(P_INVERT))
}
