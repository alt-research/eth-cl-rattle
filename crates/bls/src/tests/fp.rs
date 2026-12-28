use crate::constants::{P, P_MINUS_TWO, P_RADIX, P_RADIX_SQUARED, P_ROOT};
use crate::field::{Field, Ring};
use crate::fp::*;
use crate::invert::invert;
use crate::limbs::{add_row6, is_at_least, read_limb, square6, write_limb};
use crate::tests::random::Random;

#[test]
fn laws() {
    let mut random = Random::new(1);
    for _ in 0..200 {
        let (a, b, c) = (random.fp(), random.fp(), random.fp());
        assert_eq!(a.add(&b).sub(&b), a);
        assert_eq!(a.sub(&b).add(&b), a);
        assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
        assert_eq!(a.mul(&b), b.mul(&a));
        assert_eq!(a.mul_sub(&b, &b, &c), a.mul(&b).sub(&b.mul(&c)));
        assert_eq!(a.mul(&a.invert()), Fp::ONE);
        assert_eq!(a.invert(), a.pow(&P_MINUS_TWO));
        assert_eq!(invert(&a), a.invert());
        assert_eq!(a.add(&a.neg()), Fp::ZERO);
        assert_eq!(a.half().double(), a);
        assert_eq!(Fp::from_bytes(&a.to_bytes()), Some(a));
        let root = a.square().sqrt().unwrap();
        assert!(root == a || root == a.neg());
        assert!(a.is_large() != a.neg().is_large());
        assert!(a.is_odd() != a.neg().is_odd());
    }
    for i in 0..381 {
        let mut limbs = [0; 6];
        limbs[i / 64] = 1 << (i % 64);
        for a in [Fp(limbs), Fp(limbs).neg()] {
            assert_eq!(invert(&a), a.pow(&P_MINUS_TWO));
        }
    }
    assert_eq!(Fp::ZERO.neg(), Fp::ZERO);
    assert_eq!(Fp::ZERO.invert(), Fp::ZERO);
    assert!(!Fp::ZERO.is_large());
}

#[test]
fn the_largest_values_do_not_overflow() {
    let top = Fp(raw_sub(&P, &[1, 0, 0, 0, 0, 0]).0);
    let loose = top.loose_add(&top);
    let square = top.square();
    let mut sum = Fp::ZERO;
    for _ in 0..8 {
        sum = sum.add(&square);
    }
    assert_eq!(Fp::sum_of_products([&top; 8], [&top; 8]), sum);
    assert_eq!(Fp::sum_of_products([&loose; 2], [&loose; 2]), sum);
    assert_eq!(Fp::sum_of_products([&loose; 4], [&top; 4]), sum);
}

/// Squares have to be the same limbs as products, also before the last reduction, for every
/// value below `2 P`. Limbs of ones make the most carries.
#[test]
fn squares_are_products() {
    let mut random = Random::new(3);
    let below = raw_sub(&P, &[1, 0, 0, 0, 0, 0]).0;
    let top = Fp(below).loose_add(&Fp(below));
    let mut values = vec![Fp::ZERO, Fp::ONE, Fp(P), Fp(below), top];
    for ones in 0..64u32 {
        let limb = |i: u32| if ones >> i & 1 == 1 { u64::MAX } else { 0 };
        let last = limb(5) >> 3;
        values.push(Fp([limb(0), limb(1), limb(2), limb(3), limb(4), last]));
    }
    for _ in 0..2_000 {
        let a = random.fp();
        values.push(a);
        values.push(a.loose_add(&Fp(P)));
    }
    for a in values {
        assert!(is_at_least(&top.0, &a.0));
        assert_eq!(a.loose_square(), a.loose_mul(&a));
        assert!(is_at_least(&top.0, &a.loose_square().0));
        assert_eq!(a.square(), a.mul(&a));
    }
}

/// `a * a`, as rows of a long multiplication.
fn slow_square(a: &[u64; 6]) -> ([u64; 6], [u64; 6]) {
    let (mut low, mut high) = ([0; 6], [0; 6]);
    for i in 0..6 {
        (low[i], high) = add_row6(&high, a, a[i]);
    }
    (low, high)
}

/// Also for limbs that no element has. Those at either end of their range make carries that
/// go through many limbs, which other numbers hardly ever do.
#[test]
fn squares_of_any_limbs() {
    let edges = [0, 1, 2, 1 << 32, 1 << 63, u64::MAX - 1, u64::MAX];
    let count = edges.len();
    for i in 0..count.pow(6) {
        let mut a = [0; 6];
        let mut rest = i;
        for limb in &mut a {
            *limb = edges[rest % count];
            rest /= count;
        }
        assert_eq!(square6(&a), slow_square(&a));
    }
    let mut random = Random::new(4);
    for i in 0..100_000 {
        let mut a = [0; 6];
        let bytes = [random.bytes(), random.bytes()].concat();
        for (at, limb) in a.iter_mut().enumerate() {
            // Some limbs are at the ends here, too.
            let any = read_limb(&bytes, at);
            *limb = if i >> at & 1 == 0 {
                any
            } else {
                edges[(any % count as u64) as usize]
            };
        }
        assert_eq!(square6(&a), slow_square(&a));
    }
}

/// A power by multiplying, one bit at a time, with each product reduced.
fn slow_pow(base: &Fp, exponent: &[u64]) -> Fp {
    let mut result = Fp::ONE;
    for bit in (0..64 * exponent.len()).rev() {
        result = result.square();
        if exponent[bit / 64] >> (bit % 64) & 1 == 1 {
            result = result.mul(base);
        }
    }
    result
}

#[test]
fn loose_powers_are_the_powers() {
    let mut random = Random::new(7);
    let top = Fp(raw_sub(&P, &[1, 0, 0, 0, 0, 0]).0);
    let mut bases = vec![Fp::ZERO, Fp::ONE, top, Fp([1, 0, 0, 0, 0, 0])];
    for _ in 0..40 {
        bases.push(random.fp());
    }
    let mut exponents: Vec<Vec<u64>> =
        vec![vec![], vec![0], vec![1], vec![2, 0], vec![u64::MAX; 6]];
    exponents.push(P_MINUS_TWO.to_vec());
    exponents.push(P_ROOT.to_vec());
    for _ in 0..10 {
        let bytes = random.bytes();
        exponents.push(
            (0..4)
                .map(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
                .collect(),
        );
    }
    for base in &bases {
        for exponent in &exponents {
            let power = base.pow(exponent);
            assert_eq!(power, slow_pow(base, exponent));
            // Fully reduced, as `Ring` says.
            assert!(!is_at_least(&power.0, &P));
        }
    }
    // The largest loose value, squared again and again, stays below `2 P`.
    let twice_p = Fp(P).loose_add(&Fp(P));
    let mut loose = top.loose_add(&top);
    for _ in 0..1000 {
        loose = loose.loose_mul(&loose);
        assert!(!is_at_least(&loose.0, &twice_p.0));
    }
}

#[test]
fn numbers() {
    let mut bytes = [0u8; 48];
    let mut i = 0;
    while i < 6 {
        write_limb(&mut bytes, i, P[i]);
        i += 1;
    }
    assert_eq!(Fp::from_bytes(&bytes), None);
    bytes[47] -= 1;
    assert_eq!(Fp::from_bytes(&bytes), Some(Fp::ONE.neg()));
    let mut wide = [0u8; 64];
    wide[15] = 1;
    assert_eq!(Fp::from_wide_bytes(&wide).number(), P_RADIX);
    assert_eq!(Fp::from_wide_bytes(&[255; 64]).add(&Fp::ONE), {
        // 2^512 is 2^384 * 2^128.
        let mut power = Fp(P_RADIX_SQUARED);
        for _ in 0..128 {
            power = power.double();
        }
        power
    });
}
