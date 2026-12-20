use crate::constants::{P, P_MINUS_TWO, P_RADIX, P_RADIX_SQUARED};
use crate::field::{Field, Ring};
use crate::fp::*;
use crate::invert::invert;
use crate::limbs::write_limb;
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
