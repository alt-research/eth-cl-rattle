use crate::constants::P;
use crate::fp2::Fp2;
use crate::fp6::Fp6;
use crate::fp12::*;
use crate::tests::random::Random;

fn slow_pow(base: &Fp12, exponent: &[u64]) -> Fp12 {
    let mut result = Fp12::ONE;
    for i in (0..64 * exponent.len()).rev() {
        result = result.square();
        if (exponent[i / 64] >> (i % 64)) & 1 == 1 {
            result = result.mul(base);
        }
    }
    result
}

#[test]
fn laws() {
    let mut random = Random::new(6);
    for _ in 0..20 {
        let (a, b, c) = (random.fp12(), random.fp12(), random.fp12());
        assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));
        assert_eq!(a.square(), a.mul(&a));
        assert_eq!(a.mul(&a.invert()), Fp12::ONE);
        let (l0, l1, l4) = (random.fp2(), random.fp2(), random.fp2());
        let line = Fp12 {
            c0: Fp6 {
                c0: l0,
                c1: l1,
                c2: Fp2::ZERO,
            },
            c1: Fp6 {
                c0: Fp2::ZERO,
                c1: l4,
                c2: Fp2::ZERO,
            },
        };
        assert_eq!(a.mul_by_line(&l0, &l1, &l4), a.mul(&line));
    }
}

#[test]
fn powers() {
    let mut random = Random::new(7);
    let a = random.fp12();
    assert_eq!(a.frobenius(), slow_pow(&a, &P));
    assert_eq!(a.frobenius().frobenius(), a.frobenius_squared());
    let mut sixth = a;
    for _ in 0..6 {
        sixth = sixth.frobenius();
    }
    assert_eq!(sixth, a.conjugate());
    // Into the subgroup where the fast square works.
    let b = a.conjugate().mul(&a.invert());
    let b = b.frobenius_squared().mul(&b);
    assert_eq!(b.cyclotomic_square(), b.square());
    assert_eq!(b.conjugate(), b.invert());
}
