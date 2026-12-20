use crate::fp2::Fp2;
use crate::fp6::*;
use crate::tests::random::Random;

#[test]
fn laws() {
    let mut random = Random::new(5);
    for _ in 0..50 {
        let (a, b, c) = (random.fp6(), random.fp6(), random.fp6());
        assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
        assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));
        assert_eq!(a.square(), a.mul(&a));
        assert_eq!(a.mul(&a.invert()), Fp6::ONE);
        let v = Fp6 {
            c0: Fp2::ZERO,
            c1: Fp2::ONE,
            c2: Fp2::ZERO,
        };
        assert_eq!(a.mul_by_v(), a.mul(&v));
    }
}
