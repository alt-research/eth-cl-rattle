use crate::field::{Field, Ring};
use crate::fp::Fp;
use crate::fp2::*;
use crate::tests::random::Random;

#[test]
fn laws() {
    let mut random = Random::new(3);
    for _ in 0..200 {
        let (a, b, c) = (random.fp2(), random.fp2(), random.fp2());
        let ab = a.mul(&b);
        assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
        assert_eq!(ab.mul(&c), a.mul(&b.mul(&c)));
        assert_eq!(a.square(), a.mul(&a));
        assert_eq!(a.mul_sub(&b, &b, &c), ab.sub(&b.mul(&c)));
        assert_eq!(a.square_plus(&b, &c), a.square().add(&b.mul(&c)));
        let two = ab.add(&b.mul(&c));
        assert_eq!(Fp2::sum_of_two([&a, &b], [&b, &c]), two);
        let three = two.add(&c.mul(&a));
        assert_eq!(Fp2::sum_of_three([&a, &b, &c], [&b, &c, &a]), three);
        assert_eq!(a.mul(&a.invert()), Fp2::ONE);
        let xi = Fp2 {
            c0: Fp::ONE,
            c1: Fp::ONE,
        };
        assert_eq!(a.mul_by_xi(), a.mul(&xi));
    }
}

#[test]
fn roots() {
    let mut random = Random::new(4);
    let mut squares = 0;
    for i in 0..200 {
        let mut a = random.fp2();
        if i % 4 == 1 {
            a.c0 = Fp::ZERO;
        }
        if i % 4 == 2 {
            a.c1 = Fp::ZERO;
        }
        let root = a.square().sqrt().unwrap();
        assert!(root == a || root == a.neg());
        if let Some(root) = a.sqrt() {
            assert_eq!(root.square(), a);
            squares += 1;
        }
    }
    // Elements of the base field always have one, and half of the others.
    assert!(squares > 90 && squares < 160);
    assert_eq!(Fp2::ZERO.sqrt(), Some(Fp2::ZERO));
}
