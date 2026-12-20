use crate::constants::ORDER;
use crate::constants::X_SQUARED;
use crate::curve::Affine;
use crate::field::Ring;
use crate::fp::Fp;
use crate::fr::Fr;
use crate::g1::*;
use crate::tests::random::Random;

#[test]
fn group_laws() {
    let mut random = Random::new(8);
    let g = Affine::<Fp>::generator().to_jacobian();
    assert!(g.mul(&ORDER).is_infinity());
    for _ in 0..20 {
        let (a, b) = (random.fr(), random.fr());
        let (p, q) = (g.mul(&a.number()), g.mul(&b.number()));
        let sum = p.add(&q).to_affine();
        assert!(g.mul_fr(&a.add(&b)).is_same(&sum));
        assert!(p.add_affine(&q.to_affine()).is_same(&sum));
        assert!(p.double().is_same(&p.add(&p).to_affine()));
        assert!(
            p.add_affine(&p.to_affine())
                .is_same(&p.double().to_affine())
        );
        assert!(p.add(&p.neg()).is_infinity());
        assert!(p.add_affine(&p.neg().to_affine()).is_infinity());
        assert!(sum.is_in_subgroup());
        assert_eq!(Affine::<Fp>::from_bytes(&sum.to_bytes()), Some(sum));
    }
    let zero = G1::infinity();
    assert!(zero.double().is_infinity());
    assert!(zero.to_affine().is_infinity());
    assert!(zero.add(&g).is_same(&Affine::<Fp>::generator()));
    assert!(zero.to_affine().is_in_subgroup());
    assert!(g.mul_fr(&Fr::ZERO).is_infinity());
    assert!(g.mul_fr(&Fr::ONE).is_same(&Affine::<Fp>::generator()));
    assert!(
        g.mul_fr(&Fr::ONE.neg())
            .is_same(&Affine::<Fp>::generator().neg())
    );
}

#[test]
fn splits() {
    let mut random = Random::new(9);
    let square = Fr::from_number(&[X_SQUARED as u64, (X_SQUARED >> 64) as u64, 0, 0]);
    let whole = |n: u128| Fr::from_number(&[n as u64, (n >> 64) as u64, 0, 0]);
    let mut tries = vec![Fr::ZERO, Fr::ONE, Fr::ONE.neg(), square, square.neg()];
    tries.push(square.sub(&Fr::ONE));
    for _ in 0..1000 {
        tries.push(random.fr());
    }
    for k in tries {
        let (low, high) = split(&k);
        assert!(low < X_SQUARED && high < X_SQUARED);
        assert_eq!(whole(low).add(&whole(high).mul(&square)), k);
    }
}

#[test]
fn points_outside_the_subgroup() {
    let mut random = Random::new(10);
    let mut seen = 0;
    while seen < 10 {
        let x = random.fp();
        let four = Fp::ONE.double().double();
        if let Some(y) = x.square().mul(&x).add(&four).sqrt() {
            let p = Affine { x, y };
            let expected = p.to_jacobian().mul(&ORDER).is_infinity();
            assert_eq!(p.is_in_subgroup(), expected);
            assert!(!expected);
            assert_eq!(Affine::<Fp>::from_bytes(&p.to_bytes()), None);
            seen += 1;
        }
    }
}
