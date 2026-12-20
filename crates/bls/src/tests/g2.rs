use crate::constants::ORDER;
use crate::curve::Affine;
use crate::field::Ring;
use crate::fp2::Fp2;
use crate::g2::*;
use crate::tests::random::Random;

/// The effective cofactor, as RFC 9380 gives it.
const COFACTOR: [u64; 10] = [
    0xe8020005aaa95551,
    0x59894c0adebbf6b4,
    0xe954cbc06689f6a3,
    0x2ec0ec69d7477c1a,
    0x6d82bf015d1212b0,
    0x329c2f178731db95,
    0x9986ff031508ffe1,
    0x88e2a8e9145ad768,
    0x584c6a0ea91b3528,
    0x0bc69f08f2ee75b3,
];

#[test]
fn group_laws() {
    let mut random = Random::new(11);
    let g = Affine::<Fp2>::generator().to_jacobian();
    assert!(g.mul(&ORDER).is_infinity());
    for _ in 0..10 {
        let (a, b) = (random.fr(), random.fr());
        let (p, q) = (g.mul(&a.number()), g.mul(&b.number()));
        let sum = p.add(&q).to_affine();
        assert!(g.mul(&a.add(&b).number()).is_same(&sum));
        assert!(p.add_affine(&q.to_affine()).is_same(&sum));
        assert!(p.double().is_same(&p.add(&p).to_affine()));
        assert!(sum.is_in_subgroup());
        assert_eq!(Affine::<Fp2>::from_bytes(&sum.to_bytes()), Some(sum));
        assert_eq!(sum.psi().psi(), sum.psi_squared());
    }
}

#[test]
fn points_outside_the_subgroup() {
    let mut random = Random::new(12);
    let mut seen = 0;
    while seen < 5 {
        let x = random.fp2();
        let right = x.square().mul(&x).add(&mul_by_b(&Fp2::ONE));
        if let Some(y) = right.sqrt() {
            let p = Affine { x, y };
            let q = p.to_jacobian();
            assert!(!q.mul(&ORDER).is_infinity());
            assert!(!p.is_in_subgroup());
            assert_eq!(Affine::<Fp2>::from_bytes(&p.to_bytes()), None);
            let cleared = q.clear_cofactor().to_affine();
            assert!(cleared.is_in_subgroup());
            assert!(q.mul(&COFACTOR).is_same(&cleared));
            seen += 1;
        }
    }
}
