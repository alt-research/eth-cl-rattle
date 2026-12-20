use crate::curve::Affine;
use crate::field::Ring;
use crate::fp::Fp;
use crate::fp2::Fp2;
use crate::fp12::Fp12;
use crate::pairing::*;
use crate::tests::random::Random;

#[test]
fn bilinear() {
    let mut random = Random::new(13);
    let g1 = Affine::<Fp>::generator();
    let g2 = Affine::<Fp2>::generator();
    let prepared = PreparedG2::new(&g2);
    let base = pairing_product(&[(g1, &prepared)]);
    assert!(base != Fp12::ONE);
    for _ in 0..3 {
        let (a, b) = (random.fr(), random.fr());
        let p = g1.to_jacobian().mul_fr(&a).to_affine();
        let q = PreparedG2::new(&g2.to_jacobian().mul(&b.number()).to_affine());
        let ab = g1.to_jacobian().mul_fr(&a.mul(&b)).to_affine();
        let value = pairing_product(&[(p, &q)]);
        assert_eq!(value, pairing_product(&[(ab, &prepared)]));
        assert!(pairing_check(&[(p, &q), (ab.neg(), &prepared)]));
        assert!(!pairing_check(&[(p, &q), (ab, &prepared)]));
        let both = pairing_product(&[(p, &q), (g1, &prepared)]);
        assert_eq!(both, value.mul(&base));
    }
}

#[test]
fn infinity_changes_nothing() {
    let g1 = Affine::<Fp>::generator();
    let nothing = PreparedG2::new(&Affine::infinity());
    let prepared = PreparedG2::new(&Affine::<Fp2>::generator());
    assert!(pairing_check(&[]));
    assert!(pairing_check(&[(g1, &nothing)]));
    assert!(pairing_check(&[(Affine::infinity(), &prepared)]));
    let pairs = [(g1, &nothing), (g1, &prepared), (g1.neg(), &prepared)];
    assert!(pairing_check(&pairs));
    assert!(!pairing_check(&pairs[..2]));
}
