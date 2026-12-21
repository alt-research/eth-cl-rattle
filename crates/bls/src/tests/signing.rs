use super::random::Random;
use crate::fr::Fr;
use crate::signing::mul_secret;
use crate::*;

#[test]
fn a_secret_product_is_the_same_as_any_other() {
    let mut random = Random::new(11);
    let mut scalars = vec![Fr::ONE, Fr::ONE.neg(), Fr::from_u64(1 << 60)];
    for small in 2..40 {
        scalars.push(Fr::from_u64(small));
        scalars.push(Fr::from_u64(small).neg());
    }
    for _ in 0..60 {
        scalars.push(random.fr());
    }
    let hash = hash_to_g2(b"a message", b"a suite");
    let g1 = Affine::<Fp>::generator().to_jacobian();
    for scalar in &scalars {
        let number = scalar.number();
        assert_eq!(mul_secret(&hash, &number), hash.mul(&number).to_affine());
        assert_eq!(mul_secret(&g1, &number), g1.mul(&number).to_affine());
        // A point whose z isn't one.
        let other = g1.double();
        assert_eq!(mul_secret(&other, &number), other.mul(&number).to_affine());
    }
}
