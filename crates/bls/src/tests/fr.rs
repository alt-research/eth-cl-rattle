use crate::constants::{ORDER, ORDER_RADIX_SQUARED};
use crate::field::{Field, Ring};
use crate::fr::*;
use crate::limbs::write_limb;
use crate::tests::random::Random;

#[test]
fn laws() {
    let mut random = Random::new(2);
    for _ in 0..200 {
        let (a, b, c) = (random.fr(), random.fr(), random.fr());
        assert_eq!(a.add(&b).sub(&b), a);
        assert_eq!(a.sub(&b).add(&b), a);
        assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
        assert_eq!(a.mul_sub(&b, &b, &c), a.mul(&b).sub(&b.mul(&c)));
        assert_eq!(a.mul(&a.invert()), Fr::ONE);
        assert_eq!(Fr::from_bytes(&a.to_bytes()), Some(a));
        assert_eq!(Fr::from_hash(&a.to_bytes()), a);
    }
    assert_eq!(Fr::ZERO.invert(), Fr::ZERO);
    assert_eq!(Fr::from_u64(3).add(&Fr::ONE), Fr::from_u64(4));
}

#[test]
fn numbers_past_the_order() {
    let mut bytes = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        write_limb(&mut bytes, i, ORDER[i]);
        i += 1;
    }
    assert_eq!(Fr::from_bytes(&bytes), None);
    assert_eq!(Fr::from_hash(&bytes), Fr::ZERO);
    bytes[31] += 5;
    assert_eq!(Fr::from_hash(&bytes), Fr::from_u64(5));
    assert_eq!(
        Fr::from_hash(&[255; 32]).add(&Fr::ONE).0,
        ORDER_RADIX_SQUARED
    );
    assert_eq!(Fr::from_slice(&[0; 31]), None);
}
