use crate::constants::{SWU_A, SWU_B, SWU_Z};
use crate::field::{Field, Ring};
use crate::fp2::Fp2;
use crate::hash_to_g2::*;
use crate::tests::random::Random;

fn check(u: &Fp2) {
    let (x, y) = map_to_isogenous(u);
    let right = x.square().add(&SWU_A).mul(&x).add(&SWU_B);
    assert_eq!(y.square(), right);
    assert_eq!(y.is_odd(), u.is_odd());
    // The first candidate, by the formula of the RFC.
    let zu2 = SWU_Z.mul(&u.square());
    let tail = zu2.square().add(&zu2).invert();
    let first = if tail.is_zero() {
        SWU_B.mul(&SWU_Z.mul(&SWU_A).invert())
    } else {
        SWU_B.neg().mul(&SWU_A.invert()).mul(&tail.add(&Fp2::ONE))
    };
    let value = first.square().add(&SWU_A).mul(&first).add(&SWU_B);
    if value.sqrt().is_some() {
        assert_eq!(x, first);
    } else {
        assert_eq!(x, first.mul(&zu2));
    }
}

#[test]
fn maps_to_the_curve() {
    let mut random = Random::new(14);
    for _ in 0..100 {
        check(&random.fp2());
    }
    check(&Fp2::ZERO);
    check(&Fp2::ONE);
}

/// From RFC 9380, section J.10.1.
#[test]
fn empty_message() {
    let tag = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
    let p = hash_to_g2(b"", tag).to_affine();
    let hex: String =
        p.x.c0
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
    assert_eq!(
        hex,
        "0141ebfbdca40eb85b87142e130ab689c673cf60f1a3e98d69335266f30d9b8d\
         4ac44c1038e9dcdd5393faf5c41fb78a"
    );
    assert!(p.is_in_subgroup());
}

/// A tag of more than 255 bytes stands for the hash of it with a prefix, as section 5.3.3
/// of RFC 9380 says. Shorter ones stay as they are.
#[test]
fn long_tags_are_hashed() {
    let message = b"abc";
    let hashed = |tag: &[u8]| {
        let mut whole = b"H2C-OVERSIZE-DST-".to_vec();
        whole.extend_from_slice(tag);
        hashes::sha256(&whole)
    };
    for length in [256, 300, 1000] {
        let tag = vec![b'1'; length];
        let point = hash_to_g2_affine(message, &tag);
        assert_eq!(point, hash_to_g2_affine(message, &hashed(&tag)));
        assert_ne!(point, hash_to_g2_affine(message, &tag[..255]));
    }
    let tag = [b'1'; 255];
    assert_ne!(
        hash_to_g2_affine(message, &tag),
        hash_to_g2_affine(message, &hashed(&tag))
    );
}
