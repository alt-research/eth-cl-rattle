use crate::curve::Affine;
use crate::fp::Fp;
use crate::fp2::Fp2;
use crate::signatures::*;
use crate::tests::random::Random;

fn secret(random: &mut Random) -> SecretKey {
    SecretKey::from_bytes(&random.fr().to_bytes()).unwrap()
}

#[test]
fn signatures() {
    let mut random = Random::new(18);
    let (a, b) = (secret(&mut random), secret(&mut random));
    let keys = [a.public_key(), b.public_key()];
    let one = a.sign(b"one").to_bytes();
    assert!(verify(&keys[0], b"one", &one));
    assert!(!verify(&keys[0], b"two", &one));
    assert!(!verify(&keys[1], b"one", &one));
    let both = aggregate(&[one, b.sign(b"one").to_bytes()]).unwrap();
    assert!(fast_aggregate_verify(&keys, b"one", &both));
    assert!(!fast_aggregate_verify(&keys[..1], b"one", &both));
    let mixed = aggregate(&[one, b.sign(b"two").to_bytes()]).unwrap();
    assert!(aggregate_verify(&keys, &[b"one", b"two"], &mixed));
    assert!(!aggregate_verify(&keys, &[b"two", b"one"], &mixed));
    assert!(!aggregate_verify(&keys, &[b"one"], &mixed));
}

#[test]
fn keys_that_cancel() {
    let mut random = Random::new(19);
    let key = secret(&mut random).public_key();
    let minus = PublicKey::from_bytes(&key.point().neg().to_bytes()).unwrap();
    let infinity = Affine::<Fp2>::infinity().to_bytes();
    assert_eq!(PublicKey::aggregate(&[key, minus]), None);
    assert!(!fast_aggregate_verify(&[key, minus], b"x", &infinity));
    assert!(!eth_fast_aggregate_verify(&[key, minus], b"x", &infinity));
    let sum = eth_aggregate_pubkeys(&[key, minus]).unwrap();
    assert_eq!(sum, Affine::<Fp>::infinity().to_bytes());
}

#[test]
fn batches() {
    let mut random = Random::new(20);
    let mut sets = Vec::new();
    for i in 0..20u8 {
        let key = secret(&mut random);
        let message = [i % 13; 32];
        let signature = key.sign(&message).to_bytes();
        sets.push(SignatureSet::new(&[key.public_key()], &message, &signature).unwrap());
        assert!(verify_batch(&sets));
    }
    // Errors that cancel without multipliers.
    let mut swapped = sets.clone();
    swapped[2].signature = sets[15].signature;
    swapped[15].signature = sets[2].signature;
    assert!(!verify_batch(&swapped));
    for i in 0..20 {
        let mut wrong = sets.clone();
        wrong[i].message[5] ^= 1;
        assert!(!verify_batch(&wrong));
        assert!(!verify_batch(&wrong[i..i + 1]));
    }
    assert!(verify_batch(&[]));
}
