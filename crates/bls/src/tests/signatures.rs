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

#[test]
fn sums_of_groups() {
    let mut random = Random::new(23);
    let mut keys = Vec::new();
    for _ in 0..40 {
        keys.push(secret(&mut random).public_key());
    }
    // Twice the same key, and a key with its opposite.
    keys[21] = keys[20];
    keys[31] = PublicKey::from_bytes(&keys[30].point().neg().to_bytes()).unwrap();
    let counts = [0, 1, 7, 12, 0, 2, 8, 2, 8];
    let sums = key_sums(&keys, &counts);
    assert_eq!(sums.len(), counts.len());
    let mut start = 0;
    for (sum, count) in sums.iter().zip(counts) {
        let group = &keys[start..start + count];
        assert_eq!(KeySum::key(&[*sum], &[]), PublicKey::aggregate(group));
        start += count;
    }
    assert_eq!(start, keys.len());
    assert_eq!(KeySum::key(&[sums[7]], &[]), None);

    // A whole group without some of its keys.
    let whole = key_sums(&keys[..20], &[20])[0];
    let parts = key_sums(&keys[..20], &[13, 7]);
    assert_eq!(parts[0].plus(&parts[1]), whole);
    let rest = PublicKey::aggregate(&keys[..13]);
    assert_eq!(KeySum::key(&[whole], &[parts[1]]), rest);
    assert_eq!(KeySum::key(&[whole, parts[0]], &[parts[0], parts[1]]), rest);
    assert_eq!(KeySum::key(&[whole], &[whole]), None);
    assert_eq!(KeySum::key(&[], &[]), None);
    let empty = key_sums(&[], &[0])[0];
    assert_eq!(
        KeySum::key(&[whole, empty], &[empty]),
        PublicKey::aggregate(&keys[..20])
    );
}
