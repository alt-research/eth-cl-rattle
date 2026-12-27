use crate::batch::{MANY, PASSES, PASSES_OF_FEW, WORTH_TOGETHER, bucket_of};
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

/// Bytes of some point of the curve that isn't in G1, and isn't infinity.
fn outside(random: &mut Random) -> [u8; 48] {
    loop {
        let mut bytes = random.fp().to_bytes();
        bytes[0] |= 0x80;
        if let Some(point) = Affine::<Fp>::from_bytes_unchecked(&bytes) {
            if !point.is_in_subgroup() {
                return bytes;
            }
        }
    }
}

/// Each of a point's 128 random bits says whether it is in a sum of its own. If two sums had the
/// same bit, the check would miss more than it says.
#[test]
fn each_random_bit_has_a_sum() {
    let mut hashes = [[0u8; 32]; 3];
    for (i, byte) in hashes.iter_mut().flatten().enumerate() {
        *byte = (i * 151 + 7) as u8;
    }
    for point in 0..6 {
        let bytes = &hashes[point / 2][point % 2 * 16..][..16];
        let whole: Vec<usize> = (0..PASSES)
            .map(|pass| bucket_of(&hashes, point, pass, true))
            .collect();
        let halves: Vec<usize> = (0..PASSES_OF_FEW / 2)
            .map(|pass| {
                let low = bucket_of(&hashes, point, pass * 2, false);
                let high = bucket_of(&hashes, point, pass * 2 + 1, false);
                assert!(low < 16 && high < 16);
                low + high * 16
            })
            .collect();
        assert_eq!((whole.len(), halves.len()), (bytes.len(), bytes.len()));
        assert!(whole.iter().zip(bytes).all(|(a, b)| *a == *b as usize));
        assert_eq!(whole, halves);
    }
}

/// Points as proofs of blobs have them, which can be infinity.
#[test]
fn many_points_at_once() {
    let mut random = Random::new(29);
    let infinity = Affine::<Fp>::infinity().to_bytes();
    let mut points: Vec<[u8; 48]> = (0..MANY + 76)
        .map(|_| secret(&mut random).public_key().to_bytes())
        .collect();
    for place in [0, 5, 6, 511, 699] {
        points[place] = infinity;
    }
    let one_by_one = |points: &[[u8; 48]]| -> Option<Vec<Affine<Fp>>> {
        points.iter().map(Affine::<Fp>::from_bytes).collect()
    };
    let few = WORTH_TOGETHER;
    for count in [0, 1, 20, few - 1, few, MANY - 1, MANY, points.len()] {
        let all = Affine::<Fp>::from_bytes_all(&points[..count]);
        assert!(all.is_some());
        assert_eq!(all, one_by_one(&points[..count]));
    }
    assert!(Affine::<Fp>::from_bytes_all(&[infinity; 600]).is_some());
    // The point (0, 2) has order 3, which is the smallest of any point outside G1.
    let mut of_three = [0; 48];
    of_three[0] = 0x80;
    let point = Affine::<Fp>::from_bytes_unchecked(&of_three).unwrap();
    assert!(!point.is_infinity() && !point.is_in_subgroup());
    let triple = point.to_jacobian().double().add_affine(&point);
    assert!(triple.is_infinity());
    for bad in [outside(&mut random), of_three, [0xff; 48]] {
        for count in [20, few, 700, points.len()] {
            for place in [0, 5, count - 1] {
                let mut changed = points[..count].to_vec();
                changed[place] = bad;
                assert_eq!(Affine::<Fp>::from_bytes_all(&changed), None);
            }
        }
        // The sum of three is in G1 again, for the one of order 3.
        for count in [700, points.len()] {
            let mut changed = points[..count].to_vec();
            for place in [100, 200, 300] {
                changed[place] = bad;
            }
            assert_eq!(Affine::<Fp>::from_bytes_all(&changed), None);
        }
    }
}

#[test]
fn many_keys_at_once() {
    let mut random = Random::new(23);
    let key = secret(&mut random).public_key();
    let mut keys: Vec<[u8; 48]> = (0..800)
        .map(|_| secret(&mut random).public_key().to_bytes())
        .collect();
    // The same key and its negative many times, so that buckets double and cancel.
    for _ in 0..150 {
        keys.push(key.to_bytes());
        keys.push(key.point().neg().to_bytes());
    }
    let one_by_one = |keys: &[[u8; 48]]| -> Vec<Option<PublicKey>> {
        keys.iter().map(PublicKey::from_bytes).collect()
    };
    let few = WORTH_TOGETHER;
    for count in [0, 1, 2, few - 1, few, few + 1, 1000, keys.len()] {
        let all = PublicKey::from_bytes_all(&keys[..count]);
        assert!(all.iter().all(Option::is_some));
        assert_eq!(all, one_by_one(&keys[..count]));
    }

    // Infinity, bytes that are no point, and points outside G1, alone and together.
    let infinity = Affine::<Fp>::infinity().to_bytes();
    let nothing = [0xff; 48];
    let wrong = outside(&mut random);
    for (places, bad) in [
        (vec![0], wrong),
        (vec![999], wrong),
        (vec![3, 400, 401, 998], wrong),
        (vec![17], infinity),
        (vec![18], nothing),
    ] {
        let mut changed = keys.clone();
        for place in &places {
            changed[*place] = bad;
        }
        for count in [20, 1000, changed.len()] {
            let all = PublicKey::from_bytes_all(&changed[..count]);
            assert_eq!(all, one_by_one(&changed[..count]));
            for place in &places {
                if *place < count {
                    assert_eq!(all[*place], None);
                }
            }
        }
    }

    // Many different points outside G1, among them some whose sum is in G1.
    let mut changed = keys.clone();
    for place in 0..200 {
        changed[place * 3] = outside(&mut random);
    }
    let minus = Affine::<Fp>::from_bytes_unchecked(&wrong)
        .unwrap()
        .neg()
        .to_bytes();
    changed[1] = wrong;
    changed[2] = minus;
    let all = PublicKey::from_bytes_all(&changed);
    assert_eq!(all, one_by_one(&changed));
    assert_eq!(all.iter().filter(|key| key.is_none()).count(), 202);
}

#[test]
fn keys_come_back_from_their_coordinates() {
    let mut random = Random::new(24);
    let key = secret(&mut random).public_key();
    let other = secret(&mut random).public_key();
    let (bytes, coordinates) = (key.to_bytes(), key.to_coordinates());
    assert_eq!(PublicKey::from_coordinates(&bytes, &coordinates), Some(key));
    // A changed bit of either is noticed, since the point has to lie on the curve and to
    // be compressed to the bytes.
    for bit in 0..96 * 8 {
        let mut changed = coordinates;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            PublicKey::from_coordinates(&bytes, &changed),
            None,
            "bit {bit}"
        );
    }
    for bit in 0..48 * 8 {
        let mut changed = bytes;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            PublicKey::from_coordinates(&changed, &coordinates),
            None,
            "bit {bit}"
        );
    }
    // Another key's point, the other root, and infinity.
    let minus = key.point().neg();
    let mut negative = [0u8; 96];
    negative[..48].copy_from_slice(&minus.x.to_bytes());
    negative[48..].copy_from_slice(&minus.y.to_bytes());
    for wrong in [other.to_coordinates(), negative, [0; 96]] {
        assert_eq!(PublicKey::from_coordinates(&bytes, &wrong), None);
    }
    let infinity = Affine::<Fp>::infinity().to_bytes();
    assert_eq!(PublicKey::from_coordinates(&infinity, &[0; 96]), None);
    // A point outside G1 isn't refused, which is why only keys that passed before may
    // come this way.
    let wrong = outside(&mut random);
    let point = Affine::<Fp>::from_bytes_unchecked(&wrong).unwrap();
    let mut outer = [0u8; 96];
    outer[..48].copy_from_slice(&point.x.to_bytes());
    outer[48..].copy_from_slice(&point.y.to_bytes());
    assert!(PublicKey::from_coordinates(&wrong, &outer).is_some());
    assert_eq!(PublicKey::from_bytes(&wrong), None);
}

#[test]
fn keys_come_back_from_their_half() {
    assert_eq!(std::mem::size_of::<HalfKey>(), 48);
    let mut random = Random::new(25);
    let mut signs = [0, 0];
    for _ in 0..40 {
        let key = secret(&mut random).public_key();
        let bytes = key.to_bytes();
        signs[(bytes[0] >> 5 & 1) as usize] += 1;
        // The key itself, and what decompressing its bytes finds.
        assert_eq!(HalfKey::of(&Some(key)).with(&bytes), Some(key));
        let found = PublicKey::from_bytes(&bytes);
        assert_eq!(HalfKey::of(&found).with(&bytes), Some(key));
    }
    assert!(signs[0] > 5 && signs[1] > 5);
    // Bytes that are no valid key stay so.
    let infinity = Affine::<Fp>::infinity().to_bytes();
    for wrong in [outside(&mut random), infinity, [0; 48], [0xff; 48]] {
        let found = PublicKey::from_bytes(&wrong);
        assert_eq!(found, None);
        assert_eq!(HalfKey::of(&found).with(&wrong), None);
    }
}
