// Keys and signatures that the consensus specs' own code made, and ours.

use crate::verify::digits;
use crate::{
    CHAINS, Key, MESSAGE, NODE, PART, PUBLIC_KEY, SEED, SIGNATURE, leaf_of, part, parts, verify,
};
use hashes::sha256;

struct Sample {
    leaf: u32,
    message: [u8; MESSAGE],
    key: [u8; PUBLIC_KEY],
    signature: Vec<u8>,
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap();
    (0..hex.len() / 2).map(digit).collect()
}

fn samples() -> Vec<Sample> {
    let text = include_str!("signatures.txt");
    let lines = text.lines().filter(|line| !line.starts_with('#'));
    let read = |line: &str| {
        let parts: Vec<&str> = line.split(' ').collect();
        Sample {
            leaf: parts[0].parse().unwrap(),
            message: bytes(parts[1]).try_into().unwrap(),
            key: bytes(parts[2]).try_into().unwrap(),
            signature: bytes(parts[3]),
        }
    };
    lines.map(read).collect()
}

#[test]
fn the_specs_signatures_are_right() {
    let samples = samples();
    assert_eq!(samples.len(), 5);
    for sample in &samples {
        assert_eq!(sample.signature.len(), SIGNATURE);
        assert_eq!(leaf_of(&sample.signature), Some(sample.leaf));
        assert!(verify(&sample.key, &sample.message, &sample.signature));
    }
}

#[test]
fn a_changed_signature_is_wrong() {
    let sample = &samples()[1];
    // Every byte counts: of the leaf, the random number, the chains and the path.
    for at in 0..SIGNATURE {
        let mut other = sample.signature.clone();
        other[at] ^= 1;
        assert!(!verify(&sample.key, &sample.message, &other), "byte {at}");
    }
    for at in 0..MESSAGE {
        let mut other = sample.message;
        other[at] ^= 0x80;
        assert!(!verify(&sample.key, &other, &sample.signature), "byte {at}");
    }
    for at in 0..PUBLIC_KEY {
        let mut other = sample.key;
        other[at] ^= 4;
        assert!(
            !verify(&other, &sample.message, &sample.signature),
            "byte {at}"
        );
    }
}

#[test]
fn another_length_is_wrong() {
    let sample = &samples()[0];
    let mut long = sample.signature.clone();
    long.push(0);
    assert!(!verify(&sample.key, &sample.message, &long));
    let short = &sample.signature[..SIGNATURE - 1];
    assert!(!verify(&sample.key, &sample.message, short));
    assert!(!verify(&sample.key, &sample.message, &[]));
    assert!(!verify(&[0; PUBLIC_KEY], &[0; MESSAGE], &[0; SIGNATURE]));
    assert_eq!(leaf_of(&[0, 0, 1]), None);
}

#[test]
fn digits_need_the_right_sum() {
    // The sum is 120 on average. It is 160 for about one random number in 75,000, which a
    // signer has to look for.
    let try_one = |i: u32| {
        let mut random = [0; NODE];
        random[..4].copy_from_slice(&i.to_be_bytes());
        digits(&[1; NODE], &[2; NODE], 3, &[4; MESSAGE], &random)
    };
    let found: Vec<[u8; CHAINS]> = (0..1_000_000).filter_map(try_one).collect();
    assert!((3..60).contains(&found.len()), "{}", found.len());
    for digits in &found {
        assert_eq!(digits.iter().map(|digit| *digit as u32).sum::<u32>(), 160);
        assert!(digits.iter().all(|digit| *digit < 4));
    }
}

/// A line of `keys.txt`: a key of the specs' own code, and its signature at a leaf.
struct Made {
    height: u32,
    seed: [u8; SEED],
    leaf: u32,
    message: [u8; MESSAGE],
    key: [u8; PUBLIC_KEY],
    signature: [u8; 32],
    cache: [u8; 32],
}

/// A whole signature in `keys.txt`, of a test key of the specs.
type Whole = (u64, [u8; MESSAGE], [u8; PUBLIC_KEY], Vec<u8>);

fn made() -> (Vec<Made>, Vec<Whole>) {
    let text = include_str!("keys.txt");
    let mut keys = Vec::new();
    let mut whole = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts[0] == "whole" {
            let message = bytes(parts[2]).try_into().unwrap();
            let key = bytes(parts[3]).try_into().unwrap();
            whole.push((parts[1].parse().unwrap(), message, key, bytes(parts[4])));
            continue;
        }
        keys.push(Made {
            height: parts[1].parse().unwrap(),
            seed: bytes(parts[2]).try_into().unwrap(),
            leaf: parts[3].parse().unwrap(),
            message: bytes(parts[4]).try_into().unwrap(),
            key: bytes(parts[5]).try_into().unwrap(),
            signature: bytes(parts[6]).try_into().unwrap(),
            cache: bytes(parts[7]).try_into().unwrap(),
        });
    }
    (keys, whole)
}

/// The seed of a test key of the specs, which is a number.
fn test_seed(number: u64) -> [u8; SEED] {
    let mut seed = [0; SEED];
    seed[24..].copy_from_slice(&number.to_be_bytes());
    seed
}

#[test]
fn keys_and_signatures_are_the_specs() {
    let (made, whole) = made();
    assert_eq!(made.len(), 296);
    let mut key: Option<(([u8; SEED], u32), Key)> = None;
    for one in &made {
        if key.as_ref().map(|(of, _)| *of) != Some((one.seed, one.height)) {
            let new = Key::generate(&one.seed, one.height).unwrap();
            assert_eq!(new.public_key(), one.key, "{}", one.height);
            assert_eq!(sha256(&new.cache()), one.cache, "{}", one.height);
            assert_eq!(new.leaves(), 1 << one.height);
            key = Some(((one.seed, one.height), new));
        }
        let (_, key) = key.as_mut().unwrap();
        let signature = key.sign(one.leaf, &one.message).unwrap();
        assert_eq!(signature.len(), SIGNATURE);
        assert_eq!(
            sha256(&signature),
            one.signature,
            "{} {}",
            one.height,
            one.leaf
        );
        assert!(verify(&one.key, &one.message, &signature));
        // Once more, after other leaves: it is the same.
        assert_eq!(key.sign(one.leaf, &one.message).unwrap(), signature);
    }
    for (number, message, public_key, signature) in whole {
        let mut key = Key::generate(&test_seed(number), 10).unwrap();
        assert_eq!(key.public_key(), public_key);
        let leaf = leaf_of(&signature).unwrap();
        assert_eq!(key.sign(leaf, &message).unwrap(), signature);
    }
}

#[test]
fn a_key_has_only_its_leaves() {
    let mut key = Key::generate(&test_seed(5), 3).unwrap();
    assert!(key.sign(7, &[1; MESSAGE]).is_some());
    assert!(key.sign(8, &[1; MESSAGE]).is_none());
    assert!(key.sign(u32::MAX, &[1; MESSAGE]).is_none());
    assert!(!key.prepare(8));
    assert!(Key::generate(&test_seed(5), 33).is_none());
    assert_eq!(part(&test_seed(5), 3, 1), None);
    assert_eq!(parts(32), 1 << 22);
    assert_eq!(parts(9), 1);
}

#[test]
fn keys_from_parts_and_caches_are_the_same() {
    let seed = test_seed(77);
    let height = 13;
    let all: Vec<_> = (0..parts(height))
        .map(|index| part(&seed, height, index).unwrap())
        .collect();
    let mut first = Key::from_parts(&seed, height, PART, &all).unwrap();
    let message = [9; MESSAGE];
    let signatures: Vec<_> = [0, 1023, 1024, 5000, 8191]
        .iter()
        .map(|leaf| first.sign(*leaf, &message).unwrap())
        .collect();
    let public_key = first.public_key();
    let cache = first.cache();
    assert_eq!(cache.len(), 8 + 8 * NODE);
    // Keeping less, from a level higher up: the signatures are the same.
    for kept in [11, 12, 13, 40] {
        let mut key = Key::from_parts(&seed, height, kept, &all).unwrap();
        assert_eq!(key.public_key(), public_key);
        let mut again = Key::from_cache(&seed, &public_key, &cache, kept, 0).unwrap();
        // The part that it needs first comes from the cache, whichever leaf that is.
        for leaf in [0, 5000, 8191, 8192, u32::MAX] {
            let mut later = Key::from_cache(&seed, &public_key, &cache, kept, leaf).unwrap();
            assert_eq!(later.sign(5000, &message).unwrap(), signatures[3]);
        }
        let higher = key.cache();
        let mut from_higher = Key::from_cache(&seed, &public_key, &higher, 0, 0).unwrap();
        for (leaf, signature) in [0, 1023, 1024, 5000, 8191].iter().zip(&signatures) {
            assert_eq!(
                &key.sign(*leaf, &message).unwrap(),
                signature,
                "{kept} {leaf}"
            );
            assert_eq!(&again.sign(*leaf, &message).unwrap(), signature);
            assert_eq!(&from_higher.sign(*leaf, &message).unwrap(), signature);
        }
    }
    // A cache needs the right seed and public key, and has to be whole.
    assert!(Key::from_cache(&test_seed(78), &public_key, &cache, 10, 0).is_none());
    let mut other = public_key;
    other[NODE] ^= 1;
    assert!(Key::from_cache(&seed, &other, &cache, 10, 0).is_none());
    let mut changed = cache.clone();
    changed[8 + 3 * NODE] ^= 1;
    assert!(Key::from_cache(&seed, &public_key, &changed, 10, 0).is_none());
    assert!(Key::from_cache(&seed, &public_key, &cache[..cache.len() - 1], 10, 0).is_none());
    assert!(Key::from_cache(&seed, &public_key, &cache[..8 + 3 * NODE], 10, 0).is_none());
    assert!(Key::from_parts(&seed, height, 10, &all[1..]).is_none());
    // A small key's cache is checked against its leaves.
    let small = Key::generate(&seed, 4).unwrap();
    let mut changed = small.cache();
    assert!(Key::from_cache(&seed, &small.public_key(), &changed, 0, 0).is_some());
    changed[9] ^= 1;
    assert!(Key::from_cache(&seed, &small.public_key(), &changed, 0, 0).is_none());
}

#[test]
fn changed_signatures_of_ours_are_wrong() {
    let mut key = Key::generate(&test_seed(9), 10).unwrap();
    let public_key = key.public_key();
    let message = [0x5a; MESSAGE];
    let signature = key.sign(600, &message).unwrap();
    assert!(verify(&public_key, &message, &signature));
    for at in 0..SIGNATURE {
        let mut other = signature.clone();
        other[at] ^= 0x10;
        assert!(!verify(&public_key, &message, &other), "byte {at}");
    }
    // The same one-time values at another leaf aren't a signature either.
    let mut moved = signature.clone();
    moved[..4].copy_from_slice(&601u32.to_be_bytes());
    assert!(!verify(&public_key, &message, &moved));
}

/// Writes signatures of ours, and changed ones that `verify` refuses, for the specs' code to
/// check: `XMSS_OUT=file cargo test --release -p xmss -- --ignored write_signatures`.
#[test]
#[ignore]
fn write_signatures() {
    let mut out = String::new();
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state >> 11
    };
    let mut keys = Vec::new();
    for number in 1..=30 {
        keys.push((10, test_seed(number * 1000 + 7)));
    }
    keys.push((12, test_seed(42)));
    keys.push((16, test_seed(43)));
    for (height, seed) in keys {
        let mut key = Key::generate(&seed, height).unwrap();
        let public_key = key.public_key();
        let mut leaves: Vec<u32> = (0..6).map(|_| (next() % (1 << height)) as u32).collect();
        leaves.extend([0, (1 << height) - 1]);
        leaves.sort();
        for leaf in leaves {
            let mut message = [0; MESSAGE];
            for byte in message.iter_mut() {
                *byte = next() as u8;
            }
            let signature = key.sign(leaf, &message).unwrap();
            assert!(verify(&public_key, &message, &signature));
            let line = |kind: &str, signature: &[u8]| {
                format!(
                    "{kind} {height} {leaf} {} {} {}\n",
                    hex(&message),
                    hex(&public_key),
                    hex(signature)
                )
            };
            out.push_str(&line("good", &signature));
            for _ in 0..3 {
                let mut other = signature.clone();
                other[(next() % SIGNATURE as u64) as usize] ^= 1 << (next() % 8);
                assert!(!verify(&public_key, &message, &other));
                out.push_str(&line("changed", &other));
            }
        }
    }
    std::fs::write(std::env::var("XMSS_OUT").unwrap(), out).unwrap();
}

#[test]
fn random_numbers_carry_over() {
    use crate::sign::search;
    // Every try is the one that `digits` would find, also where the last four bytes of the
    // random number carry over, and where all 160 bits do.
    for first in [[0; NODE], [0xff; NODE], {
        let mut near = [0x12; NODE];
        near[16..].copy_from_slice(&[0xff, 0xff, 0xff, 0xf0]);
        near
    }] {
        for leaf in 0..4 {
            let message = [leaf as u8; MESSAGE];
            let tries = search(&[1; NODE], &[2; NODE], leaf, &message, &first).unwrap();
            let mut count = 0;
            let mut random = first;
            loop {
                if digits(&[1; NODE], &[2; NODE], leaf, &message, &random).is_some() {
                    break;
                }
                // One more, big-endian.
                for byte in random.iter_mut().rev() {
                    *byte = byte.wrapping_add(1);
                    if *byte != 0 {
                        break;
                    }
                }
                count += 1;
            }
            assert_eq!(tries, count);
        }
    }
}
