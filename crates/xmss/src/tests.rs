// Signatures that the consensus specs' own code made.

use crate::verify::digits;
use crate::{CHAINS, MESSAGE, NODE, PUBLIC_KEY, SIGNATURE, leaf_of, verify};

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
