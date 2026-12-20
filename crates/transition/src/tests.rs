// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::math::*;
use crate::shuffle::Shuffle;

#[test]
fn square_roots() {
    for (n, root) in [
        (0, 0),
        (1, 1),
        (3, 1),
        (4, 2),
        (99, 9),
        (100, 10),
        (u64::MAX, u32::MAX as u64),
        ((1 << 62) - 1, (1 << 31) - 1),
    ] {
        assert_eq!(square_root(n), root);
    }
}

#[test]
fn limits() {
    assert!(add(u64::MAX, 1).is_err());
    assert!(subtract(0, 1).is_err());
    assert!(multiply(1 << 32, 1 << 32).is_err());
    assert_eq!(scale(u64::MAX, 6, 10), Ok(u64::MAX / 5 * 3));
    assert!(scale(u64::MAX, 2, 1).is_err());
}

#[test]
fn both_ways_agree() {
    for count in [1, 2, 3, 100, 255, 256, 257, 513, 1000] {
        for rounds in [0, 1, 10, 90] {
            let shuffle = Shuffle::new([count as u8; 32], count, rounds);
            let mut items: Vec<u64> = (0..count).collect();
            shuffle.apply(&mut items);
            for i in 0..count {
                assert_eq!(items[i as usize], shuffle.at(i));
            }
        }
    }
}

#[test]
fn keys_by_index() {
    use crate::Shared;
    use bls::SecretKey;

    let pubkey = |number: u8| {
        let mut secret = [0; 32];
        secret[31] = number;
        SecretKey::from_bytes(&secret)
            .unwrap()
            .public_key()
            .to_bytes()
    };
    let mut shared = Shared::new();
    let (first, second) = (pubkey(1), pubkey(2));
    // Not in order, twice, and with another validator at an index that was seen.
    for (index, pubkey) in [(5, first), (0, second), (5, first), (5, second), (0, first)] {
        let key = shared.key_at(index, &pubkey).unwrap();
        assert_eq!(key.to_bytes(), pubkey);
        assert_eq!(Some(key), shared.key(&pubkey));
    }
    // Bytes that may be no key at all: both ways say the same.
    let mut wrong = first;
    wrong[47] ^= 1;
    let expected = shared.key(&wrong);
    assert_eq!(shared.key_at(5, &wrong), expected);
    assert_eq!(shared.key_at(5, &wrong), expected);
    assert_eq!(shared.key_at(5, &first).unwrap().to_bytes(), first);
}

#[test]
fn many_keys_at_once() {
    use crate::Shared;
    use bls::{PublicKey, SecretKey};

    let pubkey = |number: u16| {
        let mut secret = [0; 32];
        secret[30..].copy_from_slice(&number.to_be_bytes());
        SecretKey::from_bytes(&secret)
            .unwrap()
            .public_key()
            .to_bytes()
    };
    let mut pubkeys: Vec<_> = (1..=600).map(pubkey).collect();
    // One twice, one that is no point of the curve, and one that was seen before.
    pubkeys.push(pubkeys[3]);
    pubkeys.push([0xff; 48]);
    let mut shared = Shared::new();
    assert!(shared.key(&pubkeys[7]).is_some());
    shared.learn_keys(&pubkeys);
    for (index, pubkey) in pubkeys.iter().enumerate() {
        let expected = PublicKey::from_bytes(pubkey);
        assert_eq!(expected.is_some(), index != 601);
        assert_eq!(shared.key(pubkey), expected);
        assert_eq!(shared.key_at(index, pubkey), expected);
        assert_eq!(shared.known_key_at(index, pubkey), Some(expected));
    }
    assert_eq!(shared.known_key_at(0, &pubkeys[1]), None);
    assert_eq!(shared.known_key_at(9999, &pubkeys[1]), None);
}
