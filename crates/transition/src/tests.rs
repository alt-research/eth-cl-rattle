// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::math::*;
use crate::shuffle::Shuffle;

mod blocks;
mod branches;
mod epochs;
mod finding;
mod registrations;
mod rewards;
mod totals;
mod trust;
mod votes;
mod weights;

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
            let mut items: Vec<u32> = (0..count as u32).collect();
            shuffle.apply(&mut items);
            for i in 0..count {
                assert_eq!(items[i as usize] as u64, shuffle.at(i));
            }
            for first in (0..count).chain([u64::MAX - 20, u64::MAX - 7]) {
                let expected = std::array::from_fn(|i| shuffle.at((first + i as u64) % count));
                assert_eq!(shuffle.eight_from(first), expected);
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

/// Keys that were decompressed in batches, as other threads do it, are the same
/// as those that are decompressed one by one.
#[test]
fn keys_in_batches() {
    use crate::{KeyBatch, Shared};
    use bls::{PublicKey, SecretKey};
    use types::{Aside, Tracked, Validator};

    let mut validators = Vec::new();
    for number in 1..=40u8 {
        let mut secret = [0; 32];
        secret[31] = number;
        // One in four has left, and one is yet to come.
        validators.push(Validator {
            pubkey: SecretKey::from_bytes(&secret)
                .unwrap()
                .public_key()
                .to_bytes(),
            withdrawal_credentials: [0; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: if number == 9 { 11 } else { 0 },
            exit_epoch: if number % 4 == 0 { 5 } else { u64::MAX },
            withdrawable_epoch: u64::MAX,
            aside: Aside::default(),
        });
    }
    validators[2].pubkey = [0xff; 48];
    let mut shared = Shared::new();
    assert!(shared.key(&validators[0].pubkey).is_some());
    let list = Tracked::new(validators.clone());
    let new = shared.new_keys(&list, 10);
    // 40, but for the 10 that left, the one to come, and the one that is known.
    assert_eq!(new.len(), 28);
    assert!(!new.contains(&validators[0].pubkey) && !new.contains(&validators[3].pubkey));
    assert!(!new.contains(&validators[8].pubkey));
    let (left, right) = new.split_at(11);
    for batch in [KeyBatch::of(right), KeyBatch::of(left), KeyBatch::of(&[])] {
        shared.take_keys(&batch);
    }
    assert!(shared.new_keys(&list, 10).is_empty());
    for validator in &validators {
        assert_eq!(
            shared.key(&validator.pubkey),
            PublicKey::from_bytes(&validator.pubkey)
        );
    }
    assert_eq!(shared.key(&[0xff; 48]), None);
}

/// Saved keys come back as they were, and a saved point that isn't the key's is left out,
/// so that the key is decompressed again.
#[test]
fn saved_keys_come_back() {
    use crate::{KeyBatch, Shared};
    use bls::{PublicKey, SecretKey};
    use types::{Aside, Tracked};

    let mut pubkeys = Vec::new();
    for number in 1..=12u8 {
        let mut secret = [0; 32];
        secret[31] = number;
        pubkeys.push(
            SecretKey::from_bytes(&secret)
                .unwrap()
                .public_key()
                .to_bytes(),
        );
    }
    // Bytes that are no key aren't saved.
    pubkeys.push([0xff; 48]);
    let batch = KeyBatch::of(&pubkeys);
    assert_eq!(batch.len(), 13);
    let mut saved = batch.saved();
    assert_eq!(saved.len(), 12);
    // Damage that a checksum would have missed: another key's point, and a changed bit.
    saved[3].1 = saved[4].1;
    saved[7].1[50] ^= 4;
    let back = KeyBatch::of_saved(&saved);
    assert_eq!(back.len(), 10);
    let mut shared = Shared::new();
    shared.take_keys(&back);
    let mut validators = Vec::new();
    for pubkey in &pubkeys {
        validators.push(types::Validator {
            pubkey: *pubkey,
            withdrawal_credentials: [0; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: u64::MAX,
            withdrawable_epoch: u64::MAX,
            aside: Aside::default(),
        });
    }
    let list = Tracked::new(validators);
    // Those that were left out are decompressed again.
    assert_eq!(
        shared.new_keys(&list, 0),
        [pubkeys[3], pubkeys[7], pubkeys[12]]
    );
    for pubkey in &pubkeys {
        assert_eq!(shared.key(pubkey), PublicKey::from_bytes(pubkey));
    }
}

/// Bytes that are no key are kept as none, so that they aren't decompressed again, and push out
/// no key: nothing that is kept is ever pushed out.
#[test]
fn bytes_that_are_no_key_push_out_nothing() {
    use crate::Shared;
    use bls::{PublicKey, SecretKey};

    let mut pubkeys = Vec::new();
    for number in 1..=12u8 {
        let mut secret = [0; 32];
        secret[31] = number;
        let key = SecretKey::from_bytes(&secret).unwrap().public_key();
        pubkeys.push(key.to_bytes());
    }
    let mut shared = Shared::new();
    for pubkey in &pubkeys {
        assert!(shared.key(pubkey).is_some());
    }
    // Points outside G1 or off the curve, and bytes that no point has.
    for i in 0..10_000u32 {
        let mut bytes = [0x80; 48];
        bytes[1..5].copy_from_slice(&i.to_le_bytes());
        if i % 3 == 0 {
            bytes[0] = 0xff;
        }
        assert!(shared.key(&bytes).is_none());
        shared.learn_keys(&[bytes]);
        assert!(shared.key(&bytes).is_none());
    }
    for pubkey in &pubkeys {
        assert_eq!(shared.key(pubkey), PublicKey::from_bytes(pubkey));
    }
}

#[test]
fn a_flat_list_of_balances_picks_the_same() {
    use crate::{Shared, Step};
    use types::{BeaconState, Fork, Spec, Ssz, Validator};

    let s = Spec::mainnet(Fork::Gloas);
    let mut state = BeaconState::zero(&s);
    let increment = s.effective_balance_increment;
    let mut validators = Vec::new();
    for i in 0..5000u64 {
        let mut validator = Validator::zero(&s);
        validator.effective_balance = (i * i % 2049) * increment;
        validators.push(validator);
    }
    state.validators.replace(validators.clone());
    let candidates: Vec<u64> = (0..5000).rev().collect();
    let mut shared = Shared::new();
    let step = Step::new(&s, &mut state, &mut shared);
    let weights = step.weigh().unwrap();
    assert_eq!(weights[60].increments(), 60 * 60 % 2049);
    for shuffles in [false, true] {
        let slow = step.select(&candidates, &[7; 32], 512, shuffles, &[]);
        let fast = step.select(&candidates, &[7; 32], 512, shuffles, &weights);
        assert!(slow.is_ok() && slow == fast);
    }
    // A balance that is no multiple, or too large for the list, and a list that is too short.
    let slow = step.select(&candidates, &[8; 32], 512, false, &[]);
    assert!(slow == step.select(&candidates, &[8; 32], 512, false, &weights[..100]));
    for odd in [increment + 1, 32768 * increment, u64::MAX] {
        validators[4999].effective_balance = odd;
        let mut state = BeaconState::zero(&s);
        state.validators.replace(validators.clone());
        assert!(Step::new(&s, &mut state, &mut shared).weigh().is_none());
    }
}

#[test]
fn lots_are_the_hashes_of_the_seed_and_each_index() {
    use crate::orbit::lots;
    use hashes::{low_word, sha256};
    let seed = sha256(b"seed");
    for count in 0..30u64 {
        let indices: Vec<u64> = (0..count).map(|i| i * i * 0x1_0000_0301).collect();
        let mut expected = Vec::new();
        for index in &indices {
            let mut message = seed.to_vec();
            message.extend(index.to_le_bytes());
            expected.push(low_word(&sha256(&message)));
        }
        assert_eq!(lots(&seed, &indices), expected);
    }
}

#[test]
fn the_orbit_is_drawn_like_one_place_after_another() {
    use crate::constants::DOMAIN_ORBIT;
    use crate::{Shared, Step};
    let mut s = rewards::spec(types::Fork::Izar);
    let mut state = rewards::state(&s);
    for size in [0, 1, 5, 1000] {
        s.orbit_size = size;
        let mut shared = Shared::new();
        let step = Step::new(&s, &mut state, &mut shared);
        let epoch = step.current_epoch();
        let core = vec![7, 1, 30];
        let set = step.with_orbit(epoch, core.clone()).unwrap();
        let mut candidates = step.candidates(epoch);
        candidates.retain(|index| !core.contains(index));
        let total = candidates.len() as u64;
        assert!(total > 5);
        let seed = step.seed(epoch, DOMAIN_ORBIT).unwrap();
        let order = Shuffle::new(seed, total, s.shuffle_round_count);
        let mut expected = Vec::new();
        for i in 0..size.min(total) {
            expected.push(candidates[order.at(i) as usize]);
        }
        expected.sort();
        assert_eq!(set.orbit.to_vec(), expected);
        assert_eq!(set.core.to_vec(), core);
        assert_eq!(set.orbit_candidate_count, total);
    }
}

#[test]
fn who_has_the_most_balance_is_selected_in_the_shuffled_order() {
    use crate::{Shared, Step};
    use types::{BeaconState, Fork, Spec, Ssz, Validator};
    let s = Spec::mainnet(Fork::Gloas);
    let mut state = BeaconState::zero(&s);
    let mut validator = Validator::zero(&s);
    validator.effective_balance = s.max_effective_balance_electra;
    state.validators.replace(vec![validator; 300]);
    let mut shared = Shared::new();
    let step = Step::new(&s, &mut state, &mut shared);
    for count in [1, 7, 8, 13, 300] {
        let candidates: Vec<u64> = (0..count).rev().collect();
        let order = Shuffle::new([7; 32], count, s.shuffle_round_count);
        for size in [1, 8, 30] {
            let mut expected = Vec::new();
            for i in 0..size {
                expected.push(candidates[order.at(i % count) as usize]);
            }
            let selected = step.select(&candidates, &[7; 32], size, true, &[]);
            assert!(selected == Ok(expected));
        }
    }
}
