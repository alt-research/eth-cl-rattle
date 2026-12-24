// Trees made on several threads have to be the trees of one thread: the same root, and the
// same roots after later changes, which only hash the paths to them.

use crate::trees::{flags, numbers, old_roots, roots, validators};
use crate::{
    FEWEST_CHUNKS, FEWEST_KEYS, are_signed, check_block, find_places, refresh_state, start_epoch,
    sums_of,
};
use bls::{SecretKey, SignatureSet};
use transition::{PqCheck, Shared, Step, Totals, Unchecked};
use types::shape::{HistoricalRoots, RandaoMixes, Registry};
use types::{Aside, BeaconState, Capacity, Fork, PqSignature, Root, Spec, Ssz, Tracked, Validator};

fn spec() -> Spec {
    Spec::mainnet(Fork::Fulu)
}

/// One where the state's lists have binary trees, and one where they are progressive.
fn specs() -> [Spec; 2] {
    [spec(), Spec::mainnet(Fork::Gloas)]
}

/// Something that looks random.
fn mix(i: u64) -> u64 {
    i.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17) ^ i
}

fn root_of(i: u64) -> Root {
    let mut root = [0; 32];
    for (k, word) in root.chunks_mut(8).enumerate() {
        word.copy_from_slice(&mix(i * 4 + k as u64).to_le_bytes());
    }
    root
}

fn validator(i: u64) -> Validator {
    let mut pubkey = [0; 48];
    pubkey[..32].copy_from_slice(&root_of(i));
    Validator {
        pubkey,
        withdrawal_credentials: root_of(i + 1_000_000),
        aside: Aside::default(),
        effective_balance: 32_000_000_000 - (i % 7) * 1_000_000_000,
        activation_eligibility_epoch: i % 5,
        activation_epoch: i % 11,
        exit_epoch: if i % 13 == 0 { 99 } else { u64::MAX },
        withdrawable_epoch: u64::MAX,
    }
}

/// Lengths around the places where trees and pages change shape: powers of two, and where
/// a progressive tree's subtrees begin, for one, four and 32 items in a chunk.
fn lengths(most: usize) -> Vec<usize> {
    let mut lengths: Vec<usize> = (0..70).collect();
    for power in 7..=17 {
        for delta in [-1i64, 0, 1] {
            lengths.push(((1i64 << power) + delta) as usize);
        }
    }
    for k in 2..=9 {
        let start = ((1i64 << (2 * k)) - 1) / 3;
        for per in [1, 4, 32] {
            for delta in [-1i64, 0, 1] {
                lengths.push((start * per + delta) as usize);
            }
        }
    }
    lengths.extend([100, 1000, 3000, 10_000, 33_333, 100_000]);
    lengths.retain(|length| *length <= most);
    lengths
}

/// The root of the items as the definition has it, without a remembered tree.
fn plain_root<T: Ssz + Clone + PartialEq, C: Capacity>(s: &Spec, items: &[T]) -> Root {
    Tracked::<T, C>::new(items.to_vec()).root(s)
}

/// One of the functions that make a type of list's tree on threads.
type OnThreads<T, C> = fn(&Spec, &mut Tracked<T, C>, usize, usize);

fn check<T, C>(s: &Spec, items: &[T], refresh_with: OnThreads<T, C>, change: impl Fn(u64) -> T)
where
    T: Ssz + Clone + PartialEq,
    C: Capacity,
{
    let expected = plain_root::<T, C>(s, items);
    let mut one = Tracked::<T, C>::new(items.to_vec());
    refresh_with(s, &mut one, 1, 1);
    assert_eq!(one.root(s), expected, "one thread, {} items", items.len());
    for threads in [2, 3, 5, 8, 32] {
        let mut many = Tracked::<T, C>::new(items.to_vec());
        refresh_with(s, &mut many, threads, 1);
        assert_eq!(
            many.root(s),
            expected,
            "{threads} threads, {} items",
            items.len()
        );

        // Changes to a copy, which then hashes only their paths.
        let mut copy = many.clone();
        let mut now = items.to_vec();
        let count = now.len() as u64;
        for place in [0, count / 3, count / 2 + 1, count.saturating_sub(1)] {
            if let Some(item) = copy.get_mut(place as usize) {
                *item = change(place);
                now[place as usize] = change(place);
            }
        }
        copy.refresh(s);
        assert_eq!(
            copy.root(s),
            plain_root::<T, C>(s, &now),
            "changed, {threads} threads"
        );
        for i in 0..3 {
            copy.push(change(count + i));
            now.push(change(count + i));
        }
        copy.refresh(s);
        assert_eq!(
            copy.root(s),
            plain_root::<T, C>(s, &now),
            "longer, {threads} threads"
        );
        for _ in 0..5 {
            copy.pop();
            now.pop();
        }
        copy.refresh(s);
        assert_eq!(
            copy.root(s),
            plain_root::<T, C>(s, &now),
            "shorter, {threads} threads"
        );
        // The list it was copied from is as it was.
        assert_eq!(many.root(s), expected);
    }
}

#[test]
fn numbers_have_the_same_root_on_any_number_of_threads() {
    for s in specs() {
        for length in lengths(100_000) {
            let items: Vec<u64> = (0..length as u64).map(mix).collect();
            check::<u64, Registry>(&s, &items, numbers, |i| mix(i) ^ 1);
        }
    }
}

#[test]
fn bytes_have_the_same_root_on_any_number_of_threads() {
    for s in specs() {
        for length in lengths(100_000) {
            let items: Vec<u8> = (0..length as u64).map(|i| mix(i) as u8 & 7).collect();
            check::<u8, Registry>(&s, &items, flags, |i| (i % 8) as u8);
        }
    }
}

#[test]
fn roots_have_the_same_root_on_any_number_of_threads() {
    for s in specs() {
        for length in lengths(33_333) {
            let items: Vec<Root> = (0..length as u64).map(root_of).collect();
            check::<Root, HistoricalRoots>(&s, &items, old_roots, |i| root_of(i + 7));
        }
    }
}

#[test]
fn validators_have_the_same_root_on_any_number_of_threads() {
    for s in specs() {
        for length in lengths(10_000) {
            let items: Vec<Validator> = (0..length as u64).map(validator).collect();
            check::<Validator, Registry>(&s, &items, validators, |i| validator(i + 3));
        }
    }
}

#[test]
fn a_vector_has_the_same_root_on_any_number_of_threads() {
    let s = spec();
    let length = s.epochs_per_historical_vector as usize;
    let items: Vec<Root> = (0..length as u64).map(root_of).collect();
    let expected = plain_root::<Root, RandaoMixes>(&s, &items);
    for threads in [1, 2, 7, 32] {
        let mut mixes = Tracked::<Root, RandaoMixes>::new(items.clone());
        roots(&s, &mut mixes, threads, 1);
        assert_eq!(mixes.root(&s), expected);
    }
}

/// A state with many validators, whose lists are new.
fn state(s: &Spec, count: u64) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.slot = 12_345;
    state
        .validators
        .replace((0..count).map(validator).collect());
    state.balances.replace((0..count).map(mix).collect());
    state
        .inactivity_scores
        .replace((0..count).map(|i| mix(i) % 100).collect());
    state
        .previous_epoch_participation
        .replace((0..count).map(|i| (i % 8) as u8).collect());
    state
        .current_epoch_participation
        .replace((0..count).map(|i| (i % 3) as u8).collect());
    let mixes = (0..s.epochs_per_historical_vector).map(root_of).collect();
    state.randao_mixes.replace(mixes);
    state
}

#[test]
fn a_state_has_the_same_root_on_any_number_of_threads() {
    for fork in [Fork::Phase0, Fork::Altair, Fork::Fulu, Fork::Gloas] {
        let s = Spec::mainnet(fork);
        let count = 40 * FEWEST_CHUNKS as u64;
        let plain = state(&s, count);
        let expected = plain.root(&s);
        for threads in [1, 2, 6, 32] {
            let mut state = plain.clone();
            refresh_state(&s, &mut state, threads);
            assert_eq!(
                state.root(&s),
                expected,
                "{threads} threads, {}",
                fork.name()
            );
            // A block's changes, hashed on one thread.
            let mut changed = plain.clone();
            for i in [0, 17, count - 1] {
                if let Some(balance) = state.balances.get_mut(i as usize) {
                    *balance += 1;
                }
                if let Some(balance) = changed.balances.get_mut(i as usize) {
                    *balance += 1;
                }
            }
            state.refresh(&s);
            assert_eq!(state.root(&s), changed.root(&s));
        }
    }
}

/// The votes of a slot change a flag in most chunks of a list, and those of a few in some.
#[test]
fn many_changes_give_the_same_root_on_any_number_of_threads() {
    for fork in [Fork::Altair, Fork::Gloas] {
        let s = Spec::mainnet(fork);
        let count = 32 * 5 * FEWEST_CHUNKS as u64;
        let mut before = state(&s, count);
        before.refresh(&s);
        for voters in [1000, 1300, 5000, count / 32, count] {
            // Some come twice, and none in order.
            let places: Vec<usize> = (0..voters).map(|i| (mix(i) % count) as usize).collect();
            let vote = |state: &mut BeaconState| {
                for place in &places {
                    *state.current_epoch_participation.get_mut(*place).unwrap() = 7;
                }
                state.balances.push(5);
                state.balances.pop();
            };
            let mut plain = state(&s, count);
            vote(&mut plain);
            let expected = plain.root(&s);
            for threads in [0, 1, 2, 3, 16] {
                let mut after = before.clone();
                vote(&mut after);
                refresh_state(&s, &mut after, threads);
                assert_eq!(
                    after.root(&s),
                    expected,
                    "{voters} voters, {threads} threads"
                );
                // The new tree is also right for what changes next.
                let mut next = plain.clone();
                for state in [&mut after, &mut next] {
                    *state.current_epoch_participation.get_mut(33).unwrap() = 1;
                }
                after.refresh(&s);
                assert_eq!(after.root(&s), next.root(&s));
            }
        }
    }
}

/// Other threads find the next committees and duties, which changes nothing.
#[test]
fn an_epoch_starts_the_same_on_any_number_of_threads() {
    for fork in [
        Fork::Phase0,
        Fork::Electra,
        Fork::Fulu,
        Fork::Gloas,
        Fork::Heze,
    ] {
        let mut s = Spec::mainnet(fork);
        for i in 0..=fork.index() {
            s.epochs[i] = 0;
        }
        let start = 400 * s.slots_per_epoch;
        for slot in [start - 32, start - 7, start - 1] {
            let mut old = state(&s, 3000);
            for i in 0..3000 {
                let balance = 32_000_000_000 + mix(i) % 1_000_000;
                *old.balances.get_mut(i as usize).unwrap() = balance;
            }
            old.slot = slot;
            let mut expected = old.clone();
            let mut shared = Shared::new();
            let mut step = Step::new(&s, &mut expected, &mut shared);
            step.process_slots(start).unwrap();
            let committees = step.committees(401).unwrap();
            let of_one = committees.members(&s, start + 32, 0);

            for threads in [1, 2, 3, 8, 100] {
                let mut new = old.clone();
                let mut shared = Shared::new();
                let now = start_epoch(&s, &mut new, &mut shared, &Totals::unknown(), threads);
                assert_eq!(now, Ok(fork));
                assert!(new == expected, "{} {slot} {threads}", fork.name());
                let mut step = Step::new(&s, &mut new, &mut shared);
                let committees = step.committees(401).unwrap();
                assert_eq!(committees.members(&s, start + 32, 0), of_one);
            }
        }
    }
}

/// Signatures of different keys, each of another message.
fn signatures(count: u64) -> Vec<SignatureSet> {
    let sign = |i: u64| {
        let mut secret = [0; 32];
        secret[24..].copy_from_slice(&(i + 1).to_be_bytes());
        let secret = SecretKey::from_bytes(&secret).unwrap();
        let message = root_of(i);
        let signature = secret.sign(&message).to_bytes();
        SignatureSet::new(&[secret.public_key()], &message, &signature).unwrap()
    };
    (0..count).map(sign).collect()
}

#[test]
fn a_wrong_signature_is_found_on_any_number_of_threads() {
    for count in [0, 1, 2, 5, 6, 7, 15] {
        let right = signatures(count);
        for threads in [0, 1, 2, 3, 5, 32] {
            assert!(are_signed(&right, threads));
            for place in 0..right.len() {
                let mut wrong = right.clone();
                wrong[place].message[0] ^= 1;
                assert!(!are_signed(&wrong, threads), "{place} on {threads}");
            }
        }
        // Two signatures that are changed so that their sum stays the same.
        if count >= 2 {
            let mut swapped = right.clone();
            let last = swapped.len() - 1;
            (swapped[0].signature, swapped[last].signature) =
                (swapped[last].signature, swapped[0].signature);
            for threads in [1, 2, 3, 5, 32] {
                assert!(!are_signed(&swapped, threads));
            }
        }
    }
}

#[test]
fn voters_have_the_same_sums_on_any_number_of_threads() {
    let s = Spec::mainnet(Fork::Fulu);
    let secret = |i: u64| {
        let mut bytes = [0; 32];
        bytes[24..].copy_from_slice(&(i + 1).to_be_bytes());
        SecretKey::from_bytes(&bytes).unwrap()
    };
    // Few keys, which come again and again.
    let keys: Vec<_> = (0..50).map(|i| secret(i).public_key()).collect();
    let count = 4 * FEWEST_KEYS as u64;
    let mut state = state(&s, count);
    let mut validators = Vec::new();
    for i in 0..count {
        let mut validator = validator(i);
        validator.pubkey = keys[(i % 50) as usize].to_bytes();
        validators.push(validator);
    }
    state.validators.replace(validators);
    let mut shared = Shared::new();
    for i in 0..count as usize {
        let pubkey = state.validators.get(i).unwrap().pubkey;
        shared.key_at(i, &pubkey).unwrap();
    }
    let members: Vec<u64> = (0..count).collect();
    let mut groups: Vec<&[u64]> = members.chunks(97).collect();
    groups.insert(3, &[]);
    groups.push(&members[..FEWEST_KEYS * 2]);
    // One that nobody has, so that this group has no sum, and the others do.
    let odd = [5, count + 1, 6];
    groups.insert(20, &odd);
    // The places that several threads find are the ones that using the keys finds.
    for threads in [0, 1, 2, 5, 32] {
        let places = find_places(&shared, state.validators.pages(), threads);
        assert_eq!(places.len(), count as usize);
        let mut again = Shared::new();
        again.learn_keys(&keys.iter().map(|key| key.to_bytes()).collect::<Vec<_>>());
        assert!(again.sums_of(&state.validators, &groups)[0].is_none());
        again.take_places(find_places(&again, state.validators.pages(), threads));
        for i in [0, 1, 49, 50, count as usize - 1] {
            let pubkey = state.validators.get(i).unwrap().pubkey;
            assert_eq!(
                again.known_key_at(i, &pubkey),
                shared.known_key_at(i, &pubkey)
            );
        }
    }
    let expected = shared.sums_of(&state.validators, &groups);
    for (i, sum) in expected.iter().enumerate() {
        assert_eq!(sum.is_none(), i == 20);
    }
    let zero_to_two: Vec<_> = (0..3).map(|i| keys[i]).collect();
    let few = shared.sums_of(&state.validators, &[&[0, 1, 2]]);
    assert_eq!(few, [Some(bls::key_sums(&zero_to_two, &[3])[0])]);
    for threads in [0, 1, 2, 3, 7, 32] {
        let sums = sums_of(&shared, &state.validators, &groups, threads);
        assert!(sums == expected, "{threads} threads");
    }
}

#[test]
fn a_block_needs_both_its_signatures_and_its_root() {
    let s = Spec::mainnet(Fork::Fulu);
    let plain = state(&s, 5_000);
    let root = plain.root(&s);
    for threads in [0, 1, 2, 6] {
        for (is_signed, has_root) in [(true, true), (false, true), (true, false), (false, false)] {
            let mut sets = signatures(8);
            if !is_signed {
                sets[7].message[31] ^= 1;
            }
            let mut unchecked = Unchecked::new(sets, Vec::new(), Vec::new(), root);
            if !has_root {
                unchecked.state_root[0] ^= 1;
            }
            let mut shared = Shared::new();
            let outcome = check_block(&s, &mut plain.clone(), &mut shared, &mut unchecked, threads);
            assert_eq!(outcome.is_ok(), is_signed && has_root, "{threads} threads");
        }
    }
}

#[test]
fn a_wrong_post_quantum_signature_is_found_on_any_number_of_threads() {
    let s = Spec::mainnet(Fork::Izar);
    let plain = state(&s, 100);
    let root = plain.root(&s);
    let mut key = xmss::Key::generate(&[7; xmss::SEED], 3).unwrap();
    let public = key.public_key();
    let mut signed = Vec::new();
    for leaf in 0..5u32 {
        let mut message = [0; 40];
        message[..32].copy_from_slice(&root_of(leaf as u64));
        signed.push(key.sign(leaf, &message).unwrap());
    }
    for threads in [0, 1, 2, 3, 6] {
        // The last time, none is wrong.
        for wrong in 0..=5 {
            let mut checks = Vec::new();
            for (i, signature) in signed.iter().enumerate() {
                let signature = PqSignature::new(signature.clone());
                let message = root_of(if i == wrong { 9 } else { i as u64 });
                checks.push(PqCheck::new(&public, &message, &signature));
            }
            let mut unchecked = Unchecked::new(Vec::new(), Vec::new(), checks, root);
            let mut shared = Shared::new();
            let outcome = check_block(&s, &mut plain.clone(), &mut shared, &mut unchecked, threads);
            assert_eq!(outcome.is_ok(), wrong == 5, "{threads} threads, {wrong}");
        }
    }
}
