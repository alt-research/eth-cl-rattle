// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::compare::{Difference, MOST, compare_items};
use crate::{
    BeaconState, Capacity, Checkpoint, ConsolidationRequest, FORKS, Fork, PqSignature, Root, Seq,
    Spec, Ssz, Tracked, Validator, encode, shape,
};

fn places(found: &[Difference]) -> Vec<String> {
    found
        .iter()
        .map(|d| format!("{}: {} {}", d.place, d.left, d.right))
        .collect()
}

#[test]
fn says_where_values_differ() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut found = Vec::new();
    let left = Checkpoint::zero(&s);
    let mut right = left;
    left.compare(&right, &s, "", &mut found);
    assert!(found.is_empty());
    right.epoch = 258;
    right.root[31] = 0xab;
    left.compare(&right, &s, "finalized", &mut found);
    let root = format!("0x{}", "0".repeat(64));
    let other = format!("0x{}ab", "0".repeat(62));
    assert_eq!(
        places(&found),
        [
            "finalized.epoch: 0 258".to_string(),
            format!("finalized.root: {root} {other}")
        ]
    );
}

#[test]
fn stops_after_a_few_elements() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut found = Vec::new();
    let left = vec![Validator::zero(&s); 30];
    let mut right = left.clone();
    right.pop();
    for validator in &mut right {
        validator.set_slashed();
    }
    let left: Vec<&Validator> = left.iter().collect();
    let right: Vec<&Validator> = right.iter().collect();
    compare_items(&left, &right, &s, "validators", &mut found);
    let places = places(&found);
    assert_eq!(places.len(), MOST + 2);
    assert_eq!(places[1], "validators[1].slashed: 0 1");
    assert_eq!(places[MOST], "validators, elements that differ: 29 29");
    assert_eq!(places[MOST + 1], "validators, length: 30 29");
}

/// One byte more, and the pages of a list of them take up a quarter more memory.
#[test]
fn a_validator_fills_two_cache_lines() {
    assert_eq!(size_of::<Validator>(), 128);
}

/// Changes a list again and again, and compares it with a plain one, which hashes
/// everything each time. Copies have to keep what they had.
fn change<T, C: Capacity>(s: &Spec, count: usize, item: impl Fn(u64) -> T)
where
    T: Ssz + Clone + PartialEq,
{
    let mut plain: Vec<T> = (0..count as u64).map(&item).collect();
    let mut list: Tracked<T, C> = Tracked::new(plain.clone());
    let mut copies = Vec::new();
    let mut random = 11u64;
    for step in 0..400u64 {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(step);
        let place = (random >> 40) as usize % (plain.len() + 2);
        // A vector's length stays.
        let can_grow = T::fixed_size(s).is_some() && list_can_grow::<C>(s);
        match (random >> 33) % 10 {
            0 if can_grow => {
                list.push(item(step));
                plain.push(item(step));
            }
            1 if can_grow => assert!(list.pop() == plain.pop()),
            2 => {
                let cut = if can_grow { place / 8 } else { 0 };
                plain.drain(..cut.min(plain.len()));
                if let Some(some) = plain.get_mut(place / 2) {
                    *some = item(step);
                }
                list.replace(plain.clone());
            }
            // A cut alone, often at the end of a page, or of everything.
            4 if can_grow => {
                plain.truncate(if step % 2 == 0 {
                    place / 128 * 128
                } else {
                    place
                });
                list.replace(plain.clone());
            }
            5 if can_grow => {
                plain.extend((0..place as u64 + 100).map(&item));
                list.replace(plain.clone());
            }
            3 if step % 9 == 0 => {
                list = Tracked::repeat(item(step), plain.len());
                plain = vec![item(step); plain.len()];
            }
            // Several at once, in order or not, of which some may be past the end.
            6 | 7 => {
                let mut places: Vec<usize> = (0..place % 90).map(|i| place / 2 + i * i).collect();
                if step % 4 == 0 {
                    places.reverse();
                }
                let items: Vec<T> = (0..places.len() as u64).map(|i| item(step + i)).collect();
                list.put(&places, &items);
                for (place, item) in places.iter().zip(items) {
                    if let Some(some) = plain.get_mut(*place) {
                        *some = item;
                    }
                }
            }
            _ => {
                assert!(list.get(place) == plain.get(place));
                if let Some(some) = list.get_mut(place) {
                    *some = item(step);
                    plain[place] = item(step);
                }
            }
        }
        if step % 3 == 0 {
            list.refresh(s);
        }
        assert_eq!(list.len(), plain.len());
        let whole: Seq<T, C> = Seq::new(plain.clone());
        assert_eq!(list.root(s), whole.root(s), "step {step}");
        if step % 40 == 0 {
            assert!(encode(s, &list) == encode(s, &whole));
            copies.push((list.clone(), whole));
        }
    }
    for (list, whole) in &mut copies {
        list.refresh(s);
        assert_eq!(list.root(s), whole.root(s));
        assert!(list.to_vec() == whole[..]);
    }
}

fn list_can_grow<C: Capacity>(s: &Spec) -> bool {
    !matches!(C::shape(s), crate::Shape::Vector(_))
}

#[test]
fn lists_remember_the_right_roots() {
    for fork in [Fork::Deneb, Fork::Gloas] {
        let s = Spec::minimal(fork);
        let root = |i: u64| -> Root { [i as u8; 32] };
        change::<u8, shape::Registry>(&s, 3000, |i| i as u8);
        change::<u64, shape::Registry>(&s, 700, |i| i);
        change::<Root, shape::HistoricalRootCount>(&s, 64, root);
        change::<Root, shape::HistoricalRoots>(&s, 90, root);
        change::<Validator, shape::Registry>(&s, 100, |i| Validator {
            effective_balance: i,
            ..Validator::zero(&s)
        });
    }
}

/// A dense replacement commits to rebuilding the tree, even if the list grows before
/// its next refresh. The last, partial page must be included too.
#[test]
fn many_changed_balances_then_more_deposits() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut list: Tracked<u64, shape::Registry> = Tracked::repeat(1, 8193);
    list.refresh(&s);
    let old = list.clone();
    let mut balances = vec![2u64; 8193];
    list.replace(balances.clone());
    assert!(list.chunks_to_hash(&s) > 0);
    balances.resize(150_000, 3);
    list.replace(balances.clone());
    list.refresh(&s);
    let plain: Seq<u64, shape::Registry> = Seq::new(balances);
    assert_eq!(list.root(&s), plain.root(&s));
    assert_eq!(old.get(8192), Some(&1));
}

/// Items are hashed side by side, their public keys as well. Each has to get its own hashes.
#[test]
fn items_hashed_side_by_side_have_their_own_roots() {
    let s = Spec::minimal(Fork::Gloas);
    let key = |i: u64| -> [u8; 48] { std::array::from_fn(|k| (i as usize * 7 + k) as u8) };
    for count in (0..20).chain([255, 256, 257, 600]) {
        // Keys by themselves, as in a sync committee.
        same_roots(&s, count, key);
        same_roots(&s, count, |i| Validator {
            pubkey: key(i),
            effective_balance: i,
            ..Validator::zero(&s)
        });
        // One with two keys, whose tree has a chunk without a field.
        same_roots(&s, count, |i| ConsolidationRequest {
            source_address: [i as u8; 20],
            source_pubkey: key(i),
            target_pubkey: key(i + 1000),
        });
    }
}

/// Signatures are hashed eight at a time. Before Izar they are empty, and nothing keeps a list
/// from having some of another length.
#[test]
fn vectors_hashed_side_by_side_have_their_own_roots() {
    for fork in [Fork::Gloas, Fork::Izar] {
        let s = Spec::minimal(fork);
        let size = if fork == Fork::Izar { 2264 } else { 0 };
        let signature = |i: u64, size: u64| -> PqSignature {
            let bytes = (0..size).map(|k| (i * 31 + k * k + k / 256) as u8);
            Seq::new(bytes.collect())
        };
        for count in (0..20).chain([255, 256, 257, 300]) {
            same_roots(&s, count, |i| signature(i, size));
            for odd in [0, 7, 8, count / 2, count.saturating_sub(1)] {
                for other in [0, 1, 32, 33, 2263, 2265, 5000] {
                    if count < 20 {
                        let size = |i| if i == odd { other } else { size };
                        same_roots(&s, count, |i| signature(i, size(i)));
                    }
                }
            }
        }
        // Vectors of longer numbers, and lists, which no signature is.
        same_roots(&s, 20, |i| -> Seq<u64, shape::PqSignatureSize> {
            Seq::new((0..size).map(|k| k * i + 1).collect())
        });
        same_roots(&s, 20, |i| -> Seq<u8, shape::ExtraData> {
            Seq::new(vec![i as u8; 32])
        });
    }
}

fn same_roots<T: Ssz + PartialEq>(s: &Spec, count: u64, item: impl Fn(u64) -> T) {
    let items: Vec<T> = (0..count).map(item).collect();
    let roots: Vec<Root> = items.iter().map(|item| item.root(s)).collect();
    let items: Seq<T, shape::Registry> = Seq::new(items);
    let roots: Seq<Root, shape::Registry> = Seq::new(roots);
    assert_eq!(items.root(s), roots.root(s), "{count}");
}

#[test]
fn a_change_copies_little() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut list: Tracked<u64, shape::Registry> = Tracked::new((0..100_000).collect());
    list.refresh(&s);
    let mut copy = list.clone();
    *copy.get_mut(5000).unwrap() = 1;
    copy.refresh(&s);
    let shared = list.pages().iter().zip(copy.pages());
    let shared = shared.filter(|(old, new)| std::sync::Arc::ptr_eq(old, new));
    assert_eq!(shared.count(), list.pages().len() - 1);
}

#[test]
fn only_the_items_have_the_same_root() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut list: Tracked<u64, shape::Registry> = Tracked::new((0..100_000).collect());
    list.refresh(&s);
    let mut items = list.only_items();
    *list.get_mut(5000).unwrap() = 1;
    assert_eq!(items.get(5000), Some(&5000));
    items.refresh(&s);
    let plain: Tracked<u64, shape::Registry> = Tracked::new((0..100_000).collect());
    assert_eq!(items.root(&s), plain.root(&s));
    assert!(items == plain && items != list);
}

/// Attesters can't be slashed from the epoch that the network names until Izar.
#[test]
fn slashings_of_attesters_have_a_pause() {
    let mut s = Spec::mainnet(Fork::Fulu);
    for (epoch, can_be) in [
        (0, true),
        (501_247, true),
        (501_248, false),
        (505_600, false),
    ] {
        assert_eq!(s.slashes_attesters(epoch), can_be, "{epoch}");
    }
    s.epochs[Fork::Izar.index()] = 600_000;
    assert!(!s.slashes_attesters(599_999) && s.slashes_attesters(600_000));
    // A network that names no epoch has no pause, whatever its fork.
    let s = Spec::minimal(Fork::Gloas);
    assert!(s.slashes_attesters(0) && s.slashes_attesters(1 << 40));
}

/// Many values at once, as one after the other.
#[test]
fn many_values_are_written_as_each_is() {
    fn check<T: Ssz>(s: &Spec, items: &[T], bytes: impl Fn(&T) -> Vec<u8>) {
        for count in (0..=items.len()).step_by(if items.len() > 100 { 1 } else { 3 }) {
            let mut out = b"ab".to_vec();
            T::write_all(&items[..count], s, &mut out);
            let mut expected = b"ab".to_vec();
            for item in &items[..count] {
                expected.extend(bytes(item));
            }
            assert!(out == expected, "{count} of {}", std::any::type_name::<T>());
        }
    }
    let number = |i: u64| i.wrapping_mul(0x0123_4567_89ab_cdef);
    let s = Spec::minimal(Fork::Electra);
    let eights: Vec<u64> = (0..130).map(number).collect();
    check(&s, &eights, |number| number.to_le_bytes().to_vec());
    let twos: Vec<u16> = (0..130).map(|i| number(i) as u16).collect();
    check(&s, &twos, |number| number.to_le_bytes().to_vec());
    let ones: Vec<u8> = (0..130).map(|i| number(i) as u8).collect();
    check(&s, &ones, |number| vec![*number]);

    let mut validators = Vec::new();
    for i in 0..40u64 {
        let mut validator = Validator::zero(&s);
        validator.pubkey = [i as u8 + 1; 48];
        validator.withdrawal_credentials = [i as u8 + 50; 32];
        validator.effective_balance = number(i + 1);
        validator.activation_eligibility_epoch = number(i + 2);
        validator.activation_epoch = number(i + 3);
        validator.exit_epoch = number(i + 4);
        validator.withdrawable_epoch = number(i + 5);
        if i % 3 == 0 {
            validator.set_slashed();
        }
        validators.push(validator);
    }
    // The order of the fields is that of `EarlyValidator`, whose code comes from its declaration.
    check(&s, &validators, |validator| encode(&s, &validator.early()));
    let s = Spec::minimal(*FORKS.last().unwrap());
    check(&s, &validators, |validator| {
        encode(&s, &validator.post_quantum())
    });
}

/// Any part of a state's bytes is the same as in all of them.
#[test]
fn parts_of_a_state() {
    for fork in FORKS {
        let s = Spec::minimal(fork);
        for count in [0u64, 1, 31, 32, 33, 1100] {
            let mut state = BeaconState::zero(&s);
            for i in 0..count {
                let mut validator = Validator::zero(&s);
                validator.pubkey[..8].copy_from_slice(&i.to_le_bytes());
                validator.exit_epoch = i * i;
                state.validators.push(validator);
                state.balances.push(i.wrapping_mul(0x0123_4567_89ab_cdef));
                state.previous_epoch_participation.push(i as u8);
                state.current_epoch_participation.push(!i as u8);
                state.inactivity_scores.push(!i);
            }
            let whole = encode(&s, &state);
            let length = whole.len();
            assert_eq!(state.encoded_length(&s), length);
            let check = |start: usize, count: usize| {
                let mut out = b"ab".to_vec();
                state.encode_part(&s, start, count, &mut out);
                let end = start.saturating_add(count).min(length);
                let expected = whole.get(start..end).unwrap_or(&[]);
                assert!(
                    out[..2] == *b"ab" && out[2..] == *expected,
                    "{count} from {start} of {length}, {}, {} validators",
                    fork.name(),
                    state.validators.len()
                );
            };
            for (start, count) in [(0, 0), (0, length), (0, usize::MAX), (length, 9)] {
                check(start, count);
            }
            check(length - 1, 1);
            check(length + 7, 9);
            check(usize::MAX, usize::MAX);
            let mut random = 11u64;
            for size in [1, 7, 8, 121, 200, 5000, 100_000] {
                for _ in 0..60 {
                    random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                    check(
                        (random >> 30) as usize % length,
                        (random >> 20) as usize % size + 1,
                    );
                }
            }
            for size in [997, 4096] {
                let mut all = Vec::new();
                for i in 0..length.div_ceil(size) {
                    state.encode_part(&s, i * size, size, &mut all);
                }
                assert!(all == whole);
            }
        }
    }
}
