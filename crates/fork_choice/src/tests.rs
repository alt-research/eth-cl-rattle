// The rules from Izar on that the official tests don't reach. Those cover the rest.

use crate::checkpoints::percent_of;
use crate::confirmation::{FastConfirmation, Span, View};
use crate::resting::stays_long;
use crate::store::{CheckpointState, PayloadVote};
use crate::tree::{add_score, pending};
use crate::{Begun, RESTING, Store, Wanted};
use std::sync::Arc;
use transition::{Invalid, Outcome, Rooted, Shared, Step, Totals};
use types::{
    Aside, Attestation, AttestationData, AttesterSlashing, AttestingSet, BeaconBlock, BeaconState,
    Bits, Checkpoint, Extra, FAR_FUTURE, Fork, Memo, PqSignature, Root, Seq, SignedBeaconBlock,
    Spec, Ssz, Validator, ValidatorPqRegistration,
};

const COUNT: u64 = 64;
const BALANCE: u64 = 32_000_000_000;
/// How many the core has.
const CORE: u64 = 40;

/// Minimal with a small core, and Izar from an epoch on.
fn spec(start: u64) -> Spec {
    let mut s = Spec::minimal(Fork::Heze);
    s.epochs = [0; 10];
    s.epochs[Fork::Izar as usize] = start;
    s.core_size = CORE;
    s.orbit_size = 8;
    s.checks_signatures = false;
    s.fork = s.fork_at(0);
    s
}

/// A chain with only its first block, all of whose validators have a new key.
fn store(s: &Spec, change: impl Fn(&mut BeaconState)) -> Store {
    let mut state = BeaconState::zero(s);
    for index in 0..COUNT {
        state.validators.push(Validator {
            pubkey: [index as u8 + 1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: BALANCE,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::new(&Extra {
                pq_pubkey: [index as u8 + 1; 40],
                ..Aside::default().get()
            }),
        });
        state.balances.push(BALANCE);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
        if s.fork < Fork::Izar {
            state
                .validator_pq_registrations
                .push(ValidatorPqRegistration {
                    validator_index: index,
                    pq_data: [index as u8 + 1; 80],
                    target_index: index,
                    sweep_threshold: 0,
                    slot: 0,
                });
        }
    }
    change(&mut state);
    let mut block = BeaconBlock::zero(s);
    block.state_root = state.root(s);
    Store::new(s, state, &block).unwrap()
}

/// Moves the clock to the start of a slot.
fn go_to(store: &mut Store, slot: u64) {
    let time = store.genesis_time_ms + slot * store.s.slot_duration_ms;
    store.on_tick(time);
}

fn counting(store: &mut Store) -> usize {
    let balances = store.balances().unwrap();
    balances.each.iter().filter(|balance| **balance > 0).count()
}

#[test]
fn only_the_core_counts_once_izar_starts() {
    let s = spec(1);
    let mut store = store(&s, |_| {});
    let slots = s.slots_per_epoch;
    go_to(&mut store, slots - 1);
    assert_eq!(counting(&mut store), COUNT as usize);
    assert_eq!(store.counted(&store.justified), store.justified);
    // The justified checkpoint is still the one of the genesis, whose state has no core.
    go_to(&mut store, slots);
    assert_eq!(store.justified.epoch, 0);
    assert_eq!(store.counted(&store.justified).epoch, 1);
    assert_eq!(counting(&mut store), CORE as usize);
    let per_slot = store.balances().unwrap().per_slot;
    assert_eq!(per_slot, CORE * BALANCE / slots);
}

/// A clock that is set back, as a system's clock can be, takes the boost from no block.
#[test]
fn a_clock_that_goes_back_changes_nothing() {
    let s = spec(5);
    let mut store = store(&s, |_| {});
    go_to(&mut store, 5);
    let start = store.time_ms;
    store.on_tick(start + 100);
    store.boosted = Some(0);
    for time in [start - 300, 0, start + 200] {
        store.on_tick(time);
        assert!(store.time_ms >= start + 100);
    }
    assert_eq!(store.boosted, Some(0));
    assert_eq!(store.current_slot(), 5);
}

/// The head is found with this for all blocks at once.
#[test]
fn a_checkpoint_is_found_for_all_blocks_at_once() {
    let s = spec(5);
    let mut number = 1u64;
    let mut draw = move |below: u64| {
        number = number
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (number >> 33) % below
    };
    let (mut with, mut without) = (0, 0);
    for _ in 0..20 {
        let mut store = store(&s, |_| {});
        for i in 1..60u8 {
            // Forks, and empty slots, also at the start of an epoch.
            let parent = store.entries.len() - 1 - draw(4.min(i as u64)) as usize;
            let mut block = BeaconBlock::zero(&s);
            block.slot = store.entries[parent].slot + 1 + draw(3);
            block.parent_root = store.entries[parent].root;
            let state = store.entries[0].state.clone().unwrap();
            let mut entry = store.new_entry([i; 32], &block, state, Some(parent));
            // Someone may have the first block's root and yet no parent.
            if draw(30) == 0 {
                entry.parent = None;
            }
            store.insert(entry);
        }
        for epoch in [0, 1, 2, 3, 5, 9, u64::MAX] {
            for of in 0..store.entries.len() {
                let root = store.entries[of].root;
                let checkpoint = Checkpoint { epoch, root };
                let found = store.all_with_checkpoint(&checkpoint);
                assert_eq!(found.len(), store.entries.len());
                for (place, found) in found.into_iter().enumerate() {
                    assert_eq!(found, store.has_checkpoint(place, &checkpoint), "{place}");
                    if found {
                        with += 1;
                    } else {
                        without += 1;
                    }
                }
            }
        }
    }
    assert!(with > 5000 && without > 5000, "{with} and {without}");
}

/// The official tests pass without this rule, since what is justified builds on what is final.
#[test]
fn the_head_builds_on_the_final_block() {
    let s = spec(5);
    let mut store = store(&s, |_| {});
    go_to(&mut store, 3);
    let block = first_block(&store, 1);
    let state = store.entries[0].state.clone().unwrap();
    let entry = store.new_entry(block.root(&s), &block, state, Some(0));
    store.insert(entry);
    assert_eq!(store.head().unwrap().place, 1);
    for (root, place) in [([9; 32], 0), (store.entries[1].root, 1)] {
        store.finalized = Checkpoint { epoch: 1, root };
        assert_eq!(store.head().unwrap().place, place);
    }
}

#[test]
fn who_is_far_behind_counts_as_the_chain_did() {
    let s = spec(5);
    let mut store = store(&s, |_| {});
    go_to(&mut store, 6 * s.slots_per_epoch);
    assert!(!store.counts_core());
    assert_eq!(counting(&mut store), COUNT as usize);
    store.newest_slot = 3 * s.slots_per_epoch;
    assert!(store.counts_core());
    assert_eq!(counting(&mut store), CORE as usize);
}

fn vote(store: &Store, slot: u64) -> AttestationData {
    let mut data = AttestationData::zero(&store.s);
    data.slot = slot;
    data.beacon_block_root = store.entries[0].root;
    data.target = Checkpoint {
        epoch: store.epoch_of(slot),
        root: store.entries[0].root,
    };
    data
}

#[test]
fn votes_from_before_izar_end_with_it() {
    let s = spec(1);
    let mut store = store(&s, |_| {});
    let mut attestation = Attestation::zero(&s);
    attestation.data = vote(&store, s.slots_per_epoch - 2);
    let refused = "an attestation is from before Izar";
    go_to(&mut store, s.slots_per_epoch - 1);
    let before = store.on_attestation(&attestation, false);
    assert!(before.is_err_and(|invalid| invalid.0 != refused));
    go_to(&mut store, s.slots_per_epoch);
    for is_from_block in [false, true] {
        let after = store.on_attestation(&attestation, is_from_block);
        assert!(after.is_err_and(|invalid| invalid.0 == refused));
    }
}

#[test]
fn slashings_are_checked_with_the_new_keys() {
    let s = spec(1);
    let mut store = store(&s, |_| {});
    let slots = s.slots_per_epoch;
    let izar = s.at(Fork::Izar);
    // Two votes for one epoch, with a new signature or without one.
    let slashing = |signatures: usize| {
        let mut slashing = AttesterSlashing::zero(&izar);
        for attestation in [&mut slashing.attestation_1, &mut slashing.attestation_2] {
            attestation.attesting_indices = Seq::new(vec![3]);
            attestation.data.target.epoch = 1;
            attestation.pq_signatures = Seq::new(vec![PqSignature::zero(&izar); signatures]);
        }
        slashing.attestation_2.data.beacon_block_root = [1; 32];
        slashing
    };
    go_to(&mut store, slots);
    assert!(store.on_attester_slashing(&slashing(0)).is_err());
    assert!(!store.is_equivocating(3));
    store.on_attester_slashing(&slashing(1)).unwrap();
    assert!(store.is_equivocating(3));
}

/// Izar from the genesis on, with a core that has the first ones in one epoch and the last
/// ones in the next.
fn changing_core(s: &Spec) -> Store {
    store(s, |state| {
        let mut sets = Vec::new();
        for (epoch, core) in [(0, 0..CORE), (1, COUNT - CORE..COUNT), (2, 0..CORE)] {
            let mut orbit: Vec<u64> = (0..COUNT).filter(|i| !core.contains(i)).collect();
            orbit.truncate(8);
            sets.push(AttestingSet {
                epoch,
                core: Seq::new(core.collect()),
                orbit: Seq::new(orbit),
                orbit_candidate_count: COUNT - CORE,
            });
        }
        state.attesting_sets = Memo::new(Seq::new(sets));
        let seats = 2 * s.slots_per_epoch as usize;
        state.proposer_lookahead = Seq::new(vec![0; seats]);
    })
}

#[test]
fn a_whole_epoch_can_lack_some_of_the_core() {
    let s = spec(0);
    let slots = s.slots_per_epoch;
    let mut store = changing_core(&s);
    go_to(&mut store, 2 * slots);
    let genesis = store.justified;
    let balances = store.balances_at(&genesis).unwrap();
    let mut view = View::new(&mut store, 0);
    // In its own epoch, all of the core attest, and so does the orbit, which doesn't count.
    assert_eq!(view.members(0, slots - 1).unwrap().len() as u64, CORE + 8);
    let mut span = Span::new(&balances, slots - 1);
    let own = view.weigh(&balances, &mut span, 0).unwrap().all;
    assert_eq!(own, CORE * BALANCE);
    // In the next one, only those attest who are in both cores, or in its orbit.
    let mut span = Span::new(&balances, 2 * slots - 1);
    let next = view.weigh(&balances, &mut span, slots).unwrap().all;
    let both = CORE - (COUNT - CORE);
    assert_eq!(next, (both + 8) * BALANCE);
}

/// However many blocks are looked at, each slot is added up once, and that gives what it gives
/// from the start: all members once, also those who attest in two epochs.
#[test]
fn a_span_counts_each_member_once() {
    let s = spec(FAR_FUTURE);
    let slots = s.slots_per_epoch;
    let mut store = store(&s, |state| {
        for index in 0..COUNT as usize {
            let validator = state.validators.get_mut(index).unwrap();
            validator.effective_balance = BALANCE + index as u64 * 1_000_000_000;
            if index % 9 == 0 {
                validator.set_slashed();
            }
        }
    });
    let mut state = store.entries[0].state.clone().unwrap();
    state.slot = slots;
    let mut block = BeaconBlock::zero(&s);
    block.slot = slots;
    block.parent_root = store.entries[0].root;
    let entry = store.new_entry([7; 32], &block, state, Some(0));
    let head = store.insert(entry);
    go_to(&mut store, 2 * slots - 1);
    store.equivocating = (0..COUNT).map(|index| index % 5 == 0).collect();
    let genesis = store.justified;
    let balances = store.balances_at(&genesis).unwrap();
    let balance = |index: usize| BALANCE + index as u64 * 1_000_000_000;
    assert_eq!(balances.total, (0..COUNT as usize).map(balance).sum());
    assert_eq!(
        (balances.each[9], balances.with_slashed(9)),
        (0, balance(9))
    );
    assert_eq!(balances.with_slashed(COUNT as usize), 0);
    let mut view = View::new(&mut store, head);
    let end = 2 * slots - 2;
    let mut span = Span::new(&balances, end);
    let mut has_twice = false;
    // The earliest slot comes in the middle.
    for start in [end, 9, 12, 3, 5, 1, 4, 13, 0, end + 1] {
        let weight = view.weigh(&balances, &mut span, start).unwrap();
        let members = view.members(start, end).unwrap();
        has_twice |= members.len() < (end + 1 - start) as usize * 8;
        let all: u64 = members.iter().map(|index| balance(*index)).sum();
        let known = members.iter().filter(|index| **index % 5 == 0);
        let known: u64 = known.map(|index| balance(*index)).sum();
        // From the start on, it's a whole epoch.
        let all = if start == 0 { balances.total } else { all };
        assert_eq!((weight.all, weight.known), (all, known), "{start}");
        let again = view.weigh(&balances, &mut Span::new(&balances, end), start);
        assert_eq!(again.unwrap(), weight, "{start}");
    }
    assert!(has_twice);
}

/// Looking for confirmed blocks in each slot leaves no states behind, and takes the balances of
/// the justified checkpoint from the store.
#[test]
fn fast_confirmation_leaves_no_states() {
    let s = spec(FAR_FUTURE);
    let slots = s.slots_per_epoch;
    let mut store = store(&s, |_| ());
    let mut rule = FastConfirmation::new(&store);
    for slot in 1..2 * slots {
        go_to(&mut store, slot);
        let place = store.entries.len() - 1;
        let mut state = store.entries[place].state.clone().unwrap();
        state.slot = slot;
        let mut block = first_block(&store, slot);
        block.parent_root = store.entries[place].root;
        let entry = store.new_entry([slot as u8; 32], &block, state, Some(place));
        let place = store.insert(entry);
        let committee = store.at_block(place, |step| step.slot_committee(slot));
        store.count_votes(&vote(&store, slot), place, &committee.unwrap().unwrap());
        go_to(&mut store, slot + 1);
        rule.on_slot(&mut store).unwrap();
        // The whole committee votes for each block, so it is confirmed at once.
        assert_eq!(rule.confirmed_root, [slot as u8; 32]);
        assert!(store.checkpoint_states.len() <= 1, "{slot}");
        let own = store.balances.as_ref().unwrap();
        assert!(rule.balances.iter().all(|kept| Arc::ptr_eq(kept, own)));
    }
}

#[test]
fn committees_come_from_the_chain_as_it_was() {
    let s = spec(0);
    let slots = s.slots_per_epoch;
    let mut store = changing_core(&s);
    // A later block's state, which only has the committees of later epochs.
    let mut state = store.entries[0].state.clone().unwrap();
    state.slot = 4 * slots;
    let mut sets = state.attesting_sets.to_vec();
    for (set, epoch) in sets.iter_mut().zip([3, 4, 5]) {
        set.epoch = epoch;
    }
    state.attesting_sets = Memo::new(Seq::new(sets));
    let mut block = BeaconBlock::zero(&store.s);
    block.slot = 4 * slots;
    block.parent_root = store.entries[0].root;
    let mut entry = store.new_entry([7; 32], &block, state, Some(0));
    entry.payload = crate::execution::Payload::Valid;
    let head = store.insert(entry);
    go_to(&mut store, 4 * slots + 1);
    assert!(
        store
            .at_block(head, |step| step.slot_committee(slots - 1))
            .unwrap()
            .is_err()
    );
    let mut view = View::new(&mut store, head);
    assert_eq!(view.members(0, slots - 1).unwrap().len() as u64, CORE + 8);
}

/// Applying a block finds who voted in it, and the store keeps that for the block's votes. If
/// another block was applied since, they have to be found again.
#[test]
fn a_block_s_votes_go_to_its_own_voters() {
    let s = spec(FAR_FUTURE);
    let mut store = store(&s, |_| ());
    let mut votes = Vec::new();
    let mut voters = Vec::new();
    for index in 0..2 {
        let committee = store.at_block(0, |step| step.committee(0, index));
        let committee = committee.unwrap().unwrap();
        let mut vote = Attestation::zero(&s);
        vote.committee_bits.set(index as usize, true);
        vote.aggregation_bits = Bits::zeros(committee.len());
        vote.aggregation_bits.set(1, true);
        votes.push(vote);
        voters.push(vec![committee[1]]);
    }
    assert_ne!(voters[0], voters[1]);
    let mut block = BeaconBlock::zero(&s);
    block.slot = 1;
    block.parent_root = store.entries[0].root;
    block.body.attestations = Seq::new(votes);
    let root = block.root(&s);
    let state = store.entries[0].state.clone().unwrap();
    let entry = store.new_entry(root, &block, state, Some(0));
    store.insert(entry);
    let mut given = |kept| {
        store.voters = kept;
        let votes = store.take_votes(&block, true);
        let each = votes.iter().map(|vote| vote.attesting_indices.to_vec());
        (each.collect::<Vec<_>>(), store.voters.is_none())
    };
    assert_eq!(given(None), (voters.clone(), true));
    // What was kept for this block is used as it is.
    let kept = vec![vec![7], vec![8, 9]];
    assert_eq!(given(Some((root, kept.clone()))), (kept.clone(), true));
    assert_eq!(given(Some(([9; 32], kept))), (voters, true));
}

/// Whether votes are moved one by one or all are counted again, the totals are right.
#[test]
fn totals_follow_the_votes() {
    let s = spec(FAR_FUTURE);
    let mut store = store(&s, |_| ());
    for slot in 1..3 {
        let block = first_block(&store, slot);
        let state = store.entries[0].state.clone().unwrap();
        let entry = store.new_entry(block.root(&s), &block, state, Some(0));
        store.insert(entry);
    }
    let balances = store.balances().unwrap().each.clone();
    store.equivocating = vec![false; COUNT as usize];
    store.equivocating[20] = true;
    store.justified_scores().unwrap();
    let mut moved_so_far = 0;
    // The last vote is older than those before it, so it moves nothing.
    for (slot, place, index, many) in [
        (4, 0, 0, false),
        (5, 1, 1, false),
        (6, 2, 0, true),
        (7, 1, 0, false),
        (9, 2, 1, true),
        (8, 0, 0, false),
    ] {
        let mut data = vote(&store, slot);
        data.index = index;
        if many {
            store.moved = 5000;
        }
        let attesters: Vec<u64> = (slot * 2..slot * 2 + 30).collect();
        store.count_votes(&data, place, &attesters);
        assert_eq!(store.tally.is_none(), many);
        let scores = store.justified_scores().unwrap();
        assert_eq!(scores, store.attestation_scores(&balances), "{slot}");
        let all: u64 = scores[0][2];
        assert!(all > moved_so_far || slot == 8);
        moved_so_far = all;
        if many {
            assert_eq!(store.moved, 0);
        }
    }
    // Where a block no longer is, its votes count for nothing.
    let mut message = store.last_message(30).unwrap();
    assert_eq!(message.place(), Some(2));
    message.set_place(None);
    assert_eq!((message.place(), message.slot), (None, 9));
    assert_eq!(size_of_val(&store.messages[30]), 16);
}

#[test]
fn who_signed_twice_counts_for_the_block_even_if_slashed() {
    let s = spec(0);
    let mut store = store(&s, |state| {
        state.attesting_sets = Memo::new(Seq::new(vec![AttestingSet {
            epoch: 0,
            core: Seq::new((0..CORE).collect()),
            orbit: Seq::new((CORE..CORE + 8).collect()),
            orbit_candidate_count: COUNT - CORE,
        }]));
        for index in 0..COUNT as usize {
            state.validators.get_mut(index).unwrap().set_slashed();
        }
    });
    let scores = store.justified_scores().unwrap();
    assert!(store.is_weak(0, &scores).unwrap());
    // With enough votes, nobody has to be looked for.
    let (_, per_slot) = store.justified_balances().unwrap();
    let needed = percent_of(per_slot, s.reorg_head_weight_threshold);
    for (score, is_weak) in [(needed - 1, true), (needed, false)] {
        let mut scores = scores.clone();
        add_score(&mut scores, pending(0), score);
        assert_eq!(store.is_weak(0, &scores), Ok(is_weak));
    }
    let committee = store
        .at_block(0, |step| step.slot_committee(0))
        .unwrap()
        .unwrap();
    // Those in the orbit don't count here either.
    store.equivocating = vec![false; COUNT as usize];
    for member in &committee {
        store.equivocating[*member as usize] = *member >= CORE;
    }
    assert!(store.is_weak(0, &scores).unwrap());
    for member in &committee {
        store.equivocating[*member as usize] = true;
    }
    assert!(!store.is_weak(0, &scores).unwrap());
}

/// Who signed two blocks counts with all of the effective balance that the justified state gives
/// them, also if they weren't active yet then.
#[test]
fn who_signed_twice_counts_even_if_not_active_at_the_justified_checkpoint() {
    let s = spec(FAR_FUTURE);
    let slots = s.slots_per_epoch;
    let late = COUNT / 2;
    let mut store = store(&s, |state| {
        for index in late..COUNT {
            state
                .validators
                .get_mut(index as usize)
                .unwrap()
                .activation_epoch = 1;
        }
    });
    let mut state = store.entries[0].state.clone().unwrap();
    state.slot = slots;
    let mut block = BeaconBlock::zero(&s);
    block.slot = slots;
    block.parent_root = store.entries[0].root;
    let entry = store.new_entry([7; 32], &block, state, Some(0));
    let head = store.insert(entry);
    go_to(&mut store, slots + 1);
    let committee = store
        .at_block(head, |step| step.slot_committee(slots))
        .unwrap()
        .unwrap();
    store.equivocating = vec![false; COUNT as usize];
    let mut count = 0;
    for member in &committee {
        if *member >= late {
            store.equivocating[*member as usize] = true;
            count += 1;
        }
    }
    assert!(count > 0);
    let scores = store.justified_scores().unwrap();
    assert!(!store.is_weak(head, &scores).unwrap());
}

/// A payload that the execution layer called invalid doesn't come back when it says later that
/// it doesn't know, as it does while it syncs.
#[test]
fn an_invalid_payload_stays_invalid() {
    use crate::execution::{Payload, Verdict};
    use types::ExecutionRequests;

    let s = spec(FAR_FUTURE);
    let mut store = store(&s, |_| {});
    store.entries[0].payload = Payload::Optimistic;
    let requests = ExecutionRequests::zero(&s);
    let verdicts = [Verdict::Invalid(None), Verdict::Unknown, Verdict::Valid];
    for verdict in verdicts {
        let outcome = store.on_payload_verdict(0, requests.clone(), verdict);
        assert!(outcome.is_err());
        assert!(!store.has_payload(0));
        assert_eq!(store.entries[0].payload, Payload::Invalid);
    }
}

#[test]
fn a_narrow_majority_does_not_keep_a_payload() {
    let s = spec(0);
    let mut store = store(&s, |_| {});
    let seats = store.entries[0].payload_votes.len();
    assert_eq!(seats as u64, s.ptc_size_izar);
    let root: Root = store.entries[0].root;
    // A block in time that builds on the first one without its payload.
    let mut block = BeaconBlock::zero(&s);
    block.slot = 1;
    block.parent_root = root;
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = [9; 32];
    let state = store.entries[0].state.clone().unwrap();
    let entry = store.new_entry([7; 32], &block, state, Some(0));
    let child = store.insert(entry);
    store.entries[0].payload = crate::execution::Payload::Valid;
    store.boosted = Some(child);
    // More than 40 % of all seats have to lie between those for it and those against it.
    let margin = seats * 40 / 100;
    assert_eq!((seats, margin), (8, 3));
    // The last one is a majority, but only of 5 to 3.
    for (against, is_kept) in [(0, true), (2, true), (3, false)] {
        let mut votes = Vec::new();
        for i in 0..seats {
            votes.push(Some(PayloadVote {
                is_present: i >= against,
                is_available: true,
            }));
        }
        store.entries[0].payload_votes = votes;
        let ahead = seats - 2 * against;
        assert_eq!(ahead > margin, is_kept, "{against}");
        assert!(seats - against > seats / 2);
        assert_eq!(store.should_extend_payload(0), is_kept, "{against}");
    }
}

/// While a node catches up, its head is far behind, and all the epochs up to now would take long.
#[test]
fn no_epoch_is_prepared_far_from_the_head() {
    let s = spec(1);
    for (epochs, is_made) in [(1, true), (3, true), (4, false), (100, false)] {
        let start = epochs * s.slots_per_epoch;
        let mut store = store(&s, |_| {});
        go_to(&mut store, start - 1);
        // From Izar on, this makes the state of Izar's first slot.
        store.head().unwrap();
        let before = store.state_before(0, start).unwrap().1.slot;
        assert!(before < start);
        assert_eq!(store.prepare_epoch(), Ok(is_made), "{epochs}");
        let after = store.state_before(0, start).unwrap().1.slot;
        assert_eq!(after, if is_made { start } else { before }, "{epochs}");
    }
}

/// What the next epoch starts with is made once, and is the same as if a block made it.
#[test]
fn the_next_epoch_is_ready_before_its_first_block() {
    let s = spec(1);
    let start = s.slots_per_epoch;
    let mut store = store(&s, |_| {});
    go_to(&mut store, start - 1);
    let (fork, now, _) = store.state_before(0, start).unwrap();
    assert_eq!((fork, now.slot), (Fork::Heze, 0));

    assert!(store.prepare_epoch().unwrap());
    assert!(!store.prepare_epoch().unwrap());
    let (fork, mut ready, _) = store.state_before(0, start).unwrap();
    assert_eq!((fork, ready.slot), (Fork::Izar, start));
    let mut expected = now.clone();
    let mut shared = Shared::new();
    let mut step = Step::new(&s.at(Fork::Heze), &mut expected, &mut shared);
    step.process_slots(start).unwrap();
    assert!(ready == expected);
    let mut step = Step::new(&s.at(Fork::Izar), &mut ready, &mut shared);
    let root = step.state_root();
    assert_eq!(root, expected.root(&s.at(Fork::Izar)));

    // A block in the old epoch still goes on from the state before, a later one from this.
    assert_eq!(store.state_before(0, start - 1).unwrap().1.slot, 0);
    assert_eq!(store.state_before(0, start + 3).unwrap().1.slot, start);
}

/// The first block of an epoch after the store's only block.
fn first_block(store: &Store, slot: u64) -> BeaconBlock {
    let mut block = BeaconBlock::zero(&store.s.at(store.s.fork_at(slot / store.s.slots_per_epoch)));
    block.slot = slot;
    block.parent_root = store.entries[0].root;
    // It doesn't build on the payload of the block before, which never came.
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = [1; 32];
    block
}

/// Moves a state on to the start of the next epoch, as a node does on two threads.
fn move_on(store: &mut Store, block: &BeaconBlock) {
    let mut ahead = store.epoch_before(block).unwrap();
    let s = store.s.at(ahead.fork);
    let mut step = Step::new(&s, &mut ahead.state, &mut store.shared);
    step.process_slots(store.s.slots_per_epoch).unwrap();
    ahead.fork = step.s.fork;
    store.keep_ahead(ahead);
}

#[test]
fn a_state_made_for_an_empty_first_slot_is_the_checkpoint_s() {
    start_with_an_empty_slot(FAR_FUTURE, Fork::Heze);
}

#[test]
fn a_state_made_for_a_block_in_the_first_slot_goes_into_it() {
    start_with_a_block(FAR_FUTURE, Fork::Heze);
}

/// The same if a fork starts there.
#[test]
fn states_made_ahead_go_into_izar() {
    start_with_an_empty_slot(1, Fork::Izar);
    start_with_a_block(1, Fork::Izar);
}

fn start_with_an_empty_slot(izar: u64, expected_fork: Fork) {
    let s = spec(izar);
    let start = s.slots_per_epoch;
    let mut store = store(&s, |_| {});
    go_to(&mut store, start + 5);
    let block = first_block(&store, start + 2);
    move_on(&mut store, &block);
    // It is there for this block and later ones, but not for one before.
    assert!(store.epoch_before(&block).is_none());
    for (slot, expected) in [(start - 1, 0), (start, start), (start + 2, start)] {
        let (_, state, _) = store.state_before(0, slot).unwrap();
        assert_eq!(state.slot, expected);
    }
    let (fork, state, _) = store.take_state_before(0, start + 2).unwrap();
    assert_eq!((fork, state.slot), (expected_fork, start));
    assert!(store.ahead.is_some());
    let checkpoint = Checkpoint {
        epoch: 1,
        root: store.entries[0].root,
    };
    for _ in 0..2 {
        assert_eq!(store.checkpoint_state(&checkpoint), Ok(0));
        assert!(store.ahead.is_none() && store.checkpoint_states.len() == 1);
        assert!(store.checkpoint_states[0].state == state);
    }
}

fn start_with_a_block(izar: u64, expected_fork: Fork) {
    let s = spec(izar);
    let start = s.slots_per_epoch;
    let mut store = store(&s, |_| {});
    go_to(&mut store, start);
    let block = first_block(&store, start);
    move_on(&mut store, &block);
    let (fork, state, _) = store.take_state_before(0, start).unwrap();
    assert_eq!((fork, state.slot), (expected_fork, start));
    assert!(store.ahead.is_none());
    // Then the next one starts from the block's own state again.
    assert_eq!(store.take_state_before(0, start).unwrap().1.slot, 0);
}

/// Counts a vote of a slot for the genesis block, in a store that may have a state made ahead,
/// for the vote's checkpoint or for another one. `made` states are kept for checkpoints then.
fn count_a_vote(izar: u64, slot: u64, ahead: Option<bool>, made: usize) {
    let s = spec(izar);
    let mut store = store(&s, |_| {});
    go_to(&mut store, slot + 1);
    if let Some(is_for_this) = ahead {
        let block = first_block(&store, slot);
        move_on(&mut store, &block);
        if !is_for_this {
            store.ahead.as_mut().unwrap().checkpoint.root = [9; 32];
        }
    }
    let data = vote(&store, slot);
    let target = data.target;
    let mut attestation = Attestation::zero(&s.at(s.fork_at(target.epoch)));
    attestation.data = data;
    attestation.committee_bits.set(0, true);
    // The committee is looked up in a store of its own, which makes the state.
    let mut other = self::store(&s, |_| {});
    go_to(&mut other, slot + 1);
    let committee = other.at_checkpoint(&target, |step| step.committee(slot, 0));
    let committee = committee.unwrap().unwrap();
    attestation.aggregation_bits = Bits::zeros(committee.len());
    attestation.aggregation_bits.set(1, true);

    let counted = store.on_checked_attestation(&attestation);
    assert_eq!(store.checkpoint_states.len(), made);
    assert_eq!(store.ahead.is_some(), ahead == Some(false));
    if izar == FAR_FUTURE {
        counted.unwrap();
        let voter = committee[1] as usize;
        for validator in 0..COUNT as usize {
            let message = store.last_message(validator);
            assert_eq!(message.is_some(), validator == voter, "{validator}");
        }
        let message = store.last_message(voter).unwrap();
        assert_eq!((message.place(), message.slot), (Some(0), slot));
    }
}

/// A vote of one validator counts for just that one, from the slot after it on. That needs no
/// state, as whoever checked the signature has looked the validator up.
#[test]
fn a_checked_vote_of_one_validator_counts() {
    for izar in [FAR_FUTURE, 1] {
        let s = spec(izar);
        let slot = s.slots_per_epoch + 1;
        let mut store = store(&s, |_| {});
        go_to(&mut store, slot);
        let data = vote(&store, slot);
        let early = store.on_checked_vote(&data, 5);
        let refused = "an attestation can't count before the next slot";
        assert_eq!(early, Err(Invalid(refused)));
        assert!(store.last_message(5).is_none());
        go_to(&mut store, slot + 1);
        store.on_checked_vote(&data, 5).unwrap();
        for validator in 0..COUNT as usize {
            let message = store.last_message(validator);
            assert_eq!(message.is_some(), validator == 5, "{validator}");
        }
        let message = store.last_message(5).unwrap();
        assert_eq!((message.place(), message.slot), (Some(0), slot));
        let mut unknown = data;
        unknown.beacon_block_root = [9; 32];
        assert!(store.on_checked_vote(&unknown, 6).is_err());
    }
}

/// Validators who didn't see an epoch's first block name the one before it as the epoch's start.
/// To count their votes, the state of that start isn't made, unless nothing else will do.
#[test]
fn a_checked_vote_seldom_needs_its_checkpoint_s_state() {
    let slots = Spec::minimal(Fork::Heze).slots_per_epoch;
    count_a_vote(FAR_FUTURE, slots + 1, None, 0);
    // It was made already, and is kept, as the checkpoint can be justified.
    count_a_vote(FAR_FUTURE, slots + 1, Some(true), 1);
    // One was made for another block.
    count_a_vote(FAR_FUTURE, slots + 1, Some(false), 0);
    // The state after the block doesn't know the committees two epochs later.
    count_a_vote(FAR_FUTURE, 2 * slots + 1, None, 1);
}

/// Izar has rules of its own for who votes, so the state after a block from before it won't do.
#[test]
fn a_checked_vote_across_izar_needs_its_checkpoint_s_state() {
    let slots = Spec::minimal(Fork::Heze).slots_per_epoch;
    count_a_vote(1, slots + 1, None, 1);
}

/// Two blocks in a row can each have a state that was made ahead. One is never taken for the
/// other's.
#[test]
fn a_state_made_for_another_block_is_not_used() {
    let s = spec(FAR_FUTURE);
    let start = s.slots_per_epoch;
    let mut store = store(&s, |_| {});
    go_to(&mut store, start);
    let block = first_block(&store, start);
    let mut others = Vec::new();
    for _ in 0..2 {
        move_on(&mut store, &block);
        let mut other = store.ahead.take().unwrap();
        other.checkpoint.root = [9; 32];
        others.push(other);
    }
    store.ahead = others.pop();
    store.checkpoint_states.extend(others);
    assert_eq!(store.state_before(0, start).unwrap().1.slot, 0);
    assert_eq!(store.take_state_before(0, start).unwrap().1.slot, 0);
    assert!(store.ahead.is_some());
}

/// A node only does this work for a block that it would add.
#[test]
fn no_state_is_made_for_a_block_that_can_t_be_added() {
    let s = spec(1);
    let start = s.slots_per_epoch;
    let mut store = store(&s, |_| {});
    go_to(&mut store, start);
    assert!(store.epoch_before(&first_block(&store, start)).is_some());
    // One in the same epoch, one from the future, and one after an epoch without any block.
    assert!(
        store
            .epoch_before(&first_block(&store, start - 1))
            .is_none()
    );
    assert!(
        store
            .epoch_before(&first_block(&store, start + 1))
            .is_none()
    );
    go_to(&mut store, 3 * start);
    assert!(
        store
            .epoch_before(&first_block(&store, start + 1))
            .is_some()
    );
    assert!(
        store
            .epoch_before(&first_block(&store, 2 * start))
            .is_none()
    );
    // One whose parent nobody knows, or is wrong.
    let mut block = first_block(&store, start);
    block.parent_root = [9; 32];
    assert!(store.epoch_before(&block).is_none());
    store.entries[0].is_invalid = true;
    assert!(store.epoch_before(&first_block(&store, start)).is_none());
}

/// Blocks that slash attesters are refused from the epoch that the network names until Izar. That
/// goes by the block's own slot, also when a node only gets it much later.
#[test]
fn blocks_that_slash_attesters_are_refused_for_a_while() {
    let refusal = Invalid("a block slashes attesters, which is turned off");
    for (end, epoch, is_refused) in [
        (1, 0, false),
        (1, 1, true),
        (1, 2, true),
        (1, 3, false),
        (FAR_FUTURE, 2, false),
    ] {
        let mut s = spec(3);
        s.attester_slashings_disabled_epoch = end;
        let mut store = store(&s, |_| {});
        go_to(&mut store, 5 * s.slots_per_epoch);
        let s = s.at(s.fork_at(epoch));
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message = first_block(&store, epoch * s.slots_per_epoch + 1);
        let without = store.begin_block(&signed, true).err();
        assert_ne!(without, Some(refusal), "{end} {epoch}");
        signed.message.body.attester_slashings = Seq::new(vec![AttesterSlashing::zero(&s)]);
        let with = store.begin_block(&signed, true).err();
        assert_eq!(with == Some(refusal), is_refused, "{end} {epoch}: {with:?}");
    }
}

/// Of a chain that isn't final for years, a few dozen old states stay, and any other one can be
/// made from one that isn't much older.
#[test]
fn fewer_states_stay_of_older_windows() {
    let mut stays: Vec<u64> = Vec::new();
    let mut most = 0;
    for now in 0..5000u64 {
        stays.push(now);
        // One that went once is never needed later on.
        let kept: Vec<u64> = (0..=now)
            .filter(|window| stays_long(*window, now - window))
            .collect();
        assert!(kept.iter().all(|window| stays.contains(window)), "{now}");
        stays = kept;
        most = most.max(stays.len());
        for pair in stays.windows(2) {
            let (gap, age) = (pair[1] - pair[0], now - pair[0]);
            assert!(gap == 1 || gap * 4 <= age, "{now}: {pair:?}");
        }
        assert_eq!(stays[0], 0);
        assert_eq!(stays.last(), Some(&now));
    }
    assert!(most > 30 && most < 60, "{most}");
}

/// A store whose first block has blocks on top of it, one in each slot. Nobody made their states,
/// so they have the first one's.
fn grown(rests: bool, slots: u64) -> Store {
    let s = spec(FAR_FUTURE);
    let mut store = store(&s, |_| {});
    store.rests = rests;
    go_to(&mut store, slots);
    for slot in 1..=slots {
        let parent = store.entries.len() - 1;
        let mut block = BeaconBlock::zero(&s);
        block.slot = slot;
        block.parent_root = store.entries[parent].root;
        let state = store.entries[0].state.clone().unwrap();
        let root = [(slot / 200) as u8 + 1, (slot % 200) as u8, 1].repeat(11)[..32]
            .try_into()
            .unwrap();
        let entry = store.new_entry(root, &block, state, Some(parent));
        store.insert(entry);
        store.newest_slot = slot;
        store.rest(&root);
    }
    store
}

#[test]
fn only_a_node_that_asks_for_it_lets_states_go() {
    let awake = |store: &Store| store.entries.iter().filter(|e| e.state.is_some()).count();
    let slots = Spec::minimal(Fork::Heze).slots_per_epoch as usize;
    let all = grown(false, 600);
    assert_eq!(awake(&all), 601);
    let few = grown(true, 600);
    // Those of four epochs, the one before them, the first one, and one for each eight epochs.
    let count = awake(&few);
    assert!(
        count > 4 * slots && count <= 4 * slots + 2 + 600 / (8 * slots),
        "{count}"
    );
    // Any other one is not far from an older one: a window, or a quarter of its age.
    for place in 0..=600 {
        let (_, way) = few.way_to(place).unwrap();
        assert!(
            way.len() <= 8 * slots + (600 - place) / 4,
            "{place}: {}",
            way.len()
        );
    }
    // A shorter chain keeps all.
    assert_eq!(awake(&grown(true, 4 * slots as u64 - 1)), 4 * slots);
}

#[test]
fn a_state_that_left_is_asked_for_once() {
    let slots = Spec::minimal(Fork::Heze).slots_per_epoch;
    let mut store = grown(true, 40 * slots);
    let place = 100;
    let (root, epoch) = (store.entries[place].root, 100 / slots);
    assert!(store.state(place).err() == Some(RESTING));
    for _ in 0..3 {
        assert_eq!(store.at_block(place, |step| step.state.slot), Err(RESTING));
        assert!(!store.has_or_wants(place));
    }
    let wanted = Wanted { root, epoch };
    assert!(!store.is_awake(&wanted));
    assert_eq!(store.take_wanted(), [wanted]);
    assert_eq!(store.take_wanted(), []);
    // It can be made from the nearest one before it, with the blocks after that.
    let (from, way) = store.way_to(place).unwrap();
    assert!(store.entries[from].state.is_some() && from < place);
    assert_eq!(way, (from + 1..=place).collect::<Vec<_>>());
    let state = store.entries[from].state.clone().unwrap();
    store.bring_back(&root, Some(state.clone()), None);
    assert!(store.is_awake(&wanted) && store.has_or_wants(place));
    assert_eq!(store.way_to(place), Some((place, Vec::new())));
    // Six of those that came back stay when the next block comes.
    for other in 101..=107 {
        let root = store.entries[other].root;
        store.bring_back(&root, Some(state.clone()), None);
    }
    let newest = store.entries.last().unwrap().root;
    store.rest(&newest);
    let awake = |place: usize| store.entries[place].state.is_some();
    assert!((102..=107).all(awake) && !awake(100) && !awake(101));
    // Nobody waits for the state of a block that isn't there.
    store.bring_back(&[9; 32], Some(state), None);
    assert!(store.is_awake(&Wanted {
        root: [9; 32],
        epoch
    }));
    assert_eq!(store.take_wanted(), []);
}

/// What the votes are counted by stays, and so do the head and the last block before those of
/// the newest epochs, with which an epoch can begin.
#[test]
fn what_the_store_goes_by_stays() {
    let slots = Spec::minimal(Fork::Heze).slots_per_epoch;
    let mut store = grown(true, 40 * slots);
    let state = store.entries[0].state.clone();
    let places = [51, 61, 71, 81, 91, 101];
    for place in places {
        assert!(store.entries[place].state.is_none());
        store.entries[place].state = state.clone();
    }
    let checkpoint = |place: usize| Checkpoint {
        epoch: place as u64 / slots,
        root: store.entries[place].root,
    };
    let [justified, finalized] = [51, 61].map(checkpoint);
    let [unrealized_justified, unrealized_finalized] = [71, 81].map(checkpoint);
    let head = store.entries[101].root;
    store.justified = justified;
    store.finalized = finalized;
    store.unrealized_justified = unrealized_justified;
    store.unrealized_finalized = unrealized_finalized;
    store.boosted = Some(91);
    store.rest(&head);
    for place in places {
        assert!(store.entries[place].state.is_some(), "{place}");
    }
    let oldest = 36 * slots as usize;
    for (place, stays) in [(oldest - 1, false), (oldest, true), (oldest + 1, true)] {
        assert_eq!(store.entries[place].state.is_some(), stays, "{place}");
    }
}

/// A vote for a block after which there was none for many epochs would have the chain's thread
/// go through all of them.
#[test]
fn many_epochs_are_left_to_others() {
    let slots = Spec::minimal(Fork::Heze).slots_per_epoch;
    let mut s = spec(FAR_FUTURE);
    // The keys here aren't points, so no new sync committee can be made of them.
    s.epochs_per_sync_committee_period = 1000;
    let mut store = store(&s, |_| {});
    go_to(&mut store, 20 * slots);
    let root = store.entries[0].root;
    let checkpoint = |epoch: u64| Checkpoint { epoch, root };
    store.rests = true;
    // What counts the votes is made in any case.
    store.justified = checkpoint(5);
    assert_eq!(store.checkpoint_state(&checkpoint(5)), Ok(0));
    // One epoch is no trouble, and neither is one whose state is here.
    assert_eq!(store.checkpoint_state(&checkpoint(1)), Ok(1));
    assert_eq!(
        store.state_before(0, 6 * slots + 1).unwrap().1.slot,
        5 * slots
    );
    assert_eq!(store.take_wanted(), []);
    assert_eq!(store.checkpoint_state(&checkpoint(9)), Err(RESTING));
    assert!(store.state_before(0, 7 * slots).is_err());
    let wanted = |epoch: u64| Wanted { root, epoch };
    assert_eq!(store.take_wanted(), [wanted(9), wanted(7)]);
    // Another thread made it, and it stays though the newest block is far ahead.
    let (fork, mut state, _) = store.nearest(0, 9 * slots).unwrap();
    assert_eq!(state.slot, 5 * slots);
    let mut step = Step::new(&s.at(fork), &mut state, &mut store.shared);
    step.process_slots(9 * slots).unwrap();
    let fork = step.s.fork;
    let ahead = CheckpointState {
        checkpoint: checkpoint(9),
        fork,
        state: state.clone(),
        totals: Totals::unknown(),
    };
    store.newest_slot = 20 * slots;
    store.bring_back(&root, None, Some(ahead));
    assert!(store.is_awake(&wanted(9)) && !store.is_awake(&wanted(7)));
    assert!(store.checkpoint_state(&checkpoint(9)).is_ok());
    assert!(store.state_before(0, 10 * slots).unwrap().1 == state);
    // The first epoch's state went meanwhile. Without `rests`, all is made here.
    assert!(!store.has_state_of(&checkpoint(1)));
    store.rests = false;
    assert!(store.checkpoint_state(&checkpoint(7)).is_ok());
    assert_eq!(store.take_wanted(), []);
}

/// The root of a block depends on the rules of its fork. One by those of another fork would give
/// the block another name.
#[test]
fn a_root_is_by_the_rules_of_the_slot() {
    let s = spec(1);
    let mut store = store(&s, |_| {});
    let slots = s.slots_per_epoch;
    go_to(&mut store, slots);
    let mut signed = SignedBeaconBlock::zero(&s.at(Fork::Izar));
    signed.message.slot = slots;
    let refused = |outcome: Outcome<Option<Begun>>| {
        outcome.is_err_and(|invalid| invalid.0 == "a block has the root of another fork")
    };
    let other = Rooted::new(&s.at(Fork::Heze), &signed);
    assert!(refused(store.begin_rooted(&other, true)));
    let own = Rooted::new(&s.at(Fork::Izar), &signed);
    assert!(!refused(store.begin_rooted(&own, true)));
}
