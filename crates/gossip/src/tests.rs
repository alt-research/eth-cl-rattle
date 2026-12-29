// The names of topics, the checks of light clients' updates, and exits that come again.

use crate::{Gate, LightSent, Refusal, Seen, Topic, has_most_signers};
use fork_choice::{CheckpointState, Store};
use transition::{Step, Totals};
use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::{
    Aside, AttesterSlashing, BeaconBlock, BeaconState, Checkpoint, FAR_FUTURE, Fork, Seq,
    SignedBeaconBlock, SignedVoluntaryExit, Spec, Ssz, Validator, VoluntaryExit,
};

mod izar;
mod signed;

#[test]
fn names_are_read_back() {
    let digest = [0x6a, 0x95, 0xa1, 0x09];
    let mut topics = vec![
        Topic::Block,
        Topic::Aggregate,
        Topic::Exit,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
        Topic::CredentialsChange,
        Topic::Contribution,
        Topic::Payload,
        Topic::PayloadVote,
        Topic::Bid,
        Topic::Preferences,
        Topic::LightFinality,
        Topic::LightOptimistic,
    ];
    for subnet in [0, 9, 10, 127] {
        topics.push(Topic::Column(subnet));
        topics.push(Topic::Vote(subnet));
        topics.push(Topic::SyncMessage(subnet));
    }
    for topic in topics {
        assert_eq!(Topic::read(&topic.name(digest)), Some((digest, topic)));
    }
    assert_eq!(
        Topic::Column(120).name(digest),
        b"/eth2/6a95a109/data_column_sidecar_120/ssz_snappy"
    );
    assert_eq!(
        Topic::Vote(63).name(digest),
        b"/eth2/6a95a109/beacon_attestation_63/ssz_snappy"
    );
    assert_eq!(
        Topic::LightOptimistic.name(digest),
        b"/eth2/6a95a109/light_client_optimistic_update/ssz_snappy"
    );
    assert_eq!(
        Topic::SyncMessage(3).name(digest),
        b"/eth2/6a95a109/sync_committee_3/ssz_snappy"
    );
}

#[test]
fn other_names_are_refused() {
    for name in [
        "",
        "/eth2/",
        "/eth2/6A95a109/beacon_block/ssz_snappy",
        "/eth2/6a95a10/beacon_block/ssz_snappy",
        "/eth2/6a95a109/beacon_block/ssz",
        "/eth2/6a95a109/beacon_blocks/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_01/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_-1/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_99999/ssz_snappy",
    ] {
        assert_eq!(Topic::read(name.as_bytes()), None, "{name}");
    }
}

/// A chain of minimal's Altair since the genesis, and of Bellatrix from epoch 1 on.
fn altair_store() -> Store {
    let mut s = Spec::minimal(Fork::Bellatrix);
    s.epochs = [FAR_FUTURE; 10];
    s.epochs[Fork::Phase0 as usize] = 0;
    s.epochs[Fork::Altair as usize] = 0;
    s.epochs[Fork::Bellatrix as usize] = 1;
    let altair = s.at(Fork::Altair);
    let state = BeaconState::zero(&altair);
    let mut block = BeaconBlock::zero(&altair);
    block.state_root = state.root(&altair);
    Store::new(&s, state, &block).unwrap()
}

fn finality(s: &Spec, finalized: u64, signers: usize) -> LightClientFinalityUpdate {
    let mut update = LightClientFinalityUpdate::zero(s);
    update.attested_header.beacon.slot = 5;
    update.finalized_header.beacon.slot = finalized;
    update.signature_slot = 6;
    for i in 0..signers {
        update.sync_aggregate.sync_committee_bits.set(i, true);
    }
    update
}

#[test]
fn updates_come_late_enough() {
    let mut store = altair_store();
    let s = store.s.at(Fork::Altair);
    let update = finality(&s, 0, 32);
    let mut seen = Seen::new();
    let due = Gate::new(&mut store, &mut seen, 0).sync_message_due_ms(6);
    // A third of minimal's 6 seconds after the slot's start.
    assert_eq!(due, 6 * 6000 + 2000);
    let early = due - s.maximum_gossip_clock_disparity - 1;
    let mut sent = LightSent::default();
    let mut gate = Gate::new(&mut store, &mut seen, early);
    let verdict = gate.light_finality(&update, Fork::Altair, Some(&update), &mut sent);
    assert!(matches!(verdict, Err(Refusal::Ignore(_))), "{verdict:?}");
    assert_eq!(sent, LightSent::default());
    let mut gate = Gate::new(&mut store, &mut seen, early + 1);
    assert_eq!(
        gate.light_finality(&update, Fork::Altair, Some(&update), &mut sent),
        Ok(())
    );
    assert_eq!(sent.finality, Some((0, true)));
}

#[test]
fn only_what_this_node_has_goes_on() {
    let mut store = altair_store();
    let s = store.s.at(Fork::Altair);
    let mut seen = Seen::new();
    let now = 60_000;
    let mut sent = LightSent::default();
    let mine = finality(&s, 3, 20);
    let other = finality(&s, 4, 32);
    let mut gate = Gate::new(&mut store, &mut seen, now);
    for local in [None, Some(&mine)] {
        let verdict = gate.light_finality(&other, Fork::Altair, local, &mut sent);
        assert!(matches!(verdict, Err(Refusal::Ignore(_))), "{verdict:?}");
    }
    assert_eq!(
        gate.light_finality(&mine, Fork::Altair, Some(&mine), &mut sent),
        Ok(())
    );
    // The same again isn't news.
    let verdict = gate.light_finality(&mine, Fork::Altair, Some(&mine), &mut sent);
    assert!(matches!(verdict, Err(Refusal::Known(_))), "{verdict:?}");
    // Nor is the same final header with fewer signers, but more than two thirds is.
    assert!(!has_most_signers(&mine.sync_aggregate.clone()));
    let most = finality(&s, 3, 22);
    assert!(has_most_signers(&most.sync_aggregate));
    assert!(sent.is_new_finality(&most));
    assert!(!sent.is_new_finality(&finality(&s, 3, 21)));
    assert!(!sent.is_new_finality(&finality(&s, 2, 32)));
    assert_eq!(
        gate.light_finality(&most, Fork::Altair, Some(&most), &mut sent),
        Ok(())
    );
    assert!(!sent.is_new_finality(&finality(&s, 3, 32)));
    assert!(sent.is_new_finality(&finality(&s, 4, 1)));
}

#[test]
fn updates_are_of_the_fork_of_their_header() {
    let mut store = altair_store();
    let altair = store.s.at(Fork::Altair);
    let bellatrix = store.s.at(Fork::Bellatrix);
    let mut seen = Seen::new();
    let mut gate = Gate::new(&mut store, &mut seen, 600_000);
    let mut sent = LightSent::default();
    let mut update = LightClientOptimisticUpdate::zero(&altair);
    update.attested_header.beacon.slot = 7;
    update.signature_slot = 8;
    assert_eq!(
        gate.light_optimistic(&update, Fork::Altair, Some(&update), &mut sent),
        Ok(())
    );
    assert_eq!(sent.optimistic, Some(7));
    let verdict = gate.light_optimistic(&update, Fork::Altair, Some(&update), &mut sent);
    assert!(matches!(verdict, Err(Refusal::Known(_))), "{verdict:?}");
    // Signed in Bellatrix, but about a header of Altair.
    let mut later = LightClientOptimisticUpdate::zero(&bellatrix);
    later.attested_header.beacon.slot = 8;
    later.signature_slot = 9;
    let verdict = gate.light_optimistic(&later, Fork::Altair, Some(&later), &mut sent);
    assert!(matches!(verdict, Err(Refusal::Reject(_))), "{verdict:?}");
    assert_eq!(
        gate.light_optimistic(&later, Fork::Bellatrix, Some(&later), &mut sent),
        Ok(())
    );
    assert_eq!(sent.optimistic, Some(8));
}

/// A chain whose validator 0 leaves in epoch `exit_epoch`.
fn store_with_exit(exit_epoch: u64) -> Store {
    let mut s = Spec::minimal(Fork::Altair);
    s.epochs = [FAR_FUTURE; 10];
    s.epochs[Fork::Phase0 as usize] = 0;
    s.epochs[Fork::Altair as usize] = 0;
    let altair = s.at(Fork::Altair);
    let mut state = BeaconState::zero(&altair);
    state.validators.push(Validator {
        pubkey: [0; 48],
        withdrawal_credentials: [0; 32],
        effective_balance: 32_000_000_000,
        activation_eligibility_epoch: 0,
        activation_epoch: 0,
        exit_epoch,
        withdrawable_epoch: FAR_FUTURE,
        aside: Aside::default(),
    });
    state.balances.push(32_000_000_000);
    state.previous_epoch_participation.push(0);
    state.current_epoch_participation.push(0);
    state.inactivity_scores.push(0);
    let mut block = BeaconBlock::zero(&altair);
    block.state_root = state.root(&altair);
    Store::new(&s, state, &block).unwrap()
}

#[test]
fn an_exit_that_comes_again() {
    let exit = SignedVoluntaryExit {
        message: VoluntaryExit {
            epoch: 0,
            validator_index: 0,
        },
        signature: [0; 96],
    };
    // Before a block has it, the exit that was seen is just known.
    let mut store = store_with_exit(FAR_FUTURE);
    let mut seen = Seen::default();
    seen.exits.insert(0, ());
    let mut gate = Gate::new(&mut store, &mut seen, 0);
    assert_eq!(
        gate.voluntary_exit(&exit),
        Err(Refusal::Known("a validator's exit is known already"))
    );
    // Afterwards, the validator is leaving.
    let mut store = store_with_exit(5);
    let mut gate = Gate::new(&mut store, &mut seen, 0);
    assert_eq!(
        gate.voluntary_exit(&exit),
        Err(Refusal::Ignore("a validator is leaving already"))
    );
    // One that wasn't seen is refused for the same reason.
    let mut seen = Seen::default();
    let mut gate = Gate::new(&mut store, &mut seen, 0);
    assert_eq!(
        gate.voluntary_exit(&exit),
        Err(Refusal::Ignore("a validator is leaving already"))
    );
}

/// What the gate finds of a state after the first block, moved on to a slot.
fn look_at(store: &mut Store, seen: &mut Seen, slot: u64) -> (u64, u64) {
    let mut gate = Gate::new(store, seen, 0);
    let look = |step: &mut Step| Ok((step.state.slot, step.state.genesis_time));
    gate.at_later_slot(0, slot, look).unwrap()
}

/// Messages about the next epoch find the state that was made for its first block, and if they
/// come before that, they make it.
#[test]
fn an_epoch_is_started_once() {
    let mut store = store_with_exit(FAR_FUTURE);
    let start = store.s.slots_per_epoch;
    let mut seen = Seen::default();
    assert_eq!(look_at(&mut store, &mut seen, start - 1), (start - 1, 0));
    assert_eq!(store.state_before(0, start).unwrap().1.slot, 0);
    assert_eq!(look_at(&mut store, &mut seen, start), (start, 0));
    assert_eq!(store.state_before(0, start).unwrap().1.slot, start);
    assert_eq!(store.prepare_epoch(), Ok(false));

    // One that is there already, with a mark on it.
    let mut store = store_with_exit(FAR_FUTURE);
    let mut seen = Seen::default();
    let (fork, mut state, _) = store.state_before(0, 0).unwrap();
    let s = store.s.at(fork);
    let mut step = Step::new(&s, &mut state, &mut store.shared);
    step.process_slots(start).unwrap();
    state.genesis_time = 77;
    let checkpoint = Checkpoint {
        epoch: 1,
        root: store.entries[0].root,
    };
    store.keep_ahead(CheckpointState {
        checkpoint,
        fork,
        state,
        totals: Totals::unknown(),
    });
    for (slot, expected) in [
        (3, (3, 0)),
        (start, (start, 77)),
        (start + 2, (start + 2, 77)),
        (start + 1, (start + 1, 77)),
        // What was kept for a later slot is of no use for an earlier one.
        (2, (2, 0)),
        (start + 1, (start + 1, 77)),
    ] {
        assert_eq!(look_at(&mut store, &mut seen, slot), expected);
    }
}

/// What was kept for a message about one block is of no use for messages about another.
#[test]
fn a_state_of_another_block_is_not_used() {
    let mut store = store_with_exit(FAR_FUTURE);
    let mut seen = Seen::default();
    assert_eq!(look_at(&mut store, &mut seen, 2), (2, 0));
    let mut kept = seen.advanced.take().unwrap();
    kept.state.genesis_time = 77;
    seen.advanced = Some(kept);
    assert_eq!(look_at(&mut store, &mut seen, 3), (3, 77));
    let mut kept = seen.advanced.take().unwrap();
    kept.root = [9; 32];
    seen.advanced = Some(kept);
    assert_eq!(look_at(&mut store, &mut seen, 3), (3, 0));
    assert_eq!(seen.advanced.unwrap().root, store.entries[0].root);
}

/// A chain of Altair that has the rules of Gloas from epoch 1 on, 48 seconds after its genesis,
/// and whose attesters can't be slashed from some epoch on.
fn store_before_gloas(end: u64) -> Store {
    let mut s = Spec::minimal(Fork::Altair);
    s.epochs = [FAR_FUTURE; 10];
    s.epochs[Fork::Phase0 as usize] = 0;
    s.epochs[Fork::Altair as usize] = 0;
    s.epochs[Fork::Gloas as usize] = 1;
    s.attester_slashings_disabled_epoch = end;
    let altair = s.at(Fork::Altair);
    let state = BeaconState::zero(&altair);
    let mut block = BeaconBlock::zero(&altair);
    block.state_root = state.root(&altair);
    Store::new(&s, state, &block).unwrap()
}

/// The epoch that the network names counts, and not a fork.
#[test]
fn attester_slashings_end_with_an_epoch() {
    let mut seen = Seen::default();
    // They get to the next check, which finds that this one slashes nobody.
    let on = Refusal::Known("the attesters' slashings are known already");
    let off = Refusal::Ignore("attesters can't be slashed until Izar");
    // The clocks of others can be half a second ahead.
    for (end, time, expected) in [
        (0, 0, off),
        (1, 0, on),
        (1, 47_499, on),
        (1, 47_500, off),
        (1, 99_000, off),
        (2, 60_000, on),
        (2, 95_499, on),
        (2, 95_500, off),
        (FAR_FUTURE, 99_000, on),
    ] {
        let mut store = store_before_gloas(end);
        let slashing = AttesterSlashing::zero(&store.s.at(Fork::Electra));
        let mut gate = Gate::new(&mut store, &mut seen, time);
        let verdict = gate.attester_slashing(&slashing);
        assert_eq!(verdict, Err(expected), "{end} {time}");
    }
}

#[test]
fn blocks_that_slash_attesters_are_refused_from_an_epoch_on() {
    let mut seen = Seen::default();
    for (end, slot, fork, is_refused) in [
        (0, 7, Fork::Altair, true),
        (1, 7, Fork::Altair, false),
        (1, 8, Fork::Gloas, true),
        (2, 15, Fork::Gloas, false),
        (2, 16, Fork::Gloas, true),
        (FAR_FUTURE, 16, Fork::Gloas, false),
    ] {
        let mut store = store_before_gloas(end);
        let s = store.s.at(fork);
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.parent_root = [1; 32];
        // The time is that of the block's slot. Its parent isn't known.
        let unknown = Gate::new(&mut store, &mut seen, slot * 6000).block(&signed);
        assert!(matches!(unknown, Err(Refusal::Ignore(_))), "{unknown:?}");
        signed.message.body.attester_slashings = Seq::new(vec![AttesterSlashing::zero(&s)]);
        let verdict = Gate::new(&mut store, &mut seen, slot * 6000).block(&signed);
        let refused = Err(Refusal::Reject(
            "a block slashes attesters, which is turned off",
        ));
        assert_eq!(verdict == refused, is_refused, "{verdict:?}");
    }
}

/// No vote is accepted from before the epoch before the last one, so votes are forgotten when
/// they are older, even if nothing becomes final for long. Blocks and their parts are kept until
/// they are final.
#[test]
fn votes_are_forgotten_without_finality() {
    let per_epoch = 8;
    let mut seen = Seen::new();
    for epoch in 0..10 {
        let slot = epoch * per_epoch;
        seen.attesters.insert((epoch, 1), ());
        seen.aggregators.insert((epoch, 1), ());
        seen.sync_messages.insert((slot, 1, 0), ());
        seen.payload_attesters.insert((slot, 1), ());
        seen.blocks.insert((slot, 1), ());
        seen.columns.insert((slot, 1, 0), ());
    }
    // As at the start of the epoch 9, when only the genesis is final.
    seen.prune(0, 9 * per_epoch, per_epoch);
    assert_eq!((seen.attesters.len(), seen.aggregators.len()), (3, 3));
    assert_eq!(
        (seen.sync_messages.len(), seen.payload_attesters.len()),
        (3, 3)
    );
    assert_eq!((seen.blocks.len(), seen.columns.len()), (10, 10));
}

mod sizes;
