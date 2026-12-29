// Blocks that came late, and whether the next proposer replaces them.

use super::execution::Client;
use super::explorer::{genesis, save, spec, with_client};
use crate::desk::{Desk, recent_slots};
use crate::node::Node;
use crate::reviving::{Need, Reviver};
use beacon_api::{Refusal, Wishes};
use builder::Slot;
use fork_choice::PayloadStatus;
use payload_hash::block_hash;
use std::sync::atomic::Ordering::SeqCst;
use transition::constants::INFINITY_SIGNATURE;
use transition::{Shared, Step};
use types::network::{ProposerPreferences, SignedProposerPreferences};
use types::{
    Attestation, AttestationData, BeaconBlock, BeaconState, Bits, Checkpoint, Fork, Reveal, Root,
    Seq, SignedBeaconBlock, Spec, Ssz,
};

/// The proposer of every slot, since the lookahead of the genesis is empty.
const PROPOSER: u64 = 0;

/// Adds a block of a slot on another one. Its slot is over, so it's late.
fn add(node: &mut Node, parent: &Root, slot: u64) -> Root {
    add_marked(node, parent, slot, 0)
}

/// The same with a mark, so that a slot can have two blocks.
fn add_marked(node: &mut Node, parent: &Root, slot: u64, mark: u8) -> Root {
    let s = node.spec_at(slot);
    let place = node.store.find(parent).unwrap();
    let state = node.store.state(place).unwrap().clone();
    let (root, signed, _) = make(&s, state, parent, slot, mark);
    node.add(&signed).unwrap();
    save(node, &s, root, signed, Vec::new());
    root
}

/// Makes a block without votes on another one, whose state is given. Also gives the state after
/// it.
pub(super) fn make(
    s: &Spec,
    mut state: BeaconState,
    parent: &Root,
    slot: u64,
    mark: u8,
) -> (Root, SignedBeaconBlock, BeaconState) {
    let mut shared = Shared::new();
    // The slots between them can bring a new fork.
    let before = s.at(s.fork_at(state.slot / s.slots_per_epoch));
    let mut step = Step::new(&before, &mut state, &mut shared);
    step.process_slots(slot).unwrap();
    let mut block = BeaconBlock::zero(s);
    block.slot = slot;
    block.proposer_index = step.proposer().unwrap();
    block.parent_root = *parent;
    block.body.graffiti = [mark; 32];
    let payload = &mut block.body.execution_payload;
    payload.parent_hash = step.state.latest_execution_payload_header.block_hash;
    let epoch = slot / s.slots_per_epoch;
    let mix = (epoch % s.epochs_per_historical_vector) as usize;
    payload.prev_randao = *step.state.randao_mixes.get(mix).unwrap();
    payload.timestamp = step.time_at(slot).unwrap();
    payload.block_hash = block_hash(s, payload, parent, &block.body.execution_requests);
    step.process_block(&block).unwrap();
    block.state_root = step.state_root();
    let root = block.root(s);
    let mut signed = SignedBeaconBlock::zero(s);
    signed.message = block;
    (root, signed, state)
}

/// All validators of a slot vote for a block.
fn vote(node: &mut Node, slot: u64, root: Root) {
    let s = node.spec_at(slot);
    let place = node.store.find(&root).unwrap();
    let mut state = node.store.state(place).unwrap().clone();
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    if step.state.slot < slot {
        step.process_slots(slot).unwrap();
    }
    let source = step.state.current_justified_checkpoint;
    let committees = step.committees(0).unwrap();
    for index in 0..committees.per_slot {
        let length = committees.get(&s, slot, index).len();
        let mut attestation = Attestation::zero(&s);
        attestation.aggregation_bits = Bits::zeros(length);
        for i in 0..length {
            attestation.aggregation_bits.set(i, true);
        }
        attestation.committee_bits.set(index as usize, true);
        attestation.data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: root,
            source,
            target: Checkpoint {
                epoch: 0,
                root: node.store.entries[0].root,
            },
        };
        node.store.on_checked_attestation(&attestation).unwrap();
    }
}

/// Sets the clock of the fork choice, also back: the node has moved it on to the time of day,
/// which is later, and `on_tick` never turns it back.
fn set_time(node: &mut Node, slot: u64, ms: u64) {
    let start = node.store.genesis_time_ms + slot * node.settings.spec.slot_duration_ms;
    node.store.time_ms = node.store.time_ms.min(start + ms);
    node.store.on_tick(start + ms);
}

fn hash_of(node: &Node, root: &Root) -> Root {
    node.store.entries[node.store.find(root).unwrap()].block_hash
}

/// What the block of slot 4 builds on, and on which payload.
fn base(node: &mut Node, desk: &mut Desk) -> (Root, Root) {
    // As when a validator asks for its block.
    desk.looked = None;
    desk.ready = None;
    desk.make_ready(node, 4).unwrap();
    let ready = desk.ready.as_ref().unwrap();
    (ready.parent, ready.errand.as_ref().unwrap().parent_hash)
}

/// What a proposer wants from builders.
fn preferences(slot: u64, validator: u64) -> SignedProposerPreferences {
    SignedProposerPreferences {
        message: ProposerPreferences {
            dependent_root: [0; 32],
            proposal_slot: slot,
            validator_index: validator,
            fee_recipient: [8; 20],
            target_gas_limit: 30_000_000,
        },
        signature: [0; 96],
        pq_signature: Seq::new(Vec::new()),
    }
}

/// A chain with blocks in slots 1 to 3, where the last one came late, 4.5 seconds into its
/// slot. It is slot 4 by the clock, as a block that is in time would get a boost.
fn with_late_block(
    name: &str,
    is_own: bool,
    look: impl FnOnce(&mut Node, &mut Desk, &Client, Root, Root),
) {
    let client = Client::new(name);
    let s = spec(Fork::Fulu);
    let state = genesis(&s, 4);
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_client(name, &s, &state, engine, |node| {
        let mut desk = Desk::new();
        desk.pay(PROPOSER + u64::from(!is_own), [7; 20], 0);
        // Those of all proposers come by gossip, also of those who work elsewhere.
        desk.keep_preferences(&preferences(4, PROPOSER));
        let first = node.head;
        let second = add(node, &first, 1);
        let parent = add(node, &second, 2);
        node.settle().unwrap();
        assert_eq!(node.head, parent);
        assert_eq!(node.told.unwrap().1, hash_of(node, &parent));
        vote(node, 1, second);
        vote(node, 2, parent);
        // As in each round of the chain's thread.
        set_time(node, 3, 100);
        desk.prepare(node);
        assert_eq!(node.own_slots, if is_own { vec![4] } else { vec![] });
        // Only a proposer of ours needs a payload.
        assert_eq!(desk.ready.is_some(), is_own);
        // It isn't the epoch's last slot, so the next one has time.
        assert!(node.store.epoch_after_head().is_some());
        let late = add(node, &parent, 3);
        set_time(node, 3, 4500);
        look(node, &mut desk, &client, parent, late);
    });
}

#[test]
fn a_late_block_without_votes_is_replaced() {
    with_late_block("replaced", true, |node, desk, client, parent, late| {
        let heads = client.heads.load(SeqCst);
        node.settle().unwrap();
        // It is the head for all others, but the execution client doesn't hear of it.
        assert_eq!(node.head, late);
        assert_eq!(client.heads.load(SeqCst), heads);
        assert_eq!(node.told.unwrap().1, hash_of(node, &parent));
        let old = (parent, hash_of(node, &parent));
        assert_eq!(base(node, desk), old);
        // For the builders, the chain is the one without the late block.
        let recent = |root| recent_slots(node, (root, PayloadStatus::Full), 4);
        assert_eq!(recent(parent)[..2], [Slot::Missed, Slot::Filled]);
        assert_eq!(recent(late)[..2], [Slot::Filled, Slot::Filled]);
        // Those who vote in its slot don't see it in time.
        set_time(node, 4, 200);
        vote(node, 3, parent);
        node.settle().unwrap();
        assert_eq!(client.heads.load(SeqCst), heads);
        assert_eq!(base(node, desk), old);
        // The chain's thread wakes up for it, a sixth of the way into the slot.
        let time = node.told_at().unwrap();
        assert_eq!(time - node.store.genesis_time_ms, 4 * 6000 + 1001);
        // Too late to replace it, since a new block would get no boost.
        set_time(node, 4, 1100);
        assert!(node.has_held_enough());
        node.settle().unwrap();
        assert_eq!(client.heads.load(SeqCst), heads + 1);
        assert_eq!(node.told.unwrap().1, hash_of(node, &late));
        assert!(!node.has_held_enough());
        assert_eq!(node.told_at(), None);
    });
}

#[test]
fn a_late_block_with_votes_stays() {
    with_late_block("stays", true, |node, desk, _, _, late| {
        node.settle().unwrap();
        set_time(node, 4, 200);
        vote(node, 3, late);
        node.settle().unwrap();
        let new = (late, hash_of(node, &late));
        assert_eq!(node.told.unwrap().1, new.1);
        assert_eq!(base(node, desk), new);
    });
}

#[test]
fn a_late_block_stays_for_the_proposers_of_others() {
    with_late_block("others", false, |node, _, _, _, late| {
        node.settle().unwrap();
        assert_eq!(node.told.unwrap().1, hash_of(node, &late));
        assert!(!node.has_held_enough());
    });
}

#[test]
fn a_late_block_that_the_client_knows_stays() {
    with_late_block("known", true, |node, desk, _, parent, late| {
        let hash = hash_of(node, &late);
        node.told = Some((3, hash));
        set_time(node, 4, 200);
        vote(node, 3, parent);
        node.settle().unwrap();
        assert_eq!(base(node, desk), (late, hash));
    });
}

#[test]
fn the_block_that_replaces_a_late_one_becomes_the_head() {
    with_late_block("becomes", true, |node, desk, _, parent, late| {
        node.settle().unwrap();
        set_time(node, 4, 200);
        vote(node, 3, parent);
        assert_eq!(base(node, desk).0, parent);
        // The clock is past the time for the boost, so the votes have to do it.
        let new = add(node, &parent, 4);
        set_time(node, 5, 200);
        vote(node, 4, new);
        node.settle().unwrap();
        assert_eq!(node.head, new);
        assert_ne!(node.head, late);
        assert_eq!(node.told.unwrap().1, hash_of(node, &new));
    });
}

#[test]
fn two_blocks_of_a_proposer_are_not_held_back_for_long() {
    with_late_block("two", true, |node, desk, _, parent, late| {
        let other = add_marked(node, &parent, 3, 1);
        set_time(node, 4, 200);
        node.settle().unwrap();
        assert!(node.head == late || node.head == other);
        assert_eq!(node.told.unwrap().1, hash_of(node, &parent));
        assert_eq!(base(node, desk).0, parent);
        set_time(node, 4, 1100);
        node.settle().unwrap();
        let head = node.head;
        assert_eq!(node.told.unwrap().1, hash_of(node, &head));
        assert!(!node.has_held_enough());
        // The client knows it now, so a block that comes this late builds on it.
        assert_eq!(base(node, desk).0, head);
    });
}

#[test]
fn who_hands_in_preferences_works_here() {
    for was_told in [false, true] {
        with_late_block("handed", false, |node, desk, _, _, _| {
            // In their slot, they count more than what was told for all.
            if was_told {
                desk.pay(PROPOSER, [7; 20], 0);
            }
            desk.note_own_preferences(&preferences(4, PROPOSER), 0);
            desk.prepare(node);
            assert_eq!(node.own_slots, [4]);
            let errand = desk.ready.as_ref().unwrap().errand.as_ref().unwrap();
            assert_eq!(errand.attributes.suggested_fee_recipient, [8; 20]);
        });
    }
}

/// From Gloas on, a validator client may only hand in preferences, and no longer tell who gets the
/// fees in each epoch.
#[test]
fn preferences_keep_a_proposer_known() {
    let mut desk = Desk::new();
    desk.pay(PROPOSER, [7; 20], 0);
    for epoch in 1..10 {
        desk.note_own_preferences(&preferences(8 * epoch, PROPOSER), epoch);
        desk.forget_recipients(epoch + 1);
        assert!(desk.is_own(PROPOSER), "epoch {epoch}");
    }
    // Who hands in none any more is forgotten.
    desk.forget_recipients(12);
    assert!(desk.is_own(PROPOSER));
    desk.forget_recipients(13);
    assert!(!desk.is_own(PROPOSER));
}

/// The last slot of an epoch: only a proposer of ours has the next one's start made early, and
/// all that need it later find it.
#[test]
fn an_epoch_is_started_once() {
    for is_own in [true, false] {
        let name = format!("once-{is_own}");
        let client = Client::new(&name);
        let s = spec(Fork::Fulu);
        let state = genesis(&s, 8);
        let engine = Some((client.url.as_str(), client.secret.as_str()));
        with_client(&name, &s, &state, engine, |node| {
            let mut desk = Desk::new();
            desk.pay(PROPOSER + u64::from(!is_own), [7; 20], 0);
            let first = node.head;
            let head = add(node, &first, 6);
            node.settle().unwrap();
            assert_eq!((node.head, s.slots_per_epoch), (head, 8));
            set_time(node, 7, 4500);
            desk.prepare(node);
            assert_eq!(desk.ready.is_some(), is_own);
            assert_eq!(node.store.epoch_after_head().is_none(), is_own);
            assert_eq!(node.prepare_epoch(), Ok(!is_own));
            if let Some(ready) = &desk.ready {
                let place = node.store.find(&head).unwrap();
                let (_, kept, _) = node.store.state_before(place, 8).unwrap();
                assert!(ready.slot == 8 && ready.state == kept);
            }
        });
    }
}

#[test]
fn a_proposer_that_the_head_does_not_know_may_be_ours() {
    let client = Client::new("unknown");
    let s = spec(Fork::Fulu);
    let state = genesis(&s, 18);
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_client("unknown", &s, &state, engine, |node| {
        let mut desk = Desk::new();
        desk.pay(PROPOSER, [7; 20], 0);
        let first = node.head;
        add(node, &first, 1);
        node.settle().unwrap();
        // The state after it knows the proposers of its own epoch and of the next one.
        set_time(node, 17, 100);
        desk.prepare(node);
        assert!(node.own_slots.is_empty());
        assert!(desk.ready.is_some_and(|ready| ready.slot == 18));
    });
}

/// After some epochs without blocks, another thread makes the state that our block goes on from.
/// The desk waits for it, and doesn't give the slot up. A validator who asks for the block gets
/// it at once.
#[test]
fn a_proposer_after_empty_epochs_gets_its_state() {
    for asks in [true, false] {
        let name = format!("empty-epochs-{asks}");
        let client = Client::new(&name);
        let s = spec(Fork::Fulu);
        let state = genesis(&s, 45);
        let engine = Some((client.url.as_str(), client.secret.as_str()));
        with_client(&name, &s, &state, engine, |node| {
            let mut desk = Desk::new();
            // By then, any of them can be the proposer.
            for validator in 0..64 {
                desk.pay(validator, [7; 20], 44 / s.slots_per_epoch);
            }
            let first = node.head;
            add(node, &first, 1);
            node.settle().unwrap();
            let (reviver, mut reviving) = Reviver::new(&s, node.database.files());
            node.revives_later = true;
            set_time(node, 44, 100);
            for _ in 0..3 {
                desk.prepare(node);
                assert!(desk.ready.is_none());
                // It is asked for each time.
                let wanted = node.store.take_wanted();
                assert_eq!((wanted[0].root, wanted[0].epoch), (node.head, 5));
            }
            desk.prepare(node);
            if asks {
                desk.make_ready(node, 45).unwrap();
            } else {
                reviving.note(&mut node.store, Need::Own);
                assert!(!reviving.run(&mut node.store));
                reviver.work();
                assert!(reviving.run(&mut node.store));
                desk.prepare(node);
            }
            let ready = desk.ready.as_ref().unwrap();
            assert_eq!((ready.slot, ready.state.slot), (45, 45));
            assert!(ready.errand.is_some());
        });
    }
}

/// A validator client can ask for a block until its slot is over. When the payload for the next
/// slot is on its way, it is too late for that, and the next one stays.
#[test]
fn a_late_request_leaves_the_next_payload() {
    with_late_block("late-request", true, |node, desk, _, _, _| {
        // A mark, which one that is made anew wouldn't have.
        desk.ready.as_mut().unwrap().parent = [9; 32];
        for _ in 0..2 {
            let sample = Reveal::Signature(INFINITY_SIGNATURE);
            let answer = desk.new_block(node, 3, sample, &[0; 32], &Wishes::none());
            let Err(Refusal::Bad(reason)) = answer else {
                panic!("a block of a slot that is nearly over");
            };
            assert_eq!(reason, "it is too late for a block of slot 3");
        }
        let ready = desk.ready.as_ref().unwrap();
        assert_eq!((ready.slot, ready.parent), (4, [9; 32]));
    });
}
