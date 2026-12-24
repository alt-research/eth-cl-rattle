// Blocks that came late, and whether the next proposer replaces them.

use super::execution::Client;
use super::explorer::{genesis, save, spec, with_client};
use crate::desk::{Desk, recent_slots};
use crate::node::Node;
use builder::Slot;
use fork_choice::PayloadStatus;
use payload_hash::block_hash;
use std::sync::atomic::Ordering::SeqCst;
use transition::{Shared, Step};
use types::{
    Attestation, AttestationData, BeaconBlock, Bits, Checkpoint, Fork, Root, SignedBeaconBlock, Ssz,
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
    let mut state = node.store.state(place).unwrap().clone();
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.process_slots(slot).unwrap();
    let mut block = BeaconBlock::zero(&s);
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
    payload.block_hash = block_hash(&s, payload, parent, &block.body.execution_requests);
    step.process_block(&block).unwrap();
    block.state_root = step.state_root();
    let root = block.root(&s);
    let mut signed = SignedBeaconBlock::zero(&s);
    signed.message = block;
    node.add(&signed).unwrap();
    save(node, &s, root, signed, Vec::new());
    root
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

/// Sets the clock of the fork choice.
fn set_time(node: &mut Node, slot: u64, ms: u64) {
    let start = node.store.genesis_time_ms + slot * node.settings.spec.slot_duration_ms;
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
        desk.pay(PROPOSER + u64::from(!is_own), [7; 20]);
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
