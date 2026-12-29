// What other nodes get from the database.

use crate::backfill::kept_epochs;
use crate::files::parse_block;
use crate::node::Node;
use crate::serve::{Library, MOST_BYTES, Piece};
use crate::tests::desk::with_gloas;
use crate::tests::explorer::Rest;
use beacon_api::{Id, Node as _};
use reqresp::{
    Answer, BlocksByHead, BlocksByRange, Code, ColumnsByRange, Request, SlotRange, write_answer,
    write_error,
};
use store::{Kind, Name, Record};
use types::network::DataColumnSidecar;
use types::{
    FORKS, Fork, Root, Seq, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

/// The first slot of Gloas in the tests' chain.
const FIRST: u64 = 8;

/// Saves a chain with a block in each slot. Those of the slots in `empty` are followed by one
/// that leaves out their payload. Gives the blocks' roots.
fn save_chain(node: &mut Node, slots: u64, empty: &[u64]) -> Vec<Root> {
    let s = node.settings.spec.at(Fork::Gloas);
    let mut roots = Vec::new();
    let mut last_hash = [0xaa; 32];
    // As if the chain started from its last block.
    node.anchor.slot = FIRST + slots;
    for slot in FIRST..FIRST + slots {
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.parent_root = roots.last().copied().unwrap_or([7; 32]);
        let bid = &mut signed.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = last_hash;
        bid.block_hash = [slot as u8; 32];
        let root = signed.message.root(&s);
        if !empty.contains(&slot) {
            last_hash = [slot as u8; 32];
        }
        let mut column = DataColumnSidecar::zero(&s);
        column.slot = slot;
        column.index = 3;
        column.beacon_block_root = root;
        let records = [
            Record::block(root, encode(&s, &signed)).unwrap(),
            Record::envelope(slot, root, encode(&s, &envelope(node, slot, root))),
            Record::columns(slot, root, vec![(3, encode(&s, &column))]).unwrap(),
        ];
        node.database.save(&records).unwrap();
        roots.push(root);
    }
    roots
}

fn envelope(node: &Node, slot: u64, root: Root) -> SignedExecutionPayloadEnvelope {
    let s = node.settings.spec.at(Fork::Gloas);
    let mut signed = SignedExecutionPayloadEnvelope::zero(&s);
    signed.message.beacon_block_root = root;
    signed.message.payload.slot_number = slot;
    signed.message.payload.block_hash = [slot as u8; 32];
    signed
}

fn ask(node: &Node, request: Request) -> Vec<Vec<u8>> {
    ask_for(node, request, MOST_BYTES)
}

fn ask_for(node: &Node, request: Request, most: usize) -> Vec<Vec<u8>> {
    let library = Library {
        node,
        columns: &[3],
        earliest: 0,
        most,
    };
    let mut chunks = Vec::new();
    for piece in library.answer(&request).unwrap() {
        let Piece::Ready(chunk) = piece else {
            panic!("an envelope isn't whole");
        };
        chunks.push(chunk);
    }
    chunks
}

/// What an answer with these slots' payloads looks like.
fn payloads(node: &Node, roots: &[Root], slots: &[u64]) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    for slot in slots {
        let signed = envelope(node, *slot, roots[(*slot - FIRST) as usize]);
        let genesis = node.genesis.validators_root;
        chunks.push(write_answer(
            node.settings.spec,
            genesis,
            &Answer::Payload(signed),
        ));
    }
    chunks
}

#[test]
fn only_payloads_of_the_chain_are_sent_for_a_range() {
    with_gloas("payloads", None, 1, |node| {
        let roots = save_chain(node, 6, &[10, 12]);
        let range = |start_slot, count| Request::PayloadsByRange(SlotRange { start_slot, count });
        // Nothing says that the last block's payload counts, which isn't the head.
        assert_eq!(
            ask(node, range(FIRST, 128)),
            payloads(node, &roots, &[8, 9, 11])
        );
        // The block after the range decides about the last one in it.
        assert_eq!(ask(node, range(8, 2)), payloads(node, &roots, &[8, 9]));
        assert_eq!(ask(node, range(9, 2)), payloads(node, &roots, &[9]));
        assert!(ask(node, range(10, 1)).is_empty() && ask(node, range(11, 0)).is_empty());
        // Whoever asks by the root may need it for another chain.
        let asked = Seq::new(vec![roots[2], [9; 32], roots[5]]);
        assert_eq!(
            ask(node, Request::PayloadsByRoot(asked)),
            payloads(node, &roots, &[10, 13])
        );
    });
}

#[test]
fn blocks_and_columns_of_gloas_are_sent() {
    with_gloas("columns", None, 1, |node| {
        save_chain(node, 4, &[]);
        let blocks = Request::BlocksByRange(BlocksByRange {
            start_slot: 9,
            count: 2,
            step: 1,
        });
        assert_eq!(ask(node, blocks).len(), 2);
        for (columns, count) in [(vec![3], 4), (vec![1, 3, 5], 4), (vec![1], 0)] {
            let request = Request::ColumnsByRange(ColumnsByRange {
                start_slot: 0,
                count: 20,
                columns: Seq::new(columns),
            });
            assert_eq!(ask(node, request).len(), count);
        }
    });
}

/// While other nodes have taken much of the memory, an answer has less. It is never empty then,
/// so that the other node gets on.
#[test]
fn an_answer_ends_with_the_bytes_that_it_may_have() {
    with_gloas("budget", None, 1, |node| {
        save_chain(node, 4, &[]);
        let request = Request::BlocksByRange(BlocksByRange {
            start_slot: FIRST,
            count: 4,
            step: 1,
        });
        let all = ask(node, request.clone());
        assert_eq!(all.len(), 4);
        let two = all[0].len() + all[1].len();
        for (most, count) in [(1, 1), (two, 2), (two + 1, 3), (MOST_BYTES, 4)] {
            assert_eq!(ask_for(node, request.clone(), most), all[..count]);
        }
    });
}

/// Saves a block that isn't in the chain of `save_chain`, with a column. Gives its root.
fn save_other(node: &mut Node, slot: u64, parent_root: Root) -> Root {
    let s = node.settings.spec.at(Fork::Gloas);
    let mut signed = SignedBeaconBlock::zero(&s);
    signed.message.slot = slot;
    signed.message.proposer_index = 5;
    signed.message.parent_root = parent_root;
    let root = signed.message.root(&s);
    let mut column = DataColumnSidecar::zero(&s);
    column.slot = slot;
    column.index = 3;
    column.beacon_block_root = root;
    let records = [
        Record::block(root, encode(&s, &signed)).unwrap(),
        Record::columns(slot, root, vec![(3, encode(&s, &column))]).unwrap(),
    ];
    node.database.save(&records).unwrap();
    root
}

/// Blocks of a branch that lost can stay on the disk for a while, though the fork choice has
/// forgotten them like the final ones.
#[test]
fn blocks_that_lost_are_not_given_for_the_final_chain() {
    with_gloas("lost", None, 1, |node| {
        // Slots 8 to 17, and nothing but the fork choice says which of them is final.
        let roots = save_chain(node, 10, &[]);
        node.store.finalized.root = roots[9];
        let low = save_other(node, 10, roots[1]);
        let high = save_other(node, 11, low);
        // Its parent is final, but it isn't.
        let late = save_other(node, 18, roots[9]);
        // Nothing is known of the time before the oldest block, so this counts as final.
        let old = save_other(node, 5, [6; 32]);

        let blocks = |node: &Node, start_slot, count| {
            let step = 1;
            ask(
                node,
                Request::BlocksByRange(BlocksByRange {
                    start_slot,
                    count,
                    step,
                }),
            )
        };
        let named = |node: &Node, roots: &[Root]| {
            ask(node, Request::BlocksByRoot(Seq::new(roots.to_vec())))
        };
        assert_eq!(blocks(node, FIRST, 128), named(node, &roots));
        assert_eq!(blocks(node, 10, 2), named(node, &roots[2..4]));
        assert_eq!(blocks(node, 0, 9), named(node, &[old, roots[0]]));
        assert!(blocks(node, 18, 5).is_empty());
        let columns = |node: &Node, start_slot, count| {
            ask(
                node,
                Request::ColumnsByRange(ColumnsByRange {
                    start_slot,
                    count,
                    columns: Seq::new(vec![3]),
                }),
            )
        };
        assert_eq!(columns(node, FIRST, 128).len(), 10);
        assert_eq!(columns(node, 10, 1).len(), 1);
        // Whoever asks by the root gets them.
        assert_eq!(named(node, &[low, high, late]).len(), 3);

        // It goes back no further than it has to.
        assert_eq!(node.final_chain(FIRST, 100).len(), 10);
        assert_eq!(node.final_chain(14, 15).len(), 4);

        let mut rest = Rest::new();
        let api = &rest.api(node);
        for (root, is_final) in [(roots[2], true), (old, true), (low, false), (late, false)] {
            let place = api.find_block(&Id::Root(root)).unwrap();
            assert_eq!(place.root, root);
            assert_eq!(
                (place.is_canonical, place.is_finalized),
                (is_final, is_final)
            );
        }
        assert_eq!(api.find_block(&Id::Slot(10)).unwrap().root, roots[2]);
        assert_eq!(api.find_block(&Id::Slot(11)).unwrap().root, roots[3]);
        assert!(api.find_block(&Id::Slot(18)).is_none());
        assert_eq!(api.find_blocks(Some(10), None).len(), 2);
    });
}

/// A request with another step than 1 is charged as one block, as the specs let it have no more,
/// so it gets no more.
#[test]
fn a_range_with_another_step_gets_one_block() {
    with_gloas("step", None, 1, |node| {
        save_chain(node, 4, &[]);
        for step in [0, 2, 3, 1000] {
            let request = Request::BlocksByRange(BlocksByRange {
                start_slot: FIRST,
                count: 4,
                step,
            });
            let chunks = ask(node, request.clone());
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks.len() as u64, request.most_chunks(node.settings.spec));
        }
    });
}

/// From a block back to its ancestors, as far as the node has them and the specs want them kept.
#[test]
fn a_block_is_sent_with_its_ancestors() {
    with_gloas("ancestors", None, 1, |node| {
        let roots = save_chain(node, 12, &[]);
        let by_root = |node: &Node, places: &[usize]| {
            let wanted = places.iter().map(|place| roots[*place]).collect();
            ask(node, Request::BlocksByRoot(Seq::new(wanted)))
        };
        let by_head = |node: &Node, beacon_root, count| {
            let wanted = BlocksByHead { beacon_root, count };
            ask(node, Request::BlocksByHead(wanted))
        };
        let refusal = vec![write_error(Code::ResourceUnavailable, b"not kept here")];
        assert_eq!(by_head(node, roots[4], 3), by_root(node, &[4, 3, 2]));
        assert_eq!(by_head(node, roots[4], 1), by_root(node, &[4]));
        assert_eq!(by_head(node, roots[2], 128), by_root(node, &[2, 1, 0]));
        assert_eq!(by_head(node, roots[11], u64::MAX).len(), 12);
        assert!(by_head(node, roots[4], 0).is_empty());
        assert_eq!(by_head(node, [9; 32], 3), refusal);
        // The genesis has no block before it.
        let genesis = node.first_block.as_ref().unwrap().root;
        assert_eq!(by_head(node, genesis, 5).len(), 1);

        // Much later, only the blocks from slot 16 on have to be kept.
        let spec = node.settings.spec;
        let epoch = kept_epochs(spec, 1000) + 2;
        let slot = epoch * spec.slots_per_epoch;
        node.store.time_ms = node.store.genesis_time_ms + slot * spec.slot_duration_ms;
        assert_eq!(by_head(node, roots[10], 128), by_root(node, &[10, 9, 8]));
        assert_eq!(by_head(node, roots[8], 128), by_root(node, &[8]));
        for root in [roots[7], genesis] {
            assert_eq!(by_head(node, root, 128), refusal);
        }
    });
}

/// A block of any fork is saved under its slot and with its parent, and is read with the rules of
/// its fork, though its signature is longer from Izar on.
#[test]
fn blocks_of_all_forks_are_known_by_their_bytes() {
    let mut spec = Spec::minimal(Fork::Phase0);
    for (i, epoch) in spec.epochs.iter_mut().enumerate() {
        *epoch = i as u64 * 2;
    }
    for fork in FORKS {
        let s = spec.at(fork);
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = (fork.index() as u64 * 2 + 1) * s.slots_per_epoch + 3;
        signed.message.proposer_index = 5;
        signed.message.parent_root = [fork.index() as u8 + 1; 32];
        let ssz = encode(&s, &signed);
        let record = Record::block([9; 32], ssz.clone()).unwrap();
        let name = Name::of_block(Kind::Block, signed.message.slot, [9; 32]);
        assert!(record.name == name, "{}", fork.name());
        assert_eq!(record.parent, signed.message.parent_root);
        let (rules, read) = parse_block(&spec, &ssz, "it").unwrap();
        assert!(rules.fork == fork && read == signed, "{}", fork.name());
    }
}
