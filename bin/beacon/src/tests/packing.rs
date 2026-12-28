// Old blocks that move into packs while the node runs, and are given out as before.

use super::desk::with_gloas;
use crate::node::Node;
use crate::packing::{Packer, Packing};
use crate::serve::{Library, MOST_BYTES, Piece};
use reqresp::{BlocksByRange, Request};
use std::time::{Duration, Instant};
use store::{Checkpoint, Place, Pointers, Record};
use types::{BeaconState, Fork, Root, SignedBeaconBlock, Ssz, encode};

/// The first slot of Gloas, and the last block. That is in the third pack, so the first two can
/// be made.
const FIRST: u64 = 8;
const LAST: u64 = 140;

/// Saves blocks in the slots from `FIRST` on, each on the one before, and pointers whose anchors are
/// the last two, as a node keeps the pointers of the anchor before.
fn save_chain(node: &mut Node) -> Vec<Root> {
    let s = node.settings.spec.at(Fork::Gloas);
    let mut roots: Vec<Root> = Vec::new();
    for slot in FIRST..=LAST {
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.parent_root = roots.last().copied().unwrap_or([0; 32]);
        let root = signed.message.root(&s);
        let record = Record::block(root, encode(&s, &signed)).unwrap();
        node.database.save(&[record]).unwrap();
        roots.push(root);
    }
    for slot in [LAST - 1, LAST] {
        note_anchor(node, slot, roots[(slot - FIRST) as usize]);
    }
    node.anchor.slot = LAST;
    roots
}

/// Saves a state for a block, and pointers that begin with it.
pub(super) fn note_anchor(node: &mut Node, slot: u64, root: Root) {
    let s = node.spec_at(slot);
    let anchor = Place { slot, root };
    let mut state = BeaconState::zero(&s);
    state.slot = slot;
    let record = Record::state(root, encode(&s, &state)).unwrap();
    node.database.save(&[record]).unwrap();
    let checkpoint = Checkpoint {
        epoch: slot / 8,
        root,
    };
    node.database
        .point(Pointers {
            network: node.genesis.validators_root,
            anchor,
            head: anchor,
            justified: checkpoint,
            finalized: checkpoint,
        })
        .unwrap();
}

/// What another node gets that asks for all blocks.
fn answers(node: &Node) -> Vec<Vec<u8>> {
    let library = Library {
        node,
        columns: &[],
        earliest: 0,
        most: MOST_BYTES,
    };
    let mut chunks = Vec::new();
    for start_slot in [1, 65, 129] {
        let request = Request::BlocksByRange(BlocksByRange {
            start_slot,
            count: 64,
            step: 1,
        });
        for piece in library.answer(&request).unwrap() {
            match piece {
                Piece::Ready(chunk) => chunks.push(chunk),
                Piece::Blinded { .. } => panic!("a payload"),
            }
        }
    }
    chunks
}

fn count(node: &Node, folder: &str) -> usize {
    let path = format!("{}/{folder}", node.settings.folder);
    std::fs::read_dir(path).unwrap().count()
}

fn run_until(node: &mut Node, packing: &mut Packing, mut done: impl FnMut(&Node) -> bool) {
    let start = Instant::now();
    while !done(node) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "it took too long"
        );
        packing.run(node, 0);
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn old_blocks_are_packed_and_given_out_as_before() {
    with_gloas("packing", None, 1, |node| {
        let roots = save_chain(node);
        let before = answers(node);
        assert_eq!(before.len(), roots.len());
        let (packer, mut packing) = Packer::new(node.database.files());
        let thread = std::thread::spawn(move || packer.run());
        run_until(node, &mut packing, |node| {
            count(node, "packs") == 2 && node.database.index().packable(9).is_empty()
        });
        // Slots 128 to 140 aren't old enough.
        assert_eq!(count(node, "blocks"), 13);
        assert_eq!(answers(node), before);
        for (place, root) in roots.iter().enumerate() {
            assert_eq!(
                node.database.slot_of_block(root),
                Some(place as u64 + FIRST)
            );
        }
        drop(packing);
        thread.join().unwrap();
    });
}

#[test]
fn a_disk_that_refuses_a_pack_costs_nothing() {
    with_gloas("no-packs", None, 1, |node| {
        let roots = save_chain(node);
        let before = answers(node);
        // Where the packs would go, there is a file.
        let path = format!("{}/packs", node.settings.folder);
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, b"no folder").unwrap();
        let (packer, mut packing) = Packer::new(node.database.files());
        let thread = std::thread::spawn(move || packer.run());
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(500) {
            packing.run(node, 0);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(count(node, "blocks"), roots.len());
        assert_eq!(answers(node), before);

        // Later it is tried again.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        packing.run(node, 0);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(count(node, "packs"), 0);
        let later = crate::clock::milliseconds() + 700_000;
        while count(node, "blocks") > 13 {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "it took too long"
            );
            packing.run_at(later, node, 0);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(answers(node), before);
        drop(packing);
        thread.join().unwrap();
    });
}
