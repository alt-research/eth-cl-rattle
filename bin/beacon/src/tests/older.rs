// `beacon follow` fetches the blocks from before its first state from the node that it
// follows, which answers as `Other` does. The chain is that of the tests of backfill.rs:
// signed blocks of Electra, with slots that have none.

use super::backfill::{ANCHOR, Made, chain, key, start_at_anchor, with_nodes};
use crate::files::parse_block;
use crate::node::Node;
use crate::older::{Blocks, Older, REST_MS};
use follow::{Block, Place};
use store::Record;
use types::{Fork, Root, SignedBeaconBlock, Spec, Ssz, encode};

/// How the node that is followed answers.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way {
    Honest,
    /// It sends the block of slot 20 with another signature.
    BadSignature,
    /// For the block of slot 30, it sends the one before.
    WrongBlock,
    /// It doesn't have the block of slot 12.
    Missing,
}

struct Other<'a> {
    genesis: SignedBeaconBlock,
    made: &'a [Made],
    way: Way,
    /// The slots of the blocks that it was asked for.
    asked: Vec<u64>,
}

impl Other<'_> {
    fn new<'a>(node: &Node, made: &'a [Made], way: Way) -> Other<'a> {
        Other {
            genesis: genesis_block(node),
            made,
            way,
            asked: Vec::new(),
        }
    }
}

/// The block of the genesis, which nobody signs.
fn genesis_block(node: &Node) -> SignedBeaconBlock {
    let s = node.settings.spec.at(Fork::Electra);
    let place = node.store.find(&node.head).unwrap();
    let state = node.store.state(place).unwrap();
    let mut signed = SignedBeaconBlock::zero(&s);
    signed.message.state_root = state.root(&s);
    assert_eq!(signed.message.root(&s), node.head);
    signed
}

impl Blocks for Other<'_> {
    fn block_of(&mut self, spec: &Spec, root: &Root) -> Result<Option<Block>, String> {
        let s = spec.at(Fork::Electra);
        if *root == self.genesis.message.root(&s) {
            self.asked.push(0);
            let ssz = encode(&s, &self.genesis);
            let place = Place {
                slot: 0,
                root: *root,
            };
            let signed = self.genesis.clone();
            return Ok(Some(Block { place, signed, ssz }));
        }
        let Some(index) = self.made.iter().position(|one| one.root == *root) else {
            return Ok(None);
        };
        let mut signed = self.made[index].signed.clone();
        let slot = signed.message.slot;
        self.asked.push(slot);
        match self.way {
            Way::BadSignature if slot == 20 => {
                signed.signature = key(99).sign(b"another").to_bytes();
            }
            Way::WrongBlock if slot == 30 => signed = self.made[index - 1].signed.clone(),
            Way::Missing if slot == 12 => return Ok(None),
            _ => {}
        }
        let ssz = encode(&s, &signed);
        let (s, signed) = parse_block(spec, &ssz, "a block").unwrap();
        let place = Place {
            slot: signed.message.slot,
            root: signed.message.root(&s),
        };
        Ok(Some(Block { place, signed, ssz }))
    }

    fn envelope_of(&mut self, _root: &Root) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

/// Runs until nothing more comes, as `follow` does while it has the head. Gives how many
/// blocks were saved.
fn run(node: &mut Node, older: &mut Older, other: &mut Other) -> usize {
    let mut saved = 0;
    for _ in 0..20 {
        let count = older.run(node, other);
        if count == 0 {
            break;
        }
        saved += count;
    }
    saved
}

/// The blocks of the chain from slot `from` on are on the disk, byte for byte, and the
/// others aren't. The history names the oldest. From 0 on, that is the genesis block.
fn check(node: &Node, made: &[Made], from: u64) {
    let s = node.settings.spec.at(Fork::Electra);
    let mut oldest = None;
    if from == 0 {
        let genesis = genesis_block(node);
        let root = genesis.message.root(&s);
        let ssz = node.database.block(&root).unwrap();
        assert_eq!(ssz, Some(encode(&s, &genesis)));
        oldest = Some((0, root, [0; 32]));
    }
    for one in made {
        let slot = one.signed.message.slot;
        let ssz = node.database.block(&one.root).unwrap();
        if slot >= from {
            assert_eq!(ssz, Some(encode(&s, &one.signed)), "slot {slot}");
            oldest = oldest.or(Some((slot, one.root, one.signed.message.parent_root)));
        } else {
            assert_eq!(ssz, None, "slot {slot}");
        }
    }
    let history = node.database.index().history().unwrap();
    let (slot, root, parent) = oldest.unwrap();
    assert_eq!(history.oldest.slot, slot);
    assert_eq!(history.oldest.root, root);
    assert_eq!(history.parent, parent);
}

#[test]
fn older_blocks_come_from_the_node_that_is_followed() {
    with_nodes("older-all", 1, |nodes| {
        let node = &mut nodes[0];
        let made = chain(node, ANCHOR);
        start_at_anchor(node, &made);
        let mut older = Older::new(node);
        let mut other = Other::new(node, &made, Way::Honest);
        // Early in a slot, the head has the node to itself, and a batch that began late
        // would still go on when the next block comes. The node is halfway through a slot.
        let slot_ms = node.settings.spec.slot_duration_ms;
        let middle = node.store.time_ms;
        for percent in [10, 90] {
            node.store.time_ms = middle - slot_ms / 2 + slot_ms * percent / 100;
            assert_eq!(older.run(node, &mut other), 0);
        }
        assert!(other.asked.is_empty());
        node.store.time_ms = middle;
        // All but the anchor's block, and the genesis block.
        assert_eq!(run(node, &mut older, &mut other), made.len());
        check(node, &made, 0);
        // Each was asked for once.
        let mut asked = other.asked.clone();
        asked.sort();
        asked.dedup();
        assert_eq!(asked.len(), made.len());
        assert_eq!(other.asked.len(), made.len());
        // Another start has nothing left to do.
        let mut again = Older::new(node);
        node.store.time_ms += REST_MS;
        assert_eq!(again.run(node, &mut other), 0);
        assert_eq!(other.asked.len(), made.len());
    });
}

#[test]
fn bad_copies_are_refused_and_fetched_again_later() {
    for (way, slot) in [
        (Way::BadSignature, 20),
        (Way::WrongBlock, 30),
        (Way::Missing, 12),
    ] {
        with_nodes(&format!("older-{slot}"), 1, |nodes| {
            let node = &mut nodes[0];
            let made = chain(node, ANCHOR);
            start_at_anchor(node, &made);
            let mut older = Older::new(node);
            let mut other = Other::new(node, &made, way);
            run(node, &mut older, &mut other);
            // What came before the bad one is kept.
            check(node, &made, slot + 1);
            // It waits before it asks again.
            let asked = other.asked.len();
            assert_eq!(older.run(node, &mut other), 0, "{way:?}");
            assert_eq!(other.asked.len(), asked);
            node.store.time_ms += REST_MS;
            other.way = Way::Honest;
            run(node, &mut older, &mut other);
            check(node, &made, 0);
        });
    }
}

#[test]
fn a_restart_goes_on_from_the_history() {
    with_nodes("older-restart", 1, |nodes| {
        let node = &mut nodes[0];
        let made = chain(node, ANCHOR);
        start_at_anchor(node, &made);
        let mut other = Other::new(node, &made, Way::Honest);
        let mut older = Older::new(node);
        assert_eq!(older.run(node, &mut other), 32);
        drop(older);
        // A crash came after the next blocks were saved, before the history noted them.
        let oldest = node.database.index().history().unwrap().oldest;
        let s = node.settings.spec.at(Fork::Electra);
        let below: Vec<&Made> = made
            .iter()
            .filter(|one| one.signed.message.slot < oldest.slot)
            .rev()
            .take(5)
            .collect();
        for one in &below {
            let record = Record::block(one.root, encode(&s, &one.signed)).unwrap();
            node.database.save(&[record]).unwrap();
        }
        let asked = other.asked.len();
        let mut older = Older::new(node);
        assert_eq!(run(node, &mut older, &mut other), made.len() - 32);
        check(node, &made, 0);
        // Those on the disk were read from there.
        assert_eq!(other.asked.len() - asked, made.len() - 32 - 5);
    });
}
