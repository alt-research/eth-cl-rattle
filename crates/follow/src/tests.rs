use crate::{
    Ask, Block, Place, Planner, check_checkpoint, genesis_block, last_block, read_genesis,
    read_head,
};
use types::{BeaconState, Fork, Root, SignedBeaconBlock, Spec, Ssz};

fn root(name: u64) -> Root {
    let mut root = [0; 32];
    root[..8].copy_from_slice(&name.to_le_bytes());
    root
}

/// A block whose root is made up.
fn block(slot: u64, name: u64, parent: u64) -> Block {
    let mut signed = SignedBeaconBlock::zero(&Spec::mainnet(Fork::Fulu));
    signed.message.slot = slot;
    signed.message.parent_root = root(parent);
    Block {
        place: Place {
            slot,
            root: root(name),
        },
        signed,
        ssz: Vec::new(),
    }
}

/// A node that has some blocks, of which some are its chain, and one that follows it.
struct Pair {
    /// The slot, the name and the parent's name.
    theirs: Vec<(u64, u64, u64)>,
    ours: Vec<u64>,
    planner: Planner,
    asked: usize,
}

impl Pair {
    fn new() -> Pair {
        Pair {
            theirs: Vec::new(),
            ours: vec![0],
            planner: Planner::new(0),
            asked: 0,
        }
    }

    /// The blocks from the head back, by slot.
    fn chain(&self) -> Vec<(u64, u64, u64)> {
        let mut chain = vec![*self.theirs.last().unwrap()];
        while let Some(parent) = self
            .theirs
            .iter()
            .find(|block| block.1 == chain.last().unwrap().2)
        {
            chain.push(*parent);
        }
        chain
    }

    fn follow(&mut self, final_slot: u64) -> Result<(), &'static str> {
        loop {
            self.asked += 1;
            let found = match self.planner.next() {
                Ask::Head => {
                    let head = self.theirs.last().unwrap();
                    if self.ours.contains(&head.1) {
                        return Ok(());
                    }
                    self.planner.go_to(Place {
                        slot: head.0,
                        root: root(head.1),
                    });
                    continue;
                }
                Ask::BlockAt(slot) => self.chain().into_iter().find(|block| block.0 == slot),
                Ask::BlockOf(name) => {
                    let found = self.theirs.iter().find(|block| root(block.1) == name);
                    found.copied()
                }
            };
            let is_known = found.is_some_and(|block| self.ours.contains(&block.2));
            let found = found.map(|(slot, name, parent)| block(slot, name, parent));
            for block in self.planner.take(found, is_known, final_slot)? {
                let parent = block.signed.message.parent_root;
                assert!(self.ours.iter().any(|name| root(*name) == parent));
                let name = u64::from_le_bytes(block.place.root[..8].try_into().unwrap());
                assert!(!self.ours.contains(&name));
                self.ours.push(name);
            }
        }
    }
}

#[test]
fn a_long_chain_with_empty_slots() {
    let mut pair = Pair::new();
    let mut parent = 0;
    for slot in 1..500 {
        if slot % 7 != 0 && !(100..150).contains(&slot) {
            pair.theirs.push((slot, slot, parent));
            parent = slot;
        }
    }
    pair.follow(0).unwrap();
    assert_eq!(pair.ours.len(), pair.theirs.len() + 1);
    // Each slot is asked for about once.
    assert!(pair.asked < 510, "{}", pair.asked);
}

#[test]
fn forks() {
    let mut pair = Pair::new();
    for slot in 1..60 {
        pair.theirs.push((slot, slot, slot - 1));
    }
    pair.follow(0).unwrap();
    // Another chain from slot 40 on wins, first near and then far ahead.
    for slot in 41..62 {
        let parent = if slot == 41 { 40 } else { 1000 + slot - 1 };
        pair.theirs.push((slot, 1000 + slot, parent));
    }
    pair.follow(40).unwrap();
    assert!(pair.ours.contains(&1061));
    for slot in 42..200 {
        let parent = if slot == 42 { 1041 } else { 2000 + slot - 1 };
        pair.theirs.push((slot, 2000 + slot, parent));
    }
    pair.follow(41).unwrap();
    assert!(pair.ours.contains(&2199));
}

#[test]
fn chains_without_what_is_final() {
    let mut pair = Pair::new();
    for slot in 1..60 {
        pair.theirs.push((slot, 1000 + slot, 1000 + slot - 1));
    }
    assert!(pair.follow(5).is_err());
    // It starts over.
    assert_eq!(pair.planner.next(), Ask::Head);
}

#[test]
fn wrong_blocks() {
    let head = Place {
        slot: 9,
        root: root(9),
    };
    // Nothing was asked for.
    let mut planner = Planner::new(0);
    assert!(planner.take(Some(block(9, 9, 8)), true, 0).is_err());
    // Another root.
    planner.go_to(head);
    assert_eq!(planner.next(), Ask::BlockOf(root(9)));
    assert!(planner.take(Some(block(9, 7, 8)), true, 0).is_err());
    // A parent that isn't older.
    planner.go_to(head);
    let blocks = planner.take(Some(block(9, 9, 8)), false, 0).unwrap();
    assert!(blocks.is_empty());
    assert_eq!(planner.next(), Ask::BlockOf(root(8)));
    assert!(planner.take(Some(block(9, 8, 7)), true, 0).is_err());
    // Another slot.
    planner.go_to(Place {
        slot: 99,
        root: root(9),
    });
    assert_eq!(planner.next(), Ask::BlockAt(1));
    assert!(planner.take(Some(block(2, 2, 1)), true, 0).is_err());
    // The head is gone.
    planner.go_to(head);
    assert!(planner.take(None, false, 0).unwrap().is_empty());
    assert_eq!(planner.next(), Ask::Head);
}

/// A node that said that slots were empty although they weren't can't stop it for good.
#[test]
fn slots_said_to_be_empty_are_asked_for_again() {
    let mut pair = Pair::new();
    for slot in 1..=5000 {
        pair.theirs.push((slot, slot, slot - 1));
    }
    let head = Place {
        slot: 5000,
        root: root(5000),
    };
    pair.planner.go_to(head);
    while let Ask::BlockAt(_) = pair.planner.next() {
        assert!(pair.planner.take(None, false, 0).unwrap().is_empty());
    }
    // From near the head back, the blocks are too many.
    let mut slot = 5000;
    loop {
        assert_eq!(pair.planner.next(), Ask::BlockOf(root(slot)));
        let taken = pair
            .planner
            .take(Some(block(slot, slot, slot - 1)), false, 0);
        if taken.is_err() {
            break;
        }
        slot -= 1;
    }
    // Once it tells the truth, all blocks come.
    pair.follow(0).unwrap();
    assert_eq!(pair.ours.len(), 5001);
}

#[test]
fn the_genesis() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut state = BeaconState::zero(&s);
    state.genesis_time = 5;
    let mut block = SignedBeaconBlock::zero(&s);
    state.latest_block_header.body_root = block.message.body.root(&s);
    block.message.state_root = state.root(&s);
    let found = genesis_block(&s, &state).unwrap();
    assert!(found == block);
    assert_eq!(last_block(&s, &state), block.message.root(&s));

    assert!(check_checkpoint(&s, &state, 5, &[0; 32]).is_err());
    state.latest_block_header.body_root = [1; 32];
    assert!(genesis_block(&s, &state).is_err());
    state.slot = 1;
    assert!(genesis_block(&s, &state).is_err());
}

#[test]
fn answers() {
    let genesis = br#"{"data":{"genesis_time":"1590832934","genesis_validators_root":
        "0x0100000000000000000000000000000000000000000000000000000000000000",
        "genesis_fork_version":"0x00000000"}}"#;
    let found = read_genesis(genesis).unwrap();
    assert_eq!((found.time, found.validators_root), (1590832934, root(1)));
    let head = br#"{"execution_optimistic":false,"finalized":false,"data":{"root":
        "0x0200000000000000000000000000000000000000000000000000000000000000",
        "canonical":true,"header":{"message":{"slot":"7","proposer_index":"1"},
        "signature":"0x"}}}"#;
    let place = Place {
        slot: 7,
        root: root(2),
    };
    assert_eq!(read_head(head), Some(place));
    for bad in [&b"{}"[..], b"", b"[]", br#"{"data":{"root":"0x02"}}"#] {
        assert_eq!(read_head(bad), None);
        assert_eq!(read_genesis(bad), None);
    }
}
