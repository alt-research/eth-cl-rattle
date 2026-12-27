// Tests of fetching older blocks: a chain that nodes give out, some of them badly, and a
// node that started at its newest block.

use crate::{Ask, Backfill, Bid, Blame, DataKind, Done, Link, Needs, Windows};
use follow::{Block, Place};
use reqresp::{Request, StatusV2};
use std::collections::HashMap;
use types::{Fork, Root, SignedBeaconBlock, Spec, Ssz};

/// The root of a made-up block, by its slot and its chain.
fn root(slot: u64, fork: u8) -> Root {
    let mut root = [fork; 32];
    root[..8].copy_from_slice(&slot.to_le_bytes());
    root[8] = 1;
    root
}

/// The hash of the payload that a block promises.
fn hash(slot: u64) -> Root {
    let mut hash = [7; 32];
    hash[..8].copy_from_slice(&slot.to_le_bytes());
    hash
}

fn block(slot: u64, fork: u8, parent: Root) -> Block {
    let mut signed = SignedBeaconBlock::zero(&Spec::mainnet(Fork::Phase0));
    signed.message.slot = slot;
    signed.message.parent_root = parent;
    let place = Place {
        slot,
        root: root(slot, fork),
    };
    Block {
        place,
        signed,
        ssz: Vec::new(),
    }
}

fn status(head: u64, earliest: u64) -> StatusV2 {
    StatusV2 {
        fork_digest: [1; 4],
        finalized_root: [1; 32],
        finalized_epoch: head / 32,
        head_root: root(head, 0),
        head_slot: head,
        earliest_available_slot: earliest,
    }
}

/// How a node behaves.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way {
    Honest,
    /// It says that ranges have no blocks.
    Empty,
    /// It leaves out every third block of a range.
    Gaps,
    /// It never answers, so that its requests fail.
    Silent,
    /// It gives the blocks of another chain, which has the same slots.
    Other,
    /// It gives only the oldest half of a range.
    Short,
    /// It has blocks but no data.
    NoData,
}

/// One block of the chain, with what goes with it.
#[derive(Clone)]
struct Slot {
    slot: u64,
    parent: Root,
    needs: Needs,
    /// Whether its payload was revealed, from Gloas on.
    is_revealed: bool,
}

const COLUMNS: [u64; 4] = [3, 40, 77, 120];

struct World {
    chain: Vec<Slot>,
    ways: Vec<Way>,
    backfill: Backfill,
    windows: Windows,
    now: u64,
    done: Vec<Done>,
    blames: HashMap<u64, Vec<Blame>>,
    asks: u64,
}

impl World {
    /// Blocks in most slots from 0 up to `anchor`. Deneb blobs come before `fulu`, columns
    /// from then on, and bids from `gloas` on.
    fn new(anchor: u64, fulu: u64, gloas: u64, target: u64, ways: &[Way]) -> World {
        let mut chain: Vec<Slot> = Vec::new();
        let mut payload = [0; 32];
        for slot in 0..=anchor {
            if slot % 7 == 3 && slot != anchor {
                continue;
            }
            let parent = chain.last().map_or([0; 32], |last| root(last.slot, 0));
            let mut needs = Needs {
                blobs: 0,
                columns: false,
                bid: None,
            };
            if slot >= gloas {
                needs.bid = Some(Bid {
                    block_hash: hash(slot),
                    parent_hash: payload,
                    has_blobs: slot % 3 == 0,
                });
            } else if slot >= fulu {
                needs.columns = slot % 2 == 0;
            } else if slot % 4 == 0 {
                needs.blobs = 1 + slot % 3;
            }
            let is_revealed = slot >= gloas && slot % 5 != 0;
            if is_revealed || slot < gloas {
                payload = hash(slot);
            }
            chain.push(Slot {
                slot,
                parent,
                needs,
                is_revealed,
            });
        }
        let last = chain.last().unwrap().clone();
        let oldest = Link {
            slot: anchor,
            root: root(anchor, 0),
            parent: last.parent,
        };
        let child_hash = last.needs.bid.map(|bid| bid.parent_hash);
        let mut backfill = Backfill::new(oldest, child_hash, target, None, COLUMNS.to_vec());
        for (place, way) in ways.iter().enumerate() {
            let columns = if *way == Way::NoData {
                Vec::new()
            } else {
                vec![3, 40, 77, 120, 5]
            };
            backfill.update(place as u64 + 1, status(anchor + 100, 0), columns);
        }
        World {
            chain,
            ways: ways.to_vec(),
            backfill,
            windows: Windows {
                blobs_from: 0,
                columns_from: 0,
            },
            now: 1,
            done: Vec::new(),
            blames: HashMap::new(),
            asks: 0,
        }
    }

    fn at(&self, slot: u64) -> Option<&Slot> {
        self.chain.iter().find(|one| one.slot == slot)
    }

    fn give(&mut self, number: u64, slot: &Slot, fork: u8) {
        let parent = if fork == 0 {
            slot.parent
        } else {
            root(slot.slot.saturating_sub(1), fork)
        };
        let block = block(slot.slot, fork, parent);
        self.backfill.take_block(number, block, slot.needs);
    }

    fn answer(&mut self, ask: Ask) {
        self.asks += 1;
        let way = self.ways[ask.peer as usize - 1];
        let number = ask.number;
        if way == Way::Silent {
            self.backfill.end(number, false, self.now);
            return;
        }
        match &ask.request {
            Request::BlocksByRange(range) => {
                let last = range.start_slot + range.count - 1;
                let mut slots: Vec<Slot> = self
                    .chain
                    .iter()
                    .filter(|one| one.slot >= range.start_slot && one.slot <= last)
                    .cloned()
                    .collect();
                if way == Way::Short {
                    slots.truncate(slots.len() / 2);
                }
                for (place, slot) in slots.iter().enumerate() {
                    match way {
                        Way::Empty => {}
                        Way::Gaps if place % 3 == 1 => {}
                        Way::Other => self.give(number, slot, 1),
                        _ => self.give(number, slot, 0),
                    }
                }
            }
            Request::BlocksByRoot(roots) => {
                for wanted in roots.iter() {
                    let slot = u64::from_le_bytes(wanted[..8].try_into().unwrap());
                    if let Some(one) = self.at(slot).cloned()
                        && root(slot, 0) == *wanted
                        && way != Way::Empty
                    {
                        self.give(number, &one, 0);
                    }
                }
            }
            Request::BlobsByRange(range) | Request::PayloadsByRange(range) => {
                let is_blobs = matches!(ask.request, Request::BlobsByRange(_));
                let last = range.start_slot + range.count - 1;
                if way == Way::NoData || way == Way::Empty {
                    self.backfill.end(number, true, self.now);
                    return;
                }
                let slots: Vec<Slot> = self
                    .chain
                    .iter()
                    .filter(|one| one.slot >= range.start_slot && one.slot <= last)
                    .cloned()
                    .collect();
                for one in slots {
                    let at = root(one.slot, 0);
                    if is_blobs {
                        for index in 0..one.needs.blobs {
                            self.backfill.take_data(
                                number,
                                DataKind::Blobs,
                                &at,
                                index,
                                vec![index as u8],
                            );
                        }
                    } else if one.is_revealed {
                        assert!(self.backfill.block(&at).is_some());
                        self.backfill.take_payload(number, &at, vec![1]);
                    }
                }
            }
            Request::ColumnsByRange(range) => {
                let last = range.start_slot + range.count - 1;
                for one in self.chain.clone() {
                    let has_blobs = one.needs.columns
                        || one
                            .needs
                            .bid
                            .is_some_and(|bid| bid.has_blobs && one.is_revealed);
                    if one.slot < range.start_slot || one.slot > last || !has_blobs {
                        continue;
                    }
                    for column in range.columns.iter() {
                        let at = root(one.slot, 0);
                        self.backfill.take_data(
                            number,
                            DataKind::Columns,
                            &at,
                            *column,
                            vec![*column as u8],
                        );
                    }
                }
            }
            _ => panic!("not asked by backfill"),
        }
        self.backfill.end(number, true, self.now);
    }

    fn run(&mut self, rounds: u64) -> bool {
        for _ in 0..rounds {
            let asks = self.backfill.next(self.now, &self.windows, true);
            for ask in asks {
                assert!(Backfill::owns(ask.number));
                self.answer(ask);
            }
            for (peer, blame) in self.backfill.take_blames() {
                self.blames.entry(peer).or_default().push(blame);
            }
            self.done.extend(self.backfill.take_done());
            if self.backfill.is_done() {
                return true;
            }
            self.now += 1_000;
        }
        false
    }

    /// The blocks that were done are those of the chain, newest first, down to `target`,
    /// with all that they need.
    fn check(&self, target: u64) {
        let anchor = self.chain.last().unwrap().slot;
        let expected: Vec<&Slot> = self
            .chain
            .iter()
            .rev()
            .filter(|one| one.slot < anchor)
            .collect();
        let mut place = 0;
        for done in &self.done {
            let one = expected[place];
            place += 1;
            assert_eq!(done.block.place.root, root(one.slot, 0));
            let mut indices: Vec<u64> = done.data.iter().map(|(index, _)| *index).collect();
            indices.sort();
            let in_window = |from: u64| one.slot >= from;
            if one.needs.blobs > 0 && in_window(self.windows.blobs_from) {
                assert_eq!(
                    indices,
                    (0..one.needs.blobs).collect::<Vec<_>>(),
                    "{}",
                    one.slot
                );
            } else if (one.needs.columns
                || one
                    .needs
                    .bid
                    .is_some_and(|bid| bid.has_blobs && one.is_revealed))
                && in_window(self.windows.columns_from)
            {
                assert_eq!(indices, COLUMNS.to_vec(), "slot {}", one.slot);
            } else {
                assert!(indices.is_empty(), "slot {}", one.slot);
            }
            assert_eq!(done.payload.is_some(), one.is_revealed, "slot {}", one.slot);
        }
        let last = self.done.last().unwrap().block.place.slot;
        assert!(last <= target || last == 0, "stopped at {last}");
        assert!(place == expected.len() || expected[place].slot < last);
    }
}

#[test]
fn honest_nodes() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest, Way::Honest]);
    assert!(world.run(400));
    world.check(0);
    // Ten ranges of blocks, and data a span of slots at a time.
    assert!(world.asks < 80, "{}", world.asks);
    assert_eq!(world.done.last().unwrap().block.place.slot, 0);
    assert!(world.blames.is_empty());
    assert!(world.backfill.is_linked());
}

#[test]
fn only_to_the_target() {
    let mut world = World::new(300, 100, 200, 150, &[Way::Honest]);
    assert!(world.run(400));
    world.check(150);
    let last = world.done.last().unwrap().block.place.slot;
    assert!(last <= 150 && last >= 140, "{last}");
}

#[test]
fn data_out_of_its_window_is_not_asked_for() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest]);
    world.windows = Windows {
        blobs_from: 60,
        columns_from: 250,
    };
    assert!(world.run(400));
    world.check(0);
}

#[test]
fn dishonest_nodes_are_blamed_and_others_help() {
    for way in [
        Way::Empty,
        Way::Gaps,
        Way::Silent,
        Way::Other,
        Way::Short,
        Way::NoData,
    ] {
        let mut world = World::new(300, 100, 200, 0, &[way, Way::Honest]);
        assert!(world.run(2_000), "{way:?}");
        world.check(0);
        let blames = world.blames.get(&1).cloned().unwrap_or_default();
        assert!(
            !world.blames.contains_key(&2),
            "{way:?}: {:?}",
            world.blames
        );
        match way {
            Way::Empty | Way::Gaps | Way::Short => assert!(blames.contains(&Blame::Withheld)),
            Way::Other => assert!(blames.contains(&Blame::BadBlock), "{blames:?}"),
            Way::Silent | Way::NoData => assert!(blames.is_empty()),
            Way::Honest => {}
        }
    }
}

#[test]
fn nothing_but_dishonest_nodes() {
    for way in [Way::Empty, Way::Silent] {
        let mut world = World::new(100, 0, 1000, 0, &[way]);
        assert!(!world.run(200), "{way:?}");
        assert!(world.done.is_empty(), "{way:?}");
    }
    // Blocks asked for by their roots can't be wrong, so even this one is of use.
    let mut world = World::new(100, 0, 1000, 0, &[Way::Other]);
    assert!(world.run(20_000));
    world.check(0);
    assert!(world.blames[&1].contains(&Blame::BadBlock));
}

#[test]
fn nodes_without_old_blocks_are_not_asked() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest]);
    world.backfill.update(1, status(400, 250), COLUMNS.to_vec());
    assert!(!world.run(100));
    assert!(world.done.iter().all(|done| done.block.place.slot >= 250));
    world.backfill.update(2, status(400, 0), COLUMNS.to_vec());
    world.ways.push(Way::Honest);
    assert!(world.run(400));
    world.check(0);
}

#[test]
fn a_node_that_leaves_owes_nothing() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest, Way::Honest]);
    let asks = world.backfill.next(world.now, &world.windows, true);
    assert!(!asks.is_empty());
    world.backfill.remove(1, world.now);
    for ask in asks {
        if ask.peer != 1 {
            world.answer(ask);
        }
    }
    assert!(world.run(400));
    world.check(0);
}

#[test]
fn nothing_is_asked_while_the_head_needs_the_nodes() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest]);
    assert!(world.backfill.next(1, &world.windows, false).is_empty());
}

#[test]
fn a_restart_goes_on_from_the_oldest_block() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest]);
    world.run(10);
    let saved = world.done.last().unwrap().block.place;
    let parent = world.done.last().unwrap().block.signed.message.parent_root;
    // As after a restart: what was done is on the disk.
    let one = world.at(saved.slot).unwrap().clone();
    let child_hash = one.needs.bid.map(|bid| bid.parent_hash);
    let oldest = Link {
        slot: saved.slot,
        root: saved.root,
        parent,
    };
    let mut before = std::mem::take(&mut world.done);
    world.backfill = Backfill::new(oldest, child_hash, 0, None, COLUMNS.to_vec());
    world.backfill.update(1, status(400, 0), COLUMNS.to_vec());
    assert!(world.run(400));
    before.append(&mut world.done);
    world.done = before;
    world.check(0);
}

#[test]
fn the_genesis_block_is_not_asked_for_if_known() {
    let mut world = World::new(40, 0, 1000, 0, &[Way::Honest]);
    let last = world.chain.last().unwrap().clone();
    let oldest = Link {
        slot: 40,
        root: root(40, 0),
        parent: last.parent,
    };
    world.backfill = Backfill::new(oldest, None, 0, Some(root(0, 0)), COLUMNS.to_vec());
    world.backfill.update(1, status(100, 0), COLUMNS.to_vec());
    assert!(world.run(100));
    assert_eq!(world.done.last().unwrap().block.place.slot, 1);
}

/// Whether a block of the chain has columns, from Fulu on.
fn has_columns(one: &Slot) -> bool {
    one.needs.columns
        || one
            .needs
            .bid
            .is_some_and(|bid| bid.has_blobs && one.is_revealed)
}

#[test]
fn columns_of_blocks_on_the_disk() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest, Way::NoData, Way::Honest]);
    // The node kept 40 and 120, and keeps 3 and 77 as well now.
    let mut plan = Backfill::for_columns(COLUMNS.to_vec(), 0);
    for peer in 1..=3 {
        let columns = if peer == 2 {
            Vec::new()
        } else {
            COLUMNS.to_vec()
        };
        plan.update(peer, status(400, 0), columns);
    }
    let chain: Vec<Slot> = world.chain.iter().rev().cloned().collect();
    for one in &chain {
        let missing = if has_columns(one) {
            vec![3, 77]
        } else {
            Vec::new()
        };
        let place = Place {
            slot: one.slot,
            root: root(one.slot, 0),
        };
        let mut wanted = block(one.slot, 0, one.parent);
        wanted.place = place;
        plan.add_wanted(wanted, one.needs, missing);
    }
    world.backfill = plan;
    world.windows.columns_from = 150;
    let mut asks = 0;
    for _ in 0..400 {
        for ask in world.backfill.next(world.now, &world.windows, true) {
            assert!(Backfill::is_for_columns(ask.number));
            assert!(matches!(ask.request, Request::ColumnsByRange(_)));
            asks += 1;
            world.answer(ask);
        }
        world.done.extend(world.backfill.take_done());
        if world.backfill.is_done() {
            break;
        }
        world.now += 1_000;
    }
    assert!(world.backfill.is_done());
    // All blocks, newest first, with the two columns that they lacked, but none out of the
    // window.
    assert_eq!(world.done.len(), chain.len());
    for (done, one) in world.done.iter().zip(&chain) {
        assert_eq!(done.block.place.slot, one.slot);
        let mut indices: Vec<u64> = done.data.iter().map(|(index, _)| *index).collect();
        indices.sort();
        if has_columns(one) && one.slot >= 150 {
            assert_eq!(indices, [3, 77], "slot {}", one.slot);
        } else {
            assert!(indices.is_empty(), "slot {}", one.slot);
        }
        assert!(done.payload.is_none());
    }
    assert!(asks < 40, "{asks}");
    assert!(world.blames.is_empty());
}

/// The most slots of one request, if each block of an even slot lacks so many columns.
fn longest_request(count: u64) -> u64 {
    let all: Vec<u64> = (0..count).collect();
    let mut world = World::new(300, 0, 1_000, 0, &[Way::Honest]);
    let mut plan = Backfill::for_columns(all.clone(), 0);
    plan.update(1, status(400, 0), all.clone());
    let chain: Vec<Slot> = world.chain.iter().rev().cloned().collect();
    for one in &chain {
        let mut wanted = block(one.slot, 0, one.parent);
        wanted.place = Place {
            slot: one.slot,
            root: root(one.slot, 0),
        };
        let missing = if has_columns(one) {
            all.clone()
        } else {
            Vec::new()
        };
        plan.add_wanted(wanted, one.needs, missing);
    }
    world.backfill = plan;
    let mut longest = 0;
    for _ in 0..400 {
        for ask in world.backfill.next(world.now, &world.windows, true) {
            let Request::ColumnsByRange(range) = &ask.request else {
                panic!("only columns are missing");
            };
            assert_eq!(range.columns.len() as u64, count);
            assert!(range.count * count <= 2048);
            longest = longest.max(range.count);
            world.answer(ask);
        }
        world.done.extend(world.backfill.take_done());
        if world.backfill.is_done() {
            break;
        }
        world.now += 1_000;
    }
    assert!(world.backfill.is_done());
    assert_eq!(world.done.len(), chain.len());
    for (done, one) in world.done.iter().zip(&chain) {
        let expected = if has_columns(one) { count } else { 0 };
        assert_eq!(done.data.len() as u64, expected, "slot {}", one.slot);
    }
    longest
}

#[test]
fn a_request_is_as_long_as_its_columns_allow() {
    // Of 32 slots, the first and the last even one are 31 apart, both counted.
    assert_eq!(longest_request(4), 31);
    assert_eq!(longest_request(64), 31);
    // The limit of columns comes first.
    assert_eq!(longest_request(128), 15);
}

#[test]
fn blocks_that_wait_get_new_columns_too() {
    let mut world = World::new(300, 100, 200, 0, &[Way::Honest]);
    // Some blocks are linked and wait, or have some of their columns.
    world.run(3);
    world.backfill.keep_columns(vec![3, 40, 77, 120, 5]);
    assert!(world.run(400));
    let mut saw_five = false;
    for done in &world.done {
        let one = world.at(done.block.place.slot).unwrap();
        let mut indices: Vec<u64> = done.data.iter().map(|(index, _)| *index).collect();
        indices.sort();
        if has_columns(one) && indices.contains(&5) {
            assert_eq!(indices, [3, 5, 40, 77, 120], "slot {}", one.slot);
            saw_five = true;
        }
    }
    assert!(saw_five);
    // The oldest were linked after the change.
    let last = world.done.last().unwrap();
    let one = world.at(last.block.place.slot).unwrap();
    assert!(!has_columns(one) || last.data.len() == 5);
}
