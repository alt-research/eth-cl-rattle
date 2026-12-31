// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::*;
use follow::{Block, Place};
use p2p_address::{PeerId, SecretKey};
use reqresp::{Request, StatusV2, goodbye};
use std::collections::{HashMap, HashSet};
use types::{BeaconBlock, Fork, Root, SignedBeaconBlock, Spec, Ssz};

mod limits;

const MINUTE: u64 = 60_000;

fn name(seed: u8) -> PeerId {
    let key = SecretKey::new(&[seed; 32], &[9; 32]).unwrap();
    key.public().peer_id()
}

fn contact(seed: u8) -> Contact {
    Contact {
        name: name(seed),
        sequence: 0,
        ip: vec![10, 0, 0, seed],
        port: 9000,
        quic: 0,
        elsewhere: None,
        votes: 1 << seed,
        sync: 0,
        columns: 1 << seed,
    }
}

#[test]
fn whom_to_dial() {
    let mut book = Book::new();
    for seed in 1..=3 {
        book.meet(contact(seed), false, 0);
        book.meet(contact(seed), false, 0);
    }
    assert_eq!(book.len(), 3);
    assert_eq!(book.to_dial(0, 2, &|_| true).len(), 2);
    assert!(book.to_dial(0, 5, &|_| true) == [contact(3)]);
    assert!(book.to_dial(9_000, 5, &|_| true).is_empty());
    assert_eq!(book.to_dial(10_000, 5, &|_| true).len(), 3);
    // One is here, and is let in only once. Another can't be reached.
    assert!(book.arrive(&name(1), 10_000));
    assert!(!book.arrive(&name(1), 10_000));
    book.miss(&name(2), 10_000);
    assert!(book.to_dial(21_000, 5, &|_| true) == [contact(3)]);
    assert!(book.to_dial(30_000, 5, &|_| true) == [contact(2)]);
    for _ in 0..7 {
        book.miss(&name(2), 40_000);
    }
    assert_eq!(book.len(), 2);
    book.leave(&name(1), 50_000, 5 * MINUTE);
    assert!(book.to_dial(5 * MINUTE, 5, &|_| true) == [contact(3)]);
    assert!(book.to_dial(6 * MINUTE, 5, &|_| true).contains(&contact(1)));
    // Whoever hangs up at once is waited for longer each time, until it stays.
    for wait in [20_000, 40_000, 80_000] {
        let now = 20 * MINUTE + wait * 10;
        assert!(book.arrive(&name(3), now));
        book.lose(&name(3), now, 0);
        assert!(
            !book
                .to_dial(now + wait - 1, 5, &|_| true)
                .contains(&contact(3))
        );
        assert!(book.to_dial(now + wait, 5, &|_| true).contains(&contact(3)));
    }
    assert!(book.arrive(&name(3), 60 * MINUTE));
    book.stay(&name(3), false);
    book.leave(&name(3), 60 * MINUTE, 0);
    assert!(
        book.to_dial(60 * MINUTE + 10_000, 5, &|_| true)
            .contains(&contact(3))
    );
    // Whoever only called can't be dialed.
    assert!(book.arrive(&name(9), 0));
    book.leave(&name(9), 0, 0);
    assert!(
        !book
            .to_dial(99 * MINUTE, 9, &|_| true)
            .iter()
            .any(|c| c.name == name(9))
    );
}

#[test]
fn nodes_that_never_stay_are_dialed_less_often() {
    let mut book = Book::new();
    book.meet(contact(1), false, 0);
    let mut now = 0;
    for wait in [10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000] {
        assert!(book.arrive(&name(1), now));
        book.stay(&name(1), false);
        now += 2_000;
        book.leave(&name(1), now, 0);
        assert!(book.to_dial(now + wait - 1, 1, &|_| true).is_empty());
        now += wait;
        assert!(book.to_dial(now, 1, &|_| true) == [contact(1)]);
    }
    // Whoever hangs up before it says what it has is forgotten in the end.
    let mut other = Book::new();
    other.meet(contact(1), false, 0);
    for time in 0..8 {
        assert_eq!(other.len(), 1);
        assert!(other.arrive(&name(1), time * 60 * MINUTE));
        other.lose(&name(1), time * 60 * MINUTE, 0);
    }
    assert!(other.is_empty());
    // One long visit, and all is forgotten.
    assert!(book.arrive(&name(1), now));
    now += 5 * MINUTE;
    book.leave(&name(1), now, 0);
    assert!(book.to_dial(now + 10_000, 1, &|_| true) == [contact(1)]);
    // What a node asks for counts if it is longer.
    assert!(book.arrive(&name(1), now + 10_000));
    book.leave(&name(1), now + 10_000, 60 * MINUTE);
    assert!(book.to_dial(now + 59 * MINUTE, 1, &|_| true).is_empty());
}

#[test]
fn nodes_that_suit_are_dialed() {
    let mut book = Book::new();
    for seed in 1..=3 {
        book.meet(contact(seed), false, 0);
    }
    assert!(book.to_dial(0, 5, &|c| c.votes & 0b1100 != 0) == [contact(2), contact(3)]);
    assert!(book.to_dial(0, 5, &|_| true) == [contact(1)]);
    // A new record with other subnets doesn't make a node that can't be reached seem better.
    for _ in 0..7 {
        book.miss(&name(1), 0);
    }
    let mut changed = contact(1);
    changed.votes = 1 << 40;
    book.meet(changed.clone(), false, 0);
    let late = 60 * MINUTE;
    assert!(book.to_dial(late, 5, &|c| c.votes == 1 << 40) == [changed]);
    book.miss(&name(1), late);
    assert_eq!(book.len(), 2);
}

#[test]
fn scores() {
    let mut book = Book::new();
    book.meet(contact(1), false, 0);
    assert!(book.arrive(&name(1), 0));
    assert!(!book.blame(&name(1), Fault::Wrong, 0));
    assert!(!book.blame(&name(1), Fault::Useless, 0));
    assert_eq!(book.score(&name(1), 9 * MINUTE), -15);
    assert_eq!(book.score(&name(1), 10 * MINUTE), -7);
    assert_eq!(book.score(&name(1), 1000 * MINUTE), 0);
    assert!(!book.blame(&name(1), Fault::Wrong, 1000 * MINUTE));
    assert!(book.blame(&name(1), Fault::Wrong, 1000 * MINUTE));
    book.leave(&name(1), 1000 * MINUTE, 0);
    // That was too low, but it isn't kept out.
    assert!(book.arrive(&name(1), 1001 * MINUTE));
    assert!(book.blame(&name(1), Fault::Fatal, 1001 * MINUTE));
    book.leave(&name(1), 1001 * MINUTE, 0);
    assert!(!book.arrive(&name(1), 1030 * MINUTE));
    assert!(book.to_dial(1030 * MINUTE, 1, &|_| true).is_empty());
    assert!(!book.lets_in(&name(1), 1030 * MINUTE));
    assert!(book.lets_in(&name(1), 1031 * MINUTE));
    assert!(book.arrive(&name(1), 1031 * MINUTE));
    // It is here now. Nodes that aren't known are let in.
    assert!(!book.lets_in(&name(1), 1031 * MINUTE));
    assert!(book.lets_in(&name(5), 1031 * MINUTE));
}

#[test]
fn banned_nodes_are_not_forgotten() {
    let mut book = Book::new();
    book.meet(contact(1), false, 0);
    book.blame(&name(1), Fault::Fatal, 0);
    for i in 0..2500u32 {
        let mut bytes = vec![0x12, 0x20];
        bytes.extend_from_slice(&[0; 28]);
        bytes.extend_from_slice(&i.to_be_bytes());
        let name = PeerId::from_bytes(&bytes).unwrap();
        let [_, _, high, low] = i.to_be_bytes();
        let ip = vec![1, high, low, 4];
        let contact = Contact {
            name,
            sequence: 0,
            ip,
            port: 1,
            quic: 0,
            elsewhere: None,
            votes: 0,
            sync: 0,
            columns: 0,
        };
        book.meet(contact, false, 0);
    }
    assert_eq!(book.len(), 2000);
    assert!(!book.arrive(&name(1), 1));
}

fn status(epoch: u64, slot: u64) -> StatusV2 {
    StatusV2 {
        fork_digest: [1; 4],
        finalized_root: [epoch as u8; 32],
        finalized_epoch: epoch,
        head_root: root(slot, 0),
        head_slot: slot,
        earliest_available_slot: 0,
    }
}

#[test]
fn who_is_on_the_same_chain() {
    let ours = status(5, 200);
    let judged = |theirs: StatusV2| judge(&ours, &theirs, 210, 32);
    let other = Err(goodbye::OTHER_NETWORK);
    assert_eq!(judged(ours), Ok(()));
    assert_eq!(judged(status(4, 170)), Ok(()));
    assert_eq!(judged(status(6, 211)), Ok(()));
    assert_eq!(judged(status(6, 212)), other);
    assert_eq!(judged(status(7, 211)), other);
    let mut theirs = ours;
    theirs.fork_digest = [2; 4];
    assert_eq!(judged(theirs), other);
    theirs = ours;
    theirs.finalized_root = [9; 32];
    assert_eq!(judged(theirs), other);
    // The genesis has two names.
    let mut first = status(0, 0);
    first.finalized_root = [7; 32];
    assert_eq!(judge(&status(0, 0), &first, 3, 32), Ok(()));
    assert!(is_ahead(&ours, &status(6, 100)) && is_ahead(&ours, &status(5, 201)));
    assert!(!is_ahead(&ours, &ours));
}

/// The root of a made-up block, by its slot and its fork.
fn root(slot: u64, fork: u8) -> Root {
    let mut root = [fork; 32];
    root[..8].copy_from_slice(&slot.to_le_bytes());
    root[8] = 1;
    root
}

/// Whether a block builds on this one.
fn on(parent: Root) -> impl Fn(&BeaconBlock) -> bool {
    move |block| block.parent_root == parent
}

fn block(slot: u64, fork: u8, parent: Root) -> Block {
    let mut signed = SignedBeaconBlock::zero(&Spec::mainnet(Fork::Phase0));
    signed.message.slot = slot;
    signed.message.parent_root = parent;
    let place = Place {
        slot,
        root: root(slot, fork),
    };
    let ssz = Vec::new();
    Block { place, signed, ssz }
}

/// How a node behaves.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Honest,
    /// It says that it has blocks, but gives none.
    Empty,
    /// It leaves out every third block of a range.
    Gaps,
    /// It gives only the first five blocks of a range, as the specs allow.
    Short,
    /// It never answers, so that its requests fail.
    Silent,
    /// It sends blocks that nobody asked for.
    Wrong,
    /// Its blocks fail when they are added.
    BadCopies,
}

/// Whether the payload is there that a block builds on.
fn has_payload_before(payloads: &HashSet<Root>, block: &BeaconBlock) -> bool {
    let hash = &block
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash;
    hash[9] != 100 || payloads.contains(&block.parent_root)
}

/// Some nodes with one chain, and this one, which has only its first block.
struct World {
    pool: Pool,
    chain: Vec<(u64, u8, Root)>,
    kinds: Vec<Kind>,
    known: HashSet<Root>,
    newest: u64,
    now: u64,
    asks: u64,
    needs: Vec<u64>,
    blames: HashMap<u64, u64>,
    /// Whether payloads come after their blocks, and which are in the chain.
    is_late: bool,
    payloads: HashSet<Root>,
}

/// The payloads of these slots were kept back, so that no block builds on them.
fn is_left_out(slot: u64) -> bool {
    slot % 5 == 0
}

impl World {
    /// A block in each slot up to `length`, but for some that are empty.
    fn new(length: u64, finalized: u64, kinds: &[Kind], needs: &[u64]) -> World {
        let mut chain = vec![(0, 0, [0; 32])];
        for slot in 1..=length {
            if slot % 7 != 3 || slot == length {
                let parent = chain[chain.len() - 1];
                chain.push((slot, 0, root(parent.0, parent.1)));
            }
        }
        let mut world = World {
            pool: Pool::new(0),
            chain,
            kinds: kinds.to_vec(),
            known: HashSet::from([root(0, 0)]),
            newest: 0,
            now: 1,
            asks: 0,
            needs: needs.to_vec(),
            blames: HashMap::new(),
            is_late: false,
            payloads: HashSet::new(),
        };
        for i in 0..kinds.len() {
            let peer = i as u64 + 1;
            // Each keeps all columns but one.
            let columns = needs.iter().copied().filter(|c| c % 4 != peer % 4);
            let status = status(finalized, length);
            world.pool.update(peer, status, columns.collect());
        }
        world
    }

    fn answer(&mut self, ask: Ask) {
        let kind = self.kinds[ask.peer as usize - 1];
        if kind == Kind::Silent {
            self.pool.end(ask.number, false, self.now);
            return;
        }
        if let Request::PayloadsByRoot(roots) = &ask.request {
            for root in roots.iter() {
                let slot = u64::from_le_bytes(root[..8].try_into().unwrap());
                assert!(!is_left_out(slot), "nobody builds on {slot}");
                if kind != Kind::Empty && kind != Kind::Gaps {
                    let ssz = vec![(kind == Kind::BadCopies) as u8];
                    self.pool
                        .take_asked_payload(ask.number, root, slot, ssz, self.now);
                }
            }
            self.pool.end(ask.number, true, self.now);
            return;
        }
        if let Request::ColumnsByRoot(ids) = &ask.request {
            for id in ids.iter() {
                for column in id.columns.iter() {
                    if kind != Kind::Empty {
                        self.pool.take_column(&id.block_root, *column, vec![1]);
                    }
                }
            }
            self.pool.end(ask.number, true, self.now);
            return;
        }
        let chosen: Vec<_> = self
            .chain
            .iter()
            .copied()
            .filter(|(slot, fork, _)| match &ask.request {
                Request::BlocksByRange(range) => {
                    *fork == 0
                        && *slot >= range.start_slot
                        && *slot < range.start_slot + range.count
                }
                Request::BlocksByRoot(roots) => roots.contains(&root(*slot, *fork)),
                _ => panic!(),
            })
            .collect();
        let is_range = matches!(ask.request, Request::BlocksByRange(_));
        for (i, (slot, fork, parent)) in chosen.into_iter().enumerate() {
            if kind == Kind::Empty
                || kind == Kind::Gaps && is_range && i % 3 == 1
                || kind == Kind::Short && is_range && i >= 5
            {
                continue;
            }
            let slot = if kind == Kind::Wrong {
                slot + 1000
            } else {
                slot
            };
            let mut block = block(slot, fork, parent);
            block.signed.signature = [(kind == Kind::BadCopies) as u8; 96];
            if self.known.contains(&block.place.root) {
                continue;
            }
            let (number, needs) = (Some(ask.number), self.needs.clone());
            if self.is_late {
                let place = block.place;
                let before = u64::from_le_bytes(parent[..8].try_into().unwrap());
                let bid = &mut block
                    .signed
                    .message
                    .body
                    .signed_execution_payload_bid
                    .message;
                bid.block_hash = root(slot, 100);
                let is_empty = before == 0 || is_left_out(before);
                bid.parent_block_hash = root(before, if is_empty { 101 } else { 100 });
                if self
                    .pool
                    .take_block(number, ask.peer, block, Vec::new(), self.now)
                {
                    self.pool.expect_payload(place.root, place.slot, needs);
                }
                continue;
            }
            self.pool
                .take_block(number, ask.peer, block, needs, self.now);
        }
        self.pool.end(ask.number, true, self.now);
    }

    fn has_payload_before(&self, block: &BeaconBlock) -> bool {
        has_payload_before(&self.payloads, block)
    }

    /// Goes on for so many rounds of 100 ms, or until the end of the chain is there.
    fn run(&mut self, rounds: u64) -> bool {
        let s = Spec::mainnet(Fork::Fulu);
        let (last, fork, _) = self.chain[self.chain.len() - 1];
        for _ in 0..rounds {
            self.now += 100;
            let known = self.known.clone();
            let is_known = |root: &Root| known.contains(root);
            // The pool knows by itself what the blocks lack whose parents wait there.
            let mut lacking = Vec::new();
            for (_, _, block) in self.pool.blocks() {
                if known.contains(&block.parent_root) && !self.has_payload_before(block) {
                    lacking.push(block.parent_root);
                }
            }
            for root in lacking {
                self.pool.need_payload(&root, self.now);
            }
            for ask in self.pool.next(&s, self.now, self.newest, 0, &is_known) {
                self.asks += 1;
                self.answer(ask);
            }
            loop {
                let known = self.known.clone();
                let is_known = |root: &Root| known.contains(root);
                // Those that came by request are checked first.
                for (root, _, ssz) in self.pool.unchecked_payloads(&is_known) {
                    if ssz[0] == 1 {
                        self.pool.refuse_unchecked(&root, self.now);
                    } else {
                        self.pool.check_payload(&root);
                    }
                }
                // The execution client judges them, before their columns are all here.
                while let Some((root, _)) = self.pool.next_to_execute(&is_known, self.now) {
                    self.pool.start_execution(&root);
                    assert!(self.pool.next_to_execute(&is_known, self.now).is_none());
                    self.pool.end_execution(&root, true, 0);
                }
                // Those with all their columns are saved.
                for root in known.iter() {
                    if let Some(whole) = self.pool.save_payload(root) {
                        assert_eq!(whole.columns.len(), self.needs.len());
                        assert!(self.pool.save_payload(root).is_none());
                        self.pool.payload_saved(root);
                    }
                }
                while let Some(ready) = self.pool.take_ready_payload(&is_known, self.now) {
                    assert_eq!(ready.columns.len(), self.needs.len());
                    assert!(ready.ssz[0] != 1);
                    self.payloads.insert(ready.root);
                    self.pool.forget_payload(&ready.root);
                }
                let payloads = self.payloads.clone();
                let is_next = |block: &BeaconBlock| {
                    known.contains(&block.parent_root) && has_payload_before(&payloads, block)
                };
                let Some(ready) = self.pool.take_ready(&is_next, self.now) else {
                    break;
                };
                assert!(self.known.contains(&ready.block.signed.message.parent_root));
                let count = if self.is_late { 0 } else { self.needs.len() };
                assert_eq!(ready.columns.len(), count);
                let place = ready.block.place;
                if ready.block.signed.signature[0] == 1 {
                    self.pool.refuse(place.root, ready.from, Flaw::Signature);
                    continue;
                }
                self.known.insert(place.root);
                self.newest = self.newest.max(place.slot);
            }
            for (peer, _) in self.pool.take_blames() {
                *self.blames.entry(peer).or_default() += 1;
            }
            if self.known.contains(&root(last, fork)) {
                return true;
            }
        }
        false
    }
}

#[test]
fn honest_nodes() {
    for (length, finalized) in [(1, 0), (20, 0), (40, 0), (500, 0), (500, 13), (3000, 90)] {
        let mut world = World::new(length, finalized, &[Kind::Honest; 3], &[1, 2, 3, 4]);
        assert!(world.run(400), "{length} {finalized}");
        assert!(world.pool.is_empty());
        assert!(world.blames.is_empty());
        assert_eq!(world.known.len(), world.chain.len());
        // A request for each batch and for the columns of 8 blocks, as many again since the
        // nodes keep different ones, and those for the end.
        assert!(
            world.asks < length / 32 + length / 8 * 2 + 90,
            "{length}: {}",
            world.asks
        );
    }
}

#[test]
fn other_nodes() {
    use Kind::*;
    for kinds in [
        [Honest, Empty, Honest],
        [Honest, Gaps, Gaps],
        [Honest, Silent, Honest],
        [Honest, Wrong, Honest],
        [Honest, BadCopies, Honest],
        [Honest, BadCopies, BadCopies],
    ] {
        let mut world = World::new(900, 25, &kinds, &[1, 2, 3, 4]);
        assert!(world.run(20_000), "{}", kinds[1] as u8);
        assert!(!world.blames.contains_key(&1));
        let is_blamed = world.blames.contains_key(&2);
        assert_eq!(is_blamed, matches!(kinds[1], Wrong | BadCopies));
    }
}

#[test]
fn chains_with_late_payloads() {
    use Kind::*;
    for kinds in [
        [Honest, Honest, Honest],
        [Honest, Empty, Honest],
        [Honest, Gaps, Gaps],
        [Honest, Silent, Honest],
        [Honest, BadCopies, BadCopies],
    ] {
        for length in [1, 30, 900] {
            let mut world = World::new(length, length / 32, &kinds, &[1, 2, 3, 4]);
            world.is_late = true;
            assert!(world.run(20_000), "{} {length}", kinds[1] as u8);
            assert!(!world.blames.contains_key(&1));
            for (slot, _, parent) in &world.chain {
                let before = u64::from_le_bytes(parent[..8].try_into().unwrap());
                let is_there = *slot == 0 || before == 0 || world.payloads.contains(parent);
                assert_eq!(is_there, before == 0 || !is_left_out(before), "{slot}");
            }
        }
    }
}

#[test]
fn nobody_has_the_head() {
    let mut world = World::new(20, 0, &[Kind::Empty; 3], &[]);
    assert!(!world.run(1000));
    // 100 seconds, with a pause of 10 after each time that all were asked.
    assert!(world.asks <= 33, "{}", world.asks);
    assert_eq!(world.blames.len(), 3);
}

#[test]
fn a_fork_is_found_by_its_roots() {
    let mut world = World::new(300, 8, &[Kind::Honest; 3], &[1, 2]);
    // Another chain leaves this one at slot 250 and gets longer.
    let mut parent = root(250, 0);
    for slot in 251..=310 {
        world.chain.push((slot, 5, parent));
        parent = root(slot, 5);
    }
    let mut other = status(8, 310);
    other.head_root = root(310, 5);
    world.pool.update(3, other, vec![1, 2]);
    assert!(world.run(3000));
}

#[test]
fn gifts() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(10);
    pool.update(1, status(0, 10), vec![1, 2]);
    let known = |other: &Root| *other == root(10, 0);
    // A column that comes before its block, and one that comes after it.
    assert!(pool.take_column(&root(11, 0), 2, vec![2]));
    assert!(!pool.take_column(&root(11, 0), 2, vec![2]));
    assert!(pool.take_block(None, 1, block(11, 0, root(10, 0)), vec![1, 2], 0));
    assert!(!pool.take_block(None, 1, block(11, 0, root(10, 0)), vec![1, 2], 0));
    assert!(pool.take_ready(&on(root(10, 0)), 0).is_none());
    assert!(pool.needs_column(&root(11, 0), 1) && !pool.needs_column(&root(11, 0), 2));
    assert_eq!(pool.oldest(), Some((11, 1)));
    // Nobody is asked for a column that may still come by itself. After that, the node is
    // asked, though its last status is from before the block.
    assert!(pool.next(&s, 1000, 10, 0, &known).is_empty());
    let asks = pool.next(&s, 1500, 10, 0, &known);
    assert_eq!(asks.len(), 1);
    assert!(matches!(asks[0].request, Request::ColumnsByRoot(_)));
    pool.take_column(&root(11, 0), 1, vec![1]);
    let ready = pool.take_ready(&on(root(10, 0)), 0).unwrap();
    assert!(ready.columns == [(2, vec![2]), (1, vec![1])]);
    // One node can't fill the pool.
    for slot in 100..200 {
        pool.take_block(None, 1, block(slot, 0, root(slot, 9)), Vec::new(), 0);
    }
    assert_eq!(pool.len(), 16);
}

/// Many nodes together can't fill the pool with blocks that nobody asked for either, which one
/// key of any validator can sign. Else all that waits would go, and syncing would start again.
#[test]
fn many_nodes_cannot_fill_the_pool_with_gifts() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(10);
    let known = |other: &Root| *other == root(10, 0);
    assert!(pool.take_block(None, 1, block(11, 0, root(10, 0)), vec![1], 0));
    for peer in 2..40 {
        for slot in 100 + peer * 16..116 + peer * 16 {
            pool.take_block(None, peer, block(slot, 0, root(slot, 9)), Vec::new(), 0);
        }
    }
    pool.next(&s, 0, 10, 0, &known);
    assert!(pool.needs_column(&root(11, 0), 1));
    assert!(pool.len() < 512);
}

/// Large blocks that nobody asked for have less room still. Those that were asked for have
/// theirs all the same.
#[test]
fn gifts_have_a_limit_in_bytes() {
    const MIB: usize = 1 << 20;
    let large = |slot: u64, size: usize| {
        let mut block = block(slot, 0, root(slot, 9));
        block.ssz = vec![0; size];
        block
    };
    let mut pool = Pool::new(10);
    // One node can send 16 MiB, and not a byte more.
    assert!(pool.take_block(None, 1, large(100, 10 * MIB), Vec::new(), 0));
    assert!(!pool.take_block(None, 1, large(101, 6 * MIB + 1), Vec::new(), 0));
    assert!(pool.take_block(None, 1, large(102, 6 * MIB), Vec::new(), 0));
    assert!(!pool.take_block(None, 1, large(103, 1), Vec::new(), 0));
    // All together can send 64.
    for peer in 2..5 {
        let slot = 100 * peer;
        assert!(pool.take_block(None, peer, large(slot, 10 * MIB), Vec::new(), 0));
        assert!(pool.take_block(None, peer, large(slot + 1, 6 * MIB), Vec::new(), 0));
    }
    assert!(!pool.take_block(None, 5, large(500, 1), Vec::new(), 0));
    assert_eq!(pool.len(), 8);
    // Then the last one of whoever has the most gives way to a block of another proposer.
    let mut other = large(500, 1);
    other.signed.message.proposer_index = 5;
    assert!(pool.take_block(None, 5, other, Vec::new(), 0));
    assert!(pool.block(&root(401, 0)).is_none());
    assert_eq!(pool.len(), 8);
    // They don't count for a block that was asked for.
    let s = Spec::mainnet(Fork::Fulu);
    let known = |other: &Root| *other == root(10, 0);
    pool.update(9, status(0, 60), Vec::new());
    let asks = pool.next(&s, 0, 10, 0, &known);
    let ask = asks.iter().find(|ask| ask.peer == 9).unwrap();
    let wanted = || {
        let mut wanted = block(11, 0, root(10, 0));
        wanted.ssz = vec![0; 10 * MIB];
        wanted
    };
    assert!(pool.take_block(Some(ask.number), 9, wanted(), Vec::new(), 0));
    // Nor does that for them.
    let mut pool = Pool::new(10);
    pool.update(9, status(0, 60), Vec::new());
    let number = pool.next(&s, 0, 10, 0, &known)[0].number;
    assert!(pool.take_block(Some(number), 9, wanted(), Vec::new(), 0));
    assert!(pool.take_block(None, 9, large(100, 16 * MIB), Vec::new(), 0));
}

#[test]
fn a_block_that_has_to_wait_lets_others_go_on() {
    let mut pool = Pool::new(10);
    assert!(pool.take_block(None, 1, block(11, 0, root(10, 0)), vec![7], 0));
    assert!(pool.take_block(None, 2, block(12, 0, root(10, 0)), Vec::new(), 0));
    pool.take_column(&root(11, 0), 7, vec![9]);
    let first = pool.take_ready(&on(root(10, 0)), 100).unwrap();
    assert_eq!(first.block.place.slot, 11);
    pool.put_back(first, 2100);
    // It is still here, and nobody is blamed or asked for it.
    assert!(!pool.take_block(None, 3, block(11, 0, root(10, 0)), vec![7], 0));
    assert_eq!(
        pool.take_ready(&on(root(10, 0)), 100)
            .unwrap()
            .block
            .place
            .slot,
        12
    );
    assert!(pool.take_ready(&on(root(10, 0)), 2099).is_none());
    let again = pool.take_ready(&on(root(10, 0)), 2100).unwrap();
    assert!(again.block.place.slot == 11 && again.from == 1);
    assert!(again.columns == [(7, vec![9])]);
    assert!(pool.take_blames().is_empty() && pool.is_empty());
}

/// The hash of a block's payload.
fn hash(slot: u64) -> Root {
    [slot as u8; 32]
}

/// A block from Gloas on, that builds on the payload of a slot.
fn late_block(slot: u64, parent: u64, payload: u64) -> Block {
    let mut block = block(slot, 0, root(parent, 0));
    let bid = &mut block
        .signed
        .message
        .body
        .signed_execution_payload_bid
        .message;
    bid.block_hash = hash(slot);
    bid.parent_block_hash = hash(payload);
    block
}

#[test]
fn payloads_come_after_their_blocks() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut pool = Pool::new(10);
    pool.update(1, status(0, 13), vec![1, 2]);
    pool.update(2, status(0, 13), vec![2]);
    let known = |other: &Root| *other == root(10, 0);
    // Slot 12 builds on the payload of 11, and 13 leaves out that of 12.
    for (slot, payload) in [(11, 10), (12, 11), (13, 11)] {
        assert!(pool.take_block(None, 1, late_block(slot, slot - 1, payload), Vec::new(), 0));
        pool.expect_payload(root(slot, 0), slot, vec![2]);
    }
    assert!(pool.needs_column(&root(11, 0), 2) && !pool.needs_column(&root(11, 0), 1));
    // Only the payload that a block builds on is asked for, and its columns.
    let asks = pool.next(&s, 100, 10, 0, &known);
    assert_eq!(asks.len(), 2);
    let mut payloads = 0;
    for ask in &asks {
        match &ask.request {
            Request::PayloadsByRoot(roots) => {
                assert_eq!(roots.to_vec(), [root(11, 0)]);
                // One that nobody asked for is a fault.
                pool.take_asked_payload(ask.number, &root(12, 0), 12, vec![12], 100);
                assert_eq!(pool.take_blames(), [(ask.peer, Blame::BadBlock)]);
                pool.take_asked_payload(ask.number, &root(11, 0), 11, vec![11], 100);
                payloads += 1;
            }
            Request::ColumnsByRoot(ids) => {
                assert_eq!(ids.len(), 1);
                assert_eq!(ids[0].block_root, root(11, 0));
            }
            _ => panic!(),
        }
        pool.end(ask.number, true, 100);
    }
    assert_eq!(payloads, 1);
    // It waits for its checks, its column and its block.
    let all = |_: &Root| true;
    assert!(pool.unchecked_payloads(&known).is_empty());
    assert_eq!(pool.unchecked_payloads(&all), [(root(11, 0), 11, vec![11])]);
    assert!(pool.take_ready_payload(&all, 100).is_none());
    pool.check_payload(&root(11, 0));
    assert!(pool.unchecked_payloads(&all).is_empty());
    assert!(pool.take_ready_payload(&all, 100).is_none());
    assert!(pool.save_payload(&root(11, 0)).is_none());
    // The execution client can look at it before its columns are here. Without an answer,
    // it is handed over again later.
    assert!(pool.next_to_execute(&known, 100).is_none());
    assert_eq!(
        pool.next_to_execute(&all, 100),
        Some((root(11, 0), vec![11]))
    );
    pool.start_execution(&root(11, 0));
    assert!(pool.next_to_execute(&all, 100).is_none());
    pool.end_execution(&root(11, 0), false, 300);
    assert!(pool.next_to_execute(&all, 299).is_none());
    assert!(pool.next_to_execute(&all, 300).is_some());
    pool.start_execution(&root(11, 0));
    pool.end_execution(&root(11, 0), true, 0);
    assert!(pool.next_to_execute(&all, 300).is_none());
    assert!(pool.take_ready_payload(&all, 300).is_none());
    pool.take_column(&root(11, 0), 2, vec![2]);
    // Then it is saved, once, and only once it is saved can it be added.
    pool.payload_saved(&root(11, 0));
    assert!(pool.take_ready_payload(&all, 300).is_none());
    let whole = pool.save_payload(&root(11, 0)).unwrap();
    assert!(whole.slot == 11 && whole.ssz == [11] && whole.columns == [(2, vec![2])]);
    assert!(pool.save_payload(&root(11, 0)).is_none());
    assert!(pool.take_ready_payload(&all, 300).is_none());
    pool.payload_saved(&root(11, 0));
    assert!(pool.take_ready_payload(&known, 300).is_none());
    let ready = pool.take_ready_payload(&all, 300).unwrap();
    assert!(ready.root == root(11, 0) && ready.slot == 11 && ready.ssz == [11]);
    assert_eq!(ready.columns, [(2, vec![2])]);
    pool.put_payload_back(ready, 2100);
    assert!(pool.take_ready_payload(&all, 2099).is_none());
    let ready = pool.take_ready_payload(&all, 2100).unwrap();
    // The wrong one is asked for again, from another node, but its columns stay. The next
    // one has to be judged anew.
    let first = ready.from;
    pool.refuse_payload(ready, 2100);
    assert_eq!(pool.take_blames(), [(first, Blame::BadBlock)]);
    let asks = pool.next(&s, 2100, 10, 0, &known);
    assert!(asks.len() == 1 && asks[0].peer != first);
    assert!(matches!(asks[0].request, Request::PayloadsByRoot(_)));
    pool.take_asked_payload(asks[0].number, &root(11, 0), 11, vec![11], 2100);
    pool.end(asks[0].number, true, 2100);
    assert!(pool.take_ready_payload(&all, 2100).is_none());
    // So is one that turns out to be wrong once it's checked, and one that passed the checks
    // of the gossip takes its place.
    let second = asks[0].peer;
    pool.refuse_unchecked(&root(11, 0), 2100);
    assert_eq!(pool.take_blames(), [(second, Blame::BadBlock)]);
    assert!(pool.unchecked_payloads(&all).is_empty());
    assert!(pool.take_payload(&root(11, 0), 11, 3, vec![11], true, 2100));
    assert!(pool.take_ready_payload(&all, 2100).is_none());
    pool.start_execution(&root(11, 0));
    pool.end_execution(&root(11, 0), true, 0);
    assert!(pool.take_ready_payload(&all, 2100).is_none());
    assert!(pool.save_payload(&root(11, 0)).is_some());
    pool.payload_saved(&root(11, 0));
    assert!(pool.take_ready_payload(&all, 2100).is_some());
    pool.forget_payload(&root(11, 0));
    assert_eq!(pool.payload_count(), 2);
}

#[test]
fn a_late_payload_is_asked_for() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut pool = Pool::new(11);
    pool.update(1, status(0, 11), vec![2]);
    pool.update(2, status(0, 11), vec![2]);
    let known = |other: &Root| *other == root(11, 0);
    pool.expect_payload(root(11, 0), 11, vec![2]);
    assert!(pool.next(&s, 5000, 11, 0, &known).is_empty());
    pool.ask_for_payload_from(&root(11, 0), 6000);
    assert!(pool.next(&s, 5999, 11, 0, &known).is_empty());
    // Nobody has it, since its builder keeps it back. So each node is asked once in ten
    // seconds.
    let mut count = 0;
    for now in (6000..46_000).step_by(100) {
        for ask in pool.next(&s, now, 11, 0, &known) {
            count += matches!(ask.request, Request::PayloadsByRoot(_)) as u64;
            pool.end(ask.number, true, now);
        }
    }
    assert!((6..=8).contains(&count), "{count}");
    assert!(pool.take_blames().is_empty());
    // Once a block builds on it, there is no such pause.
    pool.need_payload(&root(11, 0), 46_000);
    assert!(!pool.next(&s, 46_000, 11, 0, &known).is_empty());
}

#[test]
fn payloads_that_come_before_their_blocks() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut pool = Pool::new(10);
    let known = |_: &Root| true;
    let payload = |slot: u64| vec![slot as u8];
    assert!(pool.take_payload(&root(11, 0), 11, 1, payload(1), false, 0));
    // The first one wasn't checked, so only one that was takes its place.
    assert!(!pool.take_payload(&root(11, 0), 11, 2, payload(2), false, 0));
    assert!(pool.take_ready_payload(&known, 0).is_none());
    pool.expect_payload(root(11, 0), 11, Vec::new());
    assert!(pool.take_payload(&root(11, 0), 11, 2, payload(3), true, 0));
    assert!(pool.unchecked_payloads(&known).is_empty());
    pool.start_execution(&root(11, 0));
    pool.end_execution(&root(11, 0), true, 0);
    assert!(pool.save_payload(&root(11, 0)).is_some());
    pool.payload_saved(&root(11, 0));
    let ready = pool.take_ready_payload(&known, 0).unwrap();
    assert!(ready.ssz == payload(3) && ready.from == 2);
    pool.forget_payload(&root(11, 0));
    // Nodes can't fill the pool with made-up ones, which go after a slot.
    for peer in 1..100 {
        for fork in 0..3 {
            let root = root(peer * 1000 + fork, 9);
            pool.take_payload(&root, 11, peer, payload(1), false, 0);
        }
    }
    assert_eq!(pool.payload_count(), 32);
    // Large ones have less room still: six of 10 MiB. Then whoever has the most gives way, but
    // not to somebody who would then have as much.
    let mut other = Pool::new(10);
    for (peer, fork, is_taken) in [
        (1, 0, true),
        (1, 1, true),
        (1, 2, false),
        (2, 0, true),
        (2, 1, true),
        (3, 0, true),
        (3, 1, true),
        (4, 0, true),
        (4, 1, false),
    ] {
        let root = root(peer * 1000 + fork, 9);
        assert_eq!(
            other.take_payload(&root, 11, peer, vec![0; 10 << 20], false, 0),
            is_taken
        );
    }
    assert_eq!(other.payload_count(), 6);
    // The payload of a block that was seen has its place.
    other.expect_payload(root(11, 0), 11, Vec::new());
    assert!(other.take_payload(&root(11, 0), 11, 4, vec![0; 10 << 20], false, 0));
    pool.next(&s, 0, 12, 0, &known);
    assert_eq!(pool.payload_count(), 32);
    pool.next(&s, 0, 13, 0, &known);
    assert_eq!(pool.payload_count(), 0);
}

#[test]
fn what_builds_on_a_bad_block() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(10);
    let known = |other: &Root| *other == root(10, 0);
    for slot in 11..15 {
        assert!(pool.take_block(None, 1, block(slot, 0, root(slot - 1, 0)), Vec::new(), 0));
    }
    let ready = pool.take_ready(&on(root(10, 0)), 0).unwrap();
    pool.refuse(ready.block.place.root, 1, Flaw::Payload);
    for _ in 0..4 {
        pool.next(&s, 1, 10, 0, &known);
    }
    assert!(pool.is_empty() && pool.is_bad(&root(14, 0)));
    assert!(pool.take_blames().is_empty());
}

#[test]
fn a_fork_from_before_the_final_block() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(100);
    let known = |other: &Root| *other == root(100, 0);
    assert!(pool.take_block(None, 1, block(110, 5, root(90, 5)), Vec::new(), 0));
    assert!(pool.take_block(None, 1, block(90, 5, root(80, 5)), Vec::new(), 0));
    for _ in 0..3 {
        assert!(pool.next(&s, 1, 100, 96, &known).is_empty());
    }
    assert!(pool.is_empty() && pool.is_bad(&root(110, 5)));
}

#[test]
fn nodes_of_a_subnet_that_can_be_dialed() {
    let mut book = Book::new();
    for seed in 1..=4 {
        book.meet(contact(seed), true, 0);
    }
    let in_subnet = |bit: u64| move |contact: &Contact| contact.votes & 1 << bit != 0;
    assert_eq!(book.free(0, 10, &|_| true), 4);
    assert_eq!(book.free(0, 2, &|_| true), 2);
    assert_eq!(book.free(0, 10, &in_subnet(3)), 1);
    assert_eq!(book.free(0, 10, &in_subnet(9)), 0);
    // One that is here, or was just dialed, can't be dialed.
    assert!(book.arrive(&name(1), 0));
    assert!(book.to_dial(0, 1, &in_subnet(2)) == [contact(2)]);
    assert_eq!(book.free(0, 10, &|_| true), 2);
}

#[test]
fn searches_for_subnets_wait_longer_each_time() {
    let second = 1000;
    let mut search = Search::new();
    let none = (0, 0, 0);
    let one = (1, 0, 0);
    let two = (1, 0, 1 << 100);
    assert_eq!(search.lookups(0, none), 0);
    // A search goes on for 30 seconds, and the next comes 30 seconds after.
    assert_eq!(search.lookups(0, one), LOOKUPS);
    assert!(search.is_on(29 * second));
    assert_eq!(search.lookups(29 * second, one), LOOKUPS);
    assert_eq!(search.lookups(30 * second, one), 0);
    assert!(!search.is_on(30 * second));
    assert_eq!(search.lookups(60 * second, one), LOOKUPS);
    // Then the pause doubles, to 60 seconds.
    assert_eq!(search.lookups(90 * second, one), 0);
    assert_eq!(search.lookups(149 * second, one), 0);
    assert_eq!(search.lookups(150 * second, one), LOOKUPS);
    // A subnet that lacks nodes for the first time is searched for at once.
    assert_eq!(search.lookups(180 * second, one), 0);
    assert_eq!(search.lookups(181 * second, two), LOOKUPS);
    // Fewer missing subnets aren't new.
    assert_eq!(search.lookups(211 * second, one), 0);
    // Once nothing is missing, all starts anew.
    assert_eq!(search.lookups(212 * second, none), 0);
    assert_eq!(search.lookups(213 * second, one), LOOKUPS);
    assert_eq!(search.lookups(243 * second, one), 0);
    assert_eq!(search.lookups(273 * second, one), LOOKUPS);
    // Then the pauses double, but never grow beyond eight minutes.
    let mut starts = Vec::new();
    for now in (274..10_000).map(|seconds| seconds * second) {
        let was_on = search.is_on(now);
        if search.lookups(now, one) > 0 && !was_on {
            starts.push(now / second);
        }
    }
    let gaps: Vec<u64> = starts.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert_eq!(gaps[..4], [150, 270, 510, 510]);
    assert!(gaps.iter().all(|gap| *gap <= 510));
}

#[test]
fn ranges_go_up_to_the_head() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(0);
    pool.update(1, status(0, 80), Vec::new());
    pool.update(2, status(0, 80), Vec::new());
    // The last slots are few, but they come together, too.
    let first = pool.next(&s, 1, 0, 0, &|_| false);
    assert_eq!(asked(&first), [(1, 1, 32), (2, 33, 32)]);
    send(&mut pool, &first[0], 1..=32, 10);
    pool.end(first[0].number, true, 11);
    let last = pool.next(&s, 12, 0, 0, &|r| *r == root(0, 0));
    assert_eq!(asked(&last), [(1, 65, 16)]);
    // Joining gossip must not force a long walk backwards by parent root.
    let mut pool = Pool::new(60);
    pool.update(1, status(0, 80), Vec::new());
    assert_eq!(asked(&pool.next(&s, 1, 60, 0, &|_| false)), [(1, 61, 20)]);
    // Close to the head, blocks still come by their roots.
    let mut pool = Pool::new(78);
    pool.update(1, status(0, 80), Vec::new());
    let asks = pool.next(&s, 1, 78, 0, &|_| false);
    assert_eq!(asks.len(), 1);
    assert!(matches!(asks[0].request, Request::BlocksByRoot(_)));
}

#[test]
fn the_oldest_payloads_and_columns_come_first() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut pool = Pool::new(10);
    for slot in [40, 20, 60] {
        for other in 0..5 {
            pool.expect_payload(root(slot + other, 0), slot + other, vec![3]);
            pool.ask_for_payload_from(&root(slot + other, 0), 0);
        }
    }
    pool.update(1, status(0, 60), vec![3]);
    let slots = |roots: Vec<Root>| -> Vec<u64> {
        let slot = |root: &Root| u64::from_le_bytes(root[..8].try_into().unwrap());
        roots.iter().map(slot).collect()
    };
    let (mut payloads, mut columns) = (Vec::new(), Vec::new());
    for turn in 0..4 {
        for ask in pool.next(&s, turn, 60, 0, &|root| root[0] == 60) {
            match ask.request {
                Request::PayloadsByRoot(roots) => payloads.push(slots(roots.to_vec())),
                Request::ColumnsByRoot(ids) => {
                    columns.push(slots(ids.iter().map(|id| id.block_root).collect()))
                }
                _ => panic!("no blocks are missing"),
            }
            pool.end(ask.number, true, turn);
        }
    }
    let all: Vec<u64> = (20..25).chain(40..45).chain(60..65).collect();
    assert_eq!(payloads, [&all[..8], &all[8..]]);
    assert_eq!(columns, [&all[..8], &all[8..]]);
}

/// Lets a payload that came pass its checks, and saves and executes it.
fn prepare(pool: &mut Pool, root: &Root) {
    pool.check_payload(root);
    if pool.save_payload(root).is_some() {
        pool.payload_saved(root);
        pool.end_execution(root, true, 0);
    }
}

/// Has payloads fetched from nodes that take so long for a request, until all are here or
/// it's too late. Gives when that was, and how many requests each node got.
fn fetch_payloads(count: u64, times: &[u64]) -> (u64, Vec<u64>) {
    let s = Spec::mainnet(Fork::Gloas);
    let mut pool = Pool::new(100);
    for slot in 1..=count {
        pool.expect_payload(root(slot, 0), slot, Vec::new());
        pool.ask_for_payload_from(&root(slot, 0), 0);
    }
    for peer in 1..=times.len() as u64 {
        pool.update(peer, status(0, 100), Vec::new());
    }
    let mut asks = vec![0; times.len()];
    let mut open: Vec<(u64, u64, Vec<Root>)> = Vec::new();
    let mut here = HashSet::new();
    for now in 1..60_000 {
        let mut waiting = Vec::new();
        for (end, number, roots) in open {
            if end > now {
                waiting.push((end, number, roots));
                continue;
            }
            for root in &roots {
                let slot = u64::from_le_bytes(root[..8].try_into().unwrap());
                pool.take_asked_payload(number, root, slot, vec![1], now);
                prepare(&mut pool, root);
            }
            pool.end(number, true, now);
        }
        open = waiting;
        while let Some(ready) = pool.take_ready_payload(&|_| true, now) {
            assert!(here.insert(ready.root), "one came twice");
            pool.forget_payload(&ready.root);
        }
        if here.len() as u64 == count {
            assert!(pool.take_blames().is_empty());
            return (now, asks);
        }
        for ask in pool.next(&s, now, 100, 0, &|_| true) {
            let Request::PayloadsByRoot(roots) = ask.request else {
                panic!("only payloads are missing");
            };
            let place = ask.peer as usize - 1;
            asks[place] += 1;
            let is_open = |(_, number, _): &(u64, u64, Vec<Root>)| *number == ask.number;
            assert!(!open.iter().any(is_open));
            open.push((now + times[place], ask.number, roots.to_vec()));
        }
    }
    (60_000, asks)
}

#[test]
fn quick_nodes_are_asked_first() {
    // One quick node and three that take thirty times as long. It gets most requests, and
    // what the others were asked for before that was known, too.
    let (end, asks) = fetch_payloads(80, &[120, 4000, 4000, 4000]);
    assert!(end < 1700, "{end} {asks:?}");
    assert!(asks[0] >= 10, "{asks:?}");
    assert!(asks[1..].iter().all(|count| *count <= 2), "{asks:?}");
    // Equal ones share the work.
    let (end, asks) = fetch_payloads(80, &[500, 500, 500, 500]);
    assert!(end < 1100, "{end} {asks:?}");
    assert!(asks.iter().all(|count| (2..=3).contains(count)), "{asks:?}");
    // Slow ones alone are good enough.
    let (end, asks) = fetch_payloads(80, &[4000, 4000]);
    assert!(end < 12_100, "{end} {asks:?}");
    assert_eq!(asks, [5, 5]);
    // One that never answers holds nothing up for long.
    let (end, asks) = fetch_payloads(80, &[200, 1_000_000]);
    assert!(end < 2500, "{end} {asks:?}");
}

#[test]
fn whoever_has_nothing_is_not_the_quickest() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut pool = Pool::new(100);
    pool.update(1, status(0, 100), Vec::new());
    pool.update(2, status(0, 100), Vec::new());
    let mut asked = Vec::new();
    for slot in 1..=20 {
        // One payload at a time. The first node answers at once, but without it.
        let now = slot * 10_000;
        pool.expect_payload(root(slot, 0), slot, Vec::new());
        pool.ask_for_payload_from(&root(slot, 0), 0);
        for time in now..now + 1000 {
            for ask in pool.next(&s, time, 100, 0, &|_| true) {
                asked.push((slot, ask.peer));
                if ask.peer == 2 {
                    pool.take_asked_payload(ask.number, &root(slot, 0), slot, vec![1], time + 300);
                    prepare(&mut pool, &root(slot, 0));
                    pool.end(ask.number, true, time + 300);
                } else {
                    pool.end(ask.number, true, time);
                }
            }
        }
        assert!(pool.take_ready_payload(&|_| true, now + 1000).is_some());
        pool.forget_payload(&root(slot, 0));
    }
    let useless = asked.iter().filter(|(_, peer)| *peer == 1).count();
    assert_eq!((asked.len(), useless), (21, 1), "{asked:?}");
}

/// Whoever is stuck far behind doesn't count, and a node that has fallen behind notices it.
#[test]
fn a_node_is_near_if_others_are_where_it_is() {
    let mut pool = Pool::new(1000);
    let set = |pool: &mut Pool, heads: &[u64]| {
        for peer in 1..=6 {
            pool.remove(peer, 0);
        }
        for (i, head) in heads.iter().enumerate() {
            pool.update(i as u64 + 1, status(0, *head), Vec::new());
        }
    };
    // The heads of the others, and whether a node with block 1000 is near in slot 5000, in
    // slot 1010, whether it is far behind, and whether it has fallen behind.
    let cases: [(&[u64], [bool; 4]); 11] = [
        (&[], [false, false, false, false]),
        (&[200], [false, true, false, false]),
        (&[200, 300, 967], [false, true, false, false]),
        (&[200, 300, 968], [true, true, false, false]),
        (&[1032], [true, true, false, false]),
        (&[1033], [false, false, true, false]),
        (&[1128, 200, 300], [false, false, true, false]),
        (&[1129, 200, 300], [false, false, true, true]),
        (&[4990, 1000], [true, true, false, false]),
        (&[4990, 4991, 1000], [false, false, true, true]),
        (&[4990, 4991, 1000, 200, 300], [false, false, true, true]),
    ];
    for (heads, [late, soon, is_far, has_fallen]) in cases {
        set(&mut pool, heads);
        assert_eq!(pool.is_near(1000, 5000), late, "{heads:?}");
        assert_eq!(pool.is_near(1000, 1010), soon, "{heads:?}");
        assert_eq!(pool.is_far_behind(1000), is_far, "{heads:?}");
        assert_eq!(pool.has_fallen_behind(1000), has_fallen, "{heads:?}");
    }
}

/// What the pool asks for, as (peer, first slot, slots) or (peer, slot, 0) for one by its root.
fn asked(asks: &[Ask]) -> Vec<(u64, u64, u64)> {
    let mut all = Vec::new();
    for ask in asks {
        match &ask.request {
            Request::BlocksByRange(range) => all.push((ask.peer, range.start_slot, range.count)),
            Request::BlocksByRoot(roots) => {
                let slot = u64::from_le_bytes(roots[0][..8].try_into().unwrap());
                all.push((ask.peer, slot, 0));
            }
            _ => panic!(),
        }
    }
    all
}

/// Sends the blocks of some slots, each of which builds on the slot before.
fn send(pool: &mut Pool, ask: &Ask, slots: std::ops::RangeInclusive<u64>, now: u64) {
    for slot in slots {
        let block = block(slot, 0, root(slot - 1, 0));
        pool.take_block(Some(ask.number), ask.peer, block, Vec::new(), now);
    }
}

#[test]
fn others_are_asked_for_the_rest_of_a_slow_range() {
    let s = Spec::mainnet(Fork::Fulu);
    let is_known = |known: &Root| *known == root(0, 0);
    let mut pool = Pool::new(0);
    for peer in 1..=3 {
        pool.update(peer, status(3, 96), Vec::new());
    }
    let first = pool.next(&s, 1, 0, 0, &is_known);
    assert_eq!(asked(&first), [(1, 1, 32), (2, 33, 32), (3, 65, 32)]);
    // A quick empty reply must not outrank a stream of useful blocks.
    pool.end(first[0].number, true, 2);
    for (ask, start) in [(&first[1], 33), (&first[2], 65)] {
        send(&mut pool, ask, start..=start + 31, 100);
        pool.end(ask.number, true, 101);
    }
    // Then it sends some blocks, and no more.
    let slow = pool.next(&s, 102, 0, 0, &is_known);
    assert_eq!(asked(&slow), [(2, 1, 32)]);
    send(&mut pool, &slow[0], 1..=10, 200);
    assert!(pool.next(&s, 406, 0, 0, &is_known).is_empty());
    let more = pool.next(&s, 407, 0, 0, &is_known);
    assert_eq!(asked(&more), [(3, 11, 22)]);
    // It isn't asked of a third one, too, however long both take.
    assert!(pool.next(&s, 5_000, 0, 0, &is_known).is_empty());
    // What comes from the slow one counts.
    send(&mut pool, &slow[0], 11..=12, 5_001);
    assert_eq!(pool.len(), 76);
    send(&mut pool, &more[0], 11..=20, 5_002);
    pool.end(more[0].number, true, 5_003);
    assert_eq!(pool.len(), 84);
    // What the other one left out doesn't wait for the slow one, which still owes it.
    let rest = pool.next(&s, 5_004, 0, 0, &is_known);
    assert_eq!(asked(&rest), [(3, 21, 12)]);
    send(&mut pool, &rest[0], 21..=32, 5_005);
    pool.end(rest[0].number, true, 5_006);
    assert_eq!(pool.len(), 96);
    // That the slow one fails in the end changes nothing.
    pool.end(slow[0].number, false, 9_000);
    assert!(pool.next(&s, 9_001, 0, 0, &is_known).is_empty());
    assert!(pool.take_blames().is_empty());
}

#[test]
fn a_slow_range_can_wait_while_there_is_enough_to_do() {
    let s = Spec::mainnet(Fork::Fulu);
    let is_known = |known: &Root| *known == root(0, 0);
    let mut pool = Pool::new(0);
    for peer in 1..=3 {
        pool.update(peer, status(3, 96), Vec::new());
    }
    let first = pool.next(&s, 1, 0, 0, &is_known);
    assert_eq!(asked(&first), [(1, 1, 32), (2, 33, 32), (3, 65, 32)]);
    for ask in &first[..2] {
        let start = asked(&first[..2])[(ask.peer - 1) as usize].1;
        send(&mut pool, ask, start..=start + 31, 100);
        pool.end(ask.number, true, 101);
    }
    // The chain has 64 blocks to add before it needs the third range.
    assert!(pool.next(&s, 5_000, 0, 0, &is_known).is_empty());
    let mut known = HashSet::from([root(0, 0)]);
    for slot in 1..=33 {
        let ready = pool.take_ready(&|block| known.contains(&block.parent_root), 5_000);
        assert_eq!(ready.unwrap().block.place.slot, slot);
        known.insert(root(slot, 0));
    }
    let more = pool.next(&s, 5_001, 33, 0, &|root| known.contains(root));
    assert_eq!(asked(&more), [(1, 65, 32)]);
}

#[test]
fn the_rest_of_a_short_answer_is_asked_for_at_once() {
    let s = Spec::mainnet(Fork::Fulu);
    let is_known = |known: &Root| *known == root(0, 0);
    let mut pool = Pool::new(0);
    for peer in 1..=2 {
        pool.update(peer, status(2, 64), Vec::new());
    }
    let first = pool.next(&s, 1, 0, 0, &is_known);
    assert_eq!(asked(&first), [(1, 1, 32), (2, 33, 32)]);
    // A node may give fewer blocks than it was asked for.
    send(&mut pool, &first[0], 1..=10, 10);
    pool.end(first[0].number, true, 11);
    send(&mut pool, &first[1], 33..=64, 10);
    pool.end(first[1].number, true, 11);
    let mut now = 12;
    let mut asks = Vec::new();
    for (start, count) in [(11, 22), (18, 15), (25, 8)] {
        asks = pool.next(&s, now, 0, 0, &is_known);
        assert_eq!(asked(&asks)[0].1, start);
        assert_eq!(asked(&asks)[0].2, count);
        assert_eq!(asks.len(), 1);
        // Nothing else is asked for meanwhile.
        assert!(pool.next(&s, now + 1, 0, 0, &is_known).is_empty());
        if start < 25 {
            send(&mut pool, &asks[0], start..=start + 6, now + 2);
        }
        now += 10;
        pool.end(asks[0].number, true, now);
    }
    assert_eq!(asked(&asks)[0].2, 8);
    // Once that brings nothing, the parent is asked for by its root.
    let asks = pool.next(&s, now, 0, 0, &is_known);
    assert_eq!(asks.len(), 1);
    assert_eq!((asked(&asks)[0].1, asked(&asks)[0].2), (32, 0));
    assert!(pool.take_blames().is_empty());
}

#[test]
fn others_are_asked_for_a_slow_block() {
    let s = Spec::mainnet(Fork::Fulu);
    let is_known = |known: &Root| *known == root(0, 0) || *known == root(1, 0);
    let mut pool = Pool::new(1);
    for peer in 1..=2 {
        let mut status = status(0, 3);
        status.head_root = root(3, 0);
        pool.update(peer, status, Vec::new());
    }
    let first = pool.next(&s, 1, 1, 0, &is_known);
    assert_eq!(asked(&first), [(1, 3, 0)]);
    send(&mut pool, &first[0], 3..=3, 50);
    pool.end(first[0].number, true, 51);
    let second = pool.next(&s, 52, 1, 0, &is_known);
    assert_eq!(asked(&second), [(1, 2, 0)]);
    pool.end(second[0].number, false, 53);
    let third = pool.next(&s, 54, 1, 0, &is_known);
    assert_eq!(asked(&third), [(2, 2, 0)]);
    // The first one rests for a while, and is quicker, but was asked already.
    assert!(pool.next(&s, 20_000, 1, 0, &is_known).is_empty());
    pool.update(3, status(0, 3), Vec::new());
    assert!(pool.next(&s, 20_001, 1, 0, &is_known).is_empty());
}

#[test]
fn short_answers_take_few_requests() {
    for (length, finalized) in [(100, 2), (300, 8), (1000, 30)] {
        let mut world = World::new(length, finalized, &[Kind::Short; 3], &[]);
        assert!(world.run(2000));
        assert!(world.blames.is_empty());
        // One for each five blocks would be the fewest.
        println!("{length} slots, {} requests, {} ms", world.asks, world.now);
        assert!(world.asks < length / 3);
    }
}

#[test]
fn a_failed_range_retries_only_what_is_still_missing() {
    let s = Spec::mainnet(Fork::Izar);
    let mut pool = Pool::new(100);
    pool.update(1, status(0, 132), Vec::new());
    pool.update(2, status(0, 132), Vec::new());
    let known = |r: &Root| *r == root(100, 0);
    let first = pool.next(&s, 0, 100, 0, &known);
    assert_eq!(asked(&first), [(1, 101, 32)]);
    send(&mut pool, &first[0], 101..=110, 1);
    pool.end(first[0].number, false, 10_000);
    let rest = pool.next(&s, 10_001, 100, 0, &known);
    assert_eq!(asked(&rest), [(2, 111, 22)]);
    send(&mut pool, &rest[0], 111..=132, 10_010);
    // The last chunk arrived, but the connection closed before the end.
    pool.remove(2, 10_011);
    assert!(pool.next(&s, 21_000, 100, 0, &known).is_empty());
}

#[test]
fn a_timeout_is_not_a_speed_sample() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(0);
    for peer in 1..=3 {
        pool.update(peer, status(1, 32), Vec::new());
    }
    // Each timeout lasts as long as the rest after the previous timeout.
    for (peer, now) in [(1, 0), (2, 10_000), (3, 20_000)] {
        let asks = pool.next(&s, now, 0, 0, &|_| false);
        assert_eq!(asked(&asks), [(peer, 1, 32)]);
        pool.end(asks[0].number, false, now + 10_000);
    }
    assert_eq!(pool.next(&s, 30_000, 0, 0, &|_| false).len(), 1);
}

#[test]
fn losing_the_only_peer_for_a_range_does_not_block_a_shorter_chain() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut pool = Pool::new(0);
    pool.update(1, status(1, 32), Vec::new());
    let first = pool.next(&s, 0, 0, 0, &|_| false);
    assert_eq!(asked(&first), [(1, 1, 32)]);
    pool.remove(1, 1);
    pool.update(2, status(0, 12), Vec::new());
    let asks = pool.next(&s, 2, 0, 0, &|_| false);
    assert_eq!(asked(&asks), [(2, 1, 12)]);
    pool.update(3, status(1, 32), Vec::new());
    assert_eq!(asked(&pool.next(&s, 3, 0, 0, &|_| false)), [(3, 13, 20)]);
}

#[test]
fn gossip_and_head_readiness_have_different_thresholds() {
    let mut pool = Pool::new(100);
    assert!(pool.is_catching_up(100, 107));
    pool.update(1, status(0, 107), Vec::new());
    assert!(pool.is_near(100, 107));
    assert!(pool.is_catching_up(100, 107));
    assert!(!pool.is_catching_up(105, 107));
    // One peer ahead does not force everyone to stop during skipped slots.
    pool.update(2, status(0, 100), Vec::new());
    assert!(!pool.is_catching_up(100, 107));
    pool.update(3, status(0, 108), Vec::new());
    assert!(pool.is_catching_up(100, 108));
}

#[test]
fn a_cold_start_does_not_depend_on_the_first_connection() {
    let mut pool = Pool::new(0);
    let s = Spec::mainnet(Fork::Izar);
    for peer in 1..=3 {
        pool.update(peer, status(1, 32), Vec::new());
    }
    let first = pool.next(&s, 0, 0, 0, &|_| false);
    assert_eq!(asked(&first), [(1, 1, 32)]);
    assert!(pool.next(&s, 1_999, 0, 0, &|_| false).is_empty());
    let second = pool.next(&s, 2_000, 0, 0, &|_| false);
    assert_eq!(asked(&second), [(2, 1, 32)]);
    assert!(pool.next(&s, 5_000, 0, 0, &|_| false).is_empty());
    send(&mut pool, &first[0], 1..=2, 5_001);
    assert_eq!(pool.len(), 2);
}

#[test]
fn interrupted_ranges_share_bandwidth_again_after_recovery() {
    let mut pool = Pool::new(0);
    let s = Spec::mainnet(Fork::Izar);
    for peer in 1..=6 {
        pool.update(peer, status(3, 96), Vec::new());
    }
    let first = pool.next(&s, 0, 0, 0, &|_| false);
    assert_eq!(asked(&first), [(1, 1, 32), (2, 33, 32), (3, 65, 32)]);
    pool.end(first[0].number, false, 10_000);
    pool.end(first[1].number, false, 10_010);
    // The last range may still finish. Retry the oldest gap first.
    let retry = pool.next(&s, 10_011, 0, 0, &|_| false);
    assert_eq!(asked(&retry), [(4, 1, 32)]);
    // Only the stalled front can get a backup during recovery.
    let backup = pool.next(&s, 13_000, 0, 0, &|_| false);
    assert_eq!(asked(&backup), [(5, 1, 32)]);
    assert!(pool.next(&s, 16_000, 0, 0, &|_| false).is_empty());
    let resumed = pool.next(&s, 40_011, 0, 0, &|_| false);
    assert!(
        asked(&resumed)
            .iter()
            .any(|&(_, first, count)| (first, count) == (33, 32))
    );
}

#[test]
fn peers_with_complementary_history_can_cover_one_range() {
    let mut pool = Pool::new(100);
    let s = Spec::mainnet(Fork::Izar);
    let mut recent = status(0, 124);
    recent.earliest_available_slot = 113;
    pool.update(1, recent, Vec::new());
    pool.update(2, status(0, 112), Vec::new());
    let asks = pool.next(&s, 1, 100, 0, &|_| false);
    assert_eq!(asked(&asks), [(2, 101, 12), (1, 113, 12)]);

    // The same split must work for an interrupted stream.
    let mut pool = Pool::new(100);
    pool.update(3, status(0, 124), Vec::new());
    let whole = pool.next(&s, 1, 100, 0, &|_| false);
    assert_eq!(asked(&whole), [(3, 101, 24)]);
    pool.remove(3, 2);
    pool.update(1, recent, Vec::new());
    pool.update(2, status(0, 112), Vec::new());
    assert_eq!(asked(&pool.next(&s, 3, 100, 0, &|_| false)), asked(&asks));
}

#[test]
fn only_new_blocks_postpone_a_backup_for_the_front() {
    let s = Spec::mainnet(Fork::Izar);
    let mut pool = Pool::new(0);
    pool.update(1, status(2, 64), Vec::new());
    let first = pool.next(&s, 0, 0, 0, &|r| *r == root(0, 0));
    assert_eq!(asked(&first), [(1, 1, 32)]);
    pool.update(2, status(1, 32), Vec::new());
    send(&mut pool, &first[0], 1..=1, 1_900);
    send(&mut pool, &first[0], 2..=2, 3_800);
    send(&mut pool, &first[0], 2..=2, 5_600);
    assert!(pool.next(&s, 5_799, 2, 0, &|r| *r == root(0, 0)).is_empty());
    assert_eq!(
        asked(&pool.next(&s, 5_800, 2, 0, &|r| *r == root(0, 0))),
        [(2, 3, 30)]
    );
}

#[test]
fn an_interrupted_prefix_counts_after_the_peer_rests() {
    let s = Spec::mainnet(Fork::Izar);
    let mut pool = Pool::new(0);
    pool.update(1, status(1, 32), Vec::new());
    let first = pool.next(&s, 0, 0, 0, &|r| *r == root(0, 0));
    send(&mut pool, &first[0], 1..=8, 800);
    pool.end(first[0].number, false, 10_800);
    assert!(
        pool.next(&s, 20_799, 8, 0, &|r| *r == root(0, 0))
            .is_empty()
    );
    pool.update(2, status(1, 32), Vec::new());
    assert_eq!(
        asked(&pool.next(&s, 20_800, 8, 0, &|r| *r == root(0, 0))),
        [(1, 9, 24)]
    );
}

#[test]
fn probe_a_bounded_window_before_filling_the_buffer() {
    let s = Spec::mainnet(Fork::Izar);
    let mut pool = Pool::new(0);
    for peer in 1..=8 {
        pool.update(peer, status(5, 160), Vec::new());
    }
    let known = |r: &Root| *r == root(0, 0);
    let first = pool.next(&s, 0, 0, 0, &known);
    assert_eq!(asked(&first), [(1, 1, 32), (2, 33, 32), (3, 65, 32)]);
    // A fast answer beyond the gap opens the window, but only the front
    // gets a duplicate even though the other batch has taken just as long.
    send(&mut pool, &first[2], 65..=96, 300);
    pool.end(first[2].number, true, 301);
    let more = pool.next(&s, 302, 0, 0, &known);
    let ranges = asked(&more);
    assert_eq!(
        ranges.iter().map(|r| (r.1, r.2)).collect::<Vec<_>>(),
        [(1, 32), (97, 32), (129, 32)]
    );
}
