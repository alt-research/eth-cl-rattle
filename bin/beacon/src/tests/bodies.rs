// Old blocks that move into packs without the transactions that the execution client has, and are
// given out whole again.

use super::blinding::{answer, body, pieces, ready};
use super::desk::{with_engine, with_gloas};
use super::execution::{Bodies, Client, Mood};
use super::explorer::Rest;
use super::packing::note_anchor;
use crate::blinding::{Blinder, Blinding};
use crate::network::Order;
use crate::node::Node;
use crate::packing::{Packer, Packing};
use crate::queue::{Bell, Queue};
use crate::serve::{MOST_BYTES, Piece, unavailable};
use beacon_api::{Absence, Id, Node as _, Stored};
use reqresp::{BlocksByHead, BlocksByRange, Request};
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};
use store::{Kind, Record};
use types::{
    Fork, Root, Seq, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Ssz, Transaction,
    Withdrawal, encode,
};

const MINUTE: u64 = 60_000;

/// A block with a payload of some thousand bytes. Each fifth has none, and each seventh only
/// withdrawals.
fn block_at(node: &Node, slot: u64, parent: Root) -> SignedBeaconBlock {
    let s = node.spec_at(slot);
    let mut signed = SignedBeaconBlock::zero(&s);
    signed.message.slot = slot;
    signed.message.parent_root = parent;
    signed.signature = [slot as u8; 96];
    if s.has(Fork::Gloas) || slot % 5 == 0 {
        return signed;
    }
    let payload = &mut signed.message.body.execution_payload;
    payload.block_number = slot;
    payload.block_hash = [slot as u8; 32];
    payload.block_hash[1] = (slot >> 8) as u8;
    for i in 0..20 {
        if slot % 7 != 0 {
            let bytes = vec![slot as u8 ^ i as u8; 300 + i];
            payload.transactions.push(Transaction::new(bytes));
        }
    }
    payload.withdrawals.push(Withdrawal {
        index: slot,
        validator_index: 3,
        address: [0x11; 20],
        amount: 1000 + slot,
    });
    signed
}

/// Saves a block in each of these slots, each on the one before, and pointers whose anchors are the
/// last two.
fn save_blocks(node: &mut Node, slots: &[u64]) -> Vec<(Root, SignedBeaconBlock)> {
    let mut blocks: Vec<(Root, SignedBeaconBlock)> = Vec::new();
    let mut records = Vec::new();
    for slot in slots {
        let s = node.spec_at(*slot);
        let parent = blocks.last().map_or([0; 32], |(root, _)| *root);
        let signed = block_at(node, *slot, parent);
        let root = signed.message.root(&s);
        records.push(Record::block(root, encode(&s, &signed)).unwrap());
        blocks.push((root, signed));
    }
    node.database.save(&records).unwrap();
    for (root, signed) in &blocks[blocks.len() - 2..] {
        note_anchor(node, signed.message.slot, *root);
    }
    node.anchor.slot = slots[slots.len() - 1];
    blocks
}

/// The bodies of the blocks as an execution client has them, which are only those with a payload.
fn bodies_of(blocks: &[(Root, SignedBeaconBlock)]) -> Bodies {
    let mut bodies = Vec::new();
    for (_, signed) in blocks {
        let payload = &signed.message.body.execution_payload;
        if payload.block_number != 0 {
            let text = body(payload);
            // The older method doesn't have access lists.
            let end = text.find(",\"blockAccessList\"").unwrap();
            bodies.push((payload.block_hash, format!("{}}}", &text[..end])));
        }
    }
    bodies
}

fn has_payload(signed: &SignedBeaconBlock) -> bool {
    signed.message.body.execution_payload.block_number != 0
}

fn range(start_slot: u64, count: u64) -> Request {
    Request::BlocksByRange(BlocksByRange {
        start_slot,
        count,
        step: 1,
    })
}

/// A block and those before it.
fn ancestors(beacon_root: Root, count: u64) -> Request {
    Request::BlocksByHead(BlocksByHead { beacon_root, count })
}

/// A node's threads that pack and that fill, and all time that they are given.
struct Both {
    packing: Packing,
    blinding: Option<Blinding>,
    orders: Queue<Order>,
    now: u64,
}

/// Lets both threads run for a node.
fn with_both(node: &mut Node, act: impl FnOnce(&mut Node, &mut Both)) {
    let (packer, packing): (Packer, Packing) = node.packer();
    let filling: Option<(Blinder, Blinding)> = node.blinder();
    std::thread::scope(|scope| {
        scope.spawn(move || packer.run());
        let blinding = filling.map(|(blinder, blinding)| {
            scope.spawn(move || blinder.run());
            blinding
        });
        let mut both = Both {
            packing,
            blinding,
            orders: Queue::new(),
            now: 1000 * MINUTE,
        };
        act(node, &mut both);
    });
}

impl Both {
    /// Lets so many minutes go by. Each time, the thread does all that it has to do.
    fn pass(&mut self, node: &mut Node, minutes: u64) {
        for _ in 0..minutes {
            self.now += MINUTE;
            for _ in 0..3 {
                self.now += 200;
                self.packing.run_at(self.now, node, 0, u64::MAX);
                let start = Instant::now();
                while self.packing.is_busy() {
                    assert!(
                        start.elapsed() < Duration::from_secs(20),
                        "it took too long"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                    self.packing.run_at(self.now, node, 0, u64::MAX);
                }
            }
        }
    }

    /// Goes on until `done` says so.
    fn run_until(&mut self, node: &mut Node, mut done: impl FnMut(&Node) -> bool) {
        let start = Instant::now();
        while !done(node) {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "it took too long"
            );
            self.now += 200;
            self.packing.run_at(self.now, node, 0, u64::MAX);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn answer(&mut self, node: &mut Node, request: &Request) -> Vec<Vec<u8>> {
        let blinding = self.blinding.as_mut().unwrap();
        answer(node, blinding, &self.orders, request)
    }
}

/// The slots of the blocks that are kept whole.
fn whole_ones(node: &Node, blocks: &[(Root, SignedBeaconBlock)]) -> Vec<u64> {
    let mut slots = Vec::new();
    for (root, signed) in blocks {
        let slot = signed.message.slot;
        assert_eq!(node.database.slot_of_block(root), Some(slot));
        if node.database.block(root).unwrap().is_some() {
            slots.push(slot);
        }
    }
    slots
}

fn files_in(node: &Node, folder: &str) -> (usize, u64) {
    super::blinding::files_in(node, folder)
}

#[test]
fn old_blocks_are_blinded_and_given_out_as_they_came() {
    let client = Client::new("old-blocks");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-blocks", engine, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        let requests = [
            range(1, 64),
            range(65, 64),
            range(129, 64),
            Request::BlocksByRoot(Seq::new(vec![blocks[3].0, [9; 32], blocks[130].0])),
            ancestors(blocks[110].0, 64),
        ];
        let mut before = Vec::new();
        for request in &requests {
            before.push(ready(pieces(node, request)));
        }
        assert_eq!(before.iter().map(Vec::len).sum::<usize>(), 133 + 2 + 64);
        let (_, whole_bytes) = files_in(node, "blocks");

        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 3);
            // Those from slot 128 on aren't old enough, and some have nothing to take out.
            let mut whole = Vec::new();
            for slot in &slots {
                if slot % 5 == 0 || *slot >= 128 {
                    whole.push(*slot);
                }
            }
            assert_eq!(whole_ones(node, &blocks), whole);
            assert_eq!(files_in(node, "blocks").0, 13);
            // Each body was asked for once.
            let old = &blocks[..120];
            let count = old.iter().filter(|(_, one)| has_payload(one)).count();
            assert_eq!(client.asked_old.load(SeqCst), count);
            assert_eq!(client.asked_bodies.load(SeqCst), 0);
            let (_, packed_bytes) = files_in(node, "packs");
            assert!(packed_bytes * 20 < whole_bytes, "{packed_bytes}");

            // Other nodes get the same bytes as before.
            for (request, before) in requests.iter().zip(&before) {
                assert!(both.answer(node, request) == *before);
            }
        });
    });
}

#[test]
fn the_beacon_api_waits_for_a_block_that_is_filled_again() {
    let client = Client::new("old-api");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-api", engine, |node| {
        let s = node.settings.spec.at(Fork::Electra);
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 2);
            let mut rest = Rest::new();
            let (root, signed) = &blocks[4];
            let (other, lost) = (&blocks[5].0, &blocks[6].0);
            let mut look = |node: &mut Node, both: &Both, root: &Root| {
                let mut api = rest.api(node);
                api.blinding = both.blinding.as_ref();
                let place = api.find_block(&Id::Root(*root)).unwrap();
                assert_eq!(place.root, *root);
                let ssz = match api.block(root) {
                    Some(Stored::Encoded(ssz)) => Some(ssz),
                    _ => None,
                };
                (ssz, api.why_no_block(root))
            };
            assert_eq!(look(node, both, root), (None, Absence::Coming));
            let start = Instant::now();
            while look(node, both, root).0.is_none() {
                assert!(start.elapsed() < Duration::from_secs(20));
                let blinding = both.blinding.as_mut().unwrap();
                blinding.run(node, &both.orders, false);
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(look(node, both, root).0, Some(encode(&s, signed)));

            // Without its body it can't be had, but it isn't as if there were none.
            client.be(Mood::Confused);
            assert_eq!(look(node, both, other), (None, Absence::Coming));
            let start = Instant::now();
            while look(node, both, other).1 == Absence::Coming {
                assert!(start.elapsed() < Duration::from_secs(20));
                let blinding = both.blinding.as_mut().unwrap();
                blinding.run(node, &both.orders, false);
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(look(node, both, other), (None, Absence::Unavailable));
            // Nor without an execution client. A block that nobody knows is another thing.
            let mut api = rest.api(node);
            assert_eq!(api.why_no_block(lost), Absence::Unavailable);
            assert_eq!(api.why_no_block(&[9; 32]), Absence::Unknown);
            api.blinding = both.blinding.as_ref();
            assert_eq!(api.why_no_block(&[9; 32]), Absence::Unknown);
        });
    });
}

#[test]
fn a_block_for_the_beacon_api_wakes_the_chain_once() {
    let client = Client::new("old-bell");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-bell", engine, |node| {
        // Nobody runs the other thread, so nothing comes from there.
        let (_blinder, mut blinding) = node.blinder().unwrap();
        let bell = Bell::new();
        blinding.ring(&bell);
        let orders = Queue::new();
        let is_coming = |blinding: &Blinding| {
            let piece = Piece::BlindedBlock {
                slot: 8,
                content: Vec::new(),
                is_in_range: false,
            };
            blinding.is_coming(&[1; 32], piece)
        };
        let sleep = |ms: u64| {
            // Something from before may have woken this thread.
            std::thread::park_timeout(Duration::ZERO);
            let start = Instant::now();
            bell.listen(ms);
            start.elapsed()
        };
        assert!(is_coming(&blinding));
        assert!(sleep(20_000) < Duration::from_secs(10));
        // Once the other thread has it, asking again wakes nobody.
        blinding.run(node, &orders, false);
        for _ in 0..3 {
            assert!(is_coming(&blinding));
            assert!(sleep(50) >= Duration::from_millis(50));
        }
    });
}

#[test]
fn blocks_stay_whole_unless_the_execution_client_gives_them_back() {
    let client = Client::new("old-whole");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-whole", engine, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        let before = ready(pieces(node, &range(1, 128)));
        // Without the method, they only go into packs.
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 100);
            assert_eq!(whole_ones(node, &blocks), slots);
            assert_eq!(ready(pieces(node, &range(1, 128))), before);
        });
        // With it, those whose bodies it doesn't have, or which come to other bytes, stay.
        let mut changed = bodies_of(&blocks);
        assert_eq!(changed[1].0[0], 9);
        changed[1].1 = changed[1].1.replacen("0x", "0x00", 1);
        assert_eq!(changed[2].0[0], 11);
        changed.remove(2);
        *client.old_bodies.lock().unwrap() = Some(changed);
        with_both(node, |node, both| {
            both.pass(node, 3);
            let mut whole = Vec::new();
            for slot in &slots {
                if slot % 5 == 0 || *slot >= 128 || [9, 11].contains(slot) {
                    whole.push(*slot);
                }
            }
            assert_eq!(whole_ones(node, &blocks), whole);
            // Those two aren't asked for again soon, and nor are those that have nothing to take
            // out.
            let asked = client.asked_old.load(SeqCst);
            both.pass(node, 50);
            assert_eq!(client.asked_old.load(SeqCst), asked);
            *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
            both.pass(node, 70);
            assert_eq!(client.asked_old.load(SeqCst), asked + 2);
            whole.retain(|slot| ![9, 11].contains(slot));
            assert_eq!(whole_ones(node, &blocks), whole);
            assert!(both.answer(node, &range(1, 128)) == before);
        });
    });
}

#[test]
fn blocks_are_packed_while_the_execution_client_is_away_and_blinded_later() {
    let client = Client::new("old-away");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-away", engine, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        client.be(Mood::Gone);
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 5);
            assert_eq!(whole_ones(node, &blocks), slots);
            assert_eq!(client.asked_old.load(SeqCst), 0);
            // It comes back, but gives few at once.
            client.be(Mood::Few(3));
            both.pass(node, 5);
            assert_eq!(whole_ones(node, &blocks).len(), 13 + 24);
            // It goes again, and what it has can't be had.
            client.be(Mood::Gone);
            assert_eq!(both.answer(node, &range(1, 128)), [unavailable()]);
            client.be(Mood::Well);
            assert_eq!(both.answer(node, &range(1, 128)).len(), 121);
        });
    });
}

#[test]
fn an_execution_client_without_old_bodies_is_asked_about_few_packs_an_hour() {
    let client = Client::new("old-none");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-none", engine, |node| {
        // One block in each of 30 packs.
        let slots: Vec<u64> = (0..30)
            .map(|i| 64 * i + 1 + u64::from(i % 5 == 1))
            .collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(Vec::new());
        client.be(Mood::Gone);
        with_both(node, |node, both| {
            // The first is before the chain's oldest full pack, and the last has the anchors.
            both.run_until(node, |node| files_in(node, "packs").0 == 28);
            // It isn't asked again for each pack, as each time may take until it is given up.
            let missed = client.missed.load(SeqCst);
            assert!((1..=6).contains(&missed), "{missed}");
            client.be(Mood::Well);
            both.pass(node, 50);
            let asked = client.asked_old.load(SeqCst);
            assert!((8..=16).contains(&asked), "{asked}");
            // It has those of the newest twelve an hour later, as it is still fetching them.
            let bodies = bodies_of(&blocks);
            let newest = bodies[bodies.len() - 14..].to_vec();
            *client.old_bodies.lock().unwrap() = Some(newest);
            both.pass(node, 100);
            let whole = whole_ones(node, &blocks);
            assert_eq!(whole.len(), 30 - 12, "{whole:?}");
            assert_eq!(whole[..16], slots[..16]);
        });
    });
}

#[test]
fn an_answer_ends_before_a_block_that_cant_be_had() {
    let client = Client::new("old-gap");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-gap", engine, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        let before = ready(pieces(node, &range(8, 20)));
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 2);
            // Whoever syncs needs blocks that follow on each other. That of slot 13 is missing.
            let mut some = bodies_of(&blocks);
            some.retain(|(hash, _)| hash[0] != 13);
            *client.old_bodies.lock().unwrap() = Some(some);
            assert_eq!(both.answer(node, &range(8, 20)), before[..5]);
            // From there on there is no answer, which isn't an empty one.
            assert_eq!(both.answer(node, &range(13, 5)), [unavailable()]);
            // The same goes for a block and those before it.
            let some = [before[7].clone(), before[6].clone()];
            assert_eq!(both.answer(node, &ancestors(blocks[7].0, 5)), some);
            let none = both.answer(node, &ancestors(blocks[5].0, 5));
            assert_eq!(none, [unavailable()]);
            // Whoever asks for some by their roots gets those that are here.
            let roots = vec![blocks[4].0, blocks[5].0, blocks[6].0];
            let request = Request::BlocksByRoot(Seq::new(roots));
            assert_eq!(
                both.answer(node, &request),
                [before[4].clone(), before[6].clone()]
            );
            // Without the thread, it is the same for all that lack something. Slot 10 is whole.
            let network = both.orders.other_end();
            let mut answered = Vec::new();
            for request in [range(10, 5), range(8, 5), request] {
                let pieces = pieces(node, &request);
                Blinding::answer(None, &both.orders, 1, 2, pieces, MOST_BYTES);
                for order in network.take() {
                    if let Order::Answer { chunks, .. } = order {
                        answered.push(chunks);
                    }
                }
            }
            let wanted = [vec![before[2].clone()], vec![unavailable()], Vec::new()];
            assert!(answered == wanted);
        });
    });
}

#[test]
fn an_answer_with_blinded_blocks_has_no_more_bytes_than_others() {
    let client = Client::new("old-bytes");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-bytes", engine, |node| {
        let s = node.settings.spec.at(Fork::Electra);
        let slots: Vec<u64> = (8..=140).collect();
        let mut blocks = Vec::new();
        let mut records = Vec::new();
        // Ten blocks of 3 MB each, which don't compress.
        let mut noise = Vec::new();
        let mut state = 1u64;
        while noise.len() < 3_000_000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            noise.extend_from_slice(&state.to_be_bytes()[..4]);
        }
        for slot in slots {
            let parent = blocks.last().map_or([0; 32], |(root, _)| *root);
            let mut signed = block_at(node, slot, parent);
            if (16..26).contains(&slot) {
                let payload = &mut signed.message.body.execution_payload;
                payload.transactions.push(Transaction::new(noise.clone()));
                payload.block_number = slot;
                payload.block_hash = [slot as u8; 32];
            }
            let root = signed.message.root(&s);
            records.push(Record::block(root, encode(&s, &signed)).unwrap());
            blocks.push((root, signed));
        }
        node.database.save(&records).unwrap();
        for (root, signed) in &blocks[blocks.len() - 2..] {
            note_anchor(node, signed.message.slot, *root);
        }
        node.anchor.slot = 140;
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        let before = ready(pieces(node, &range(16, 40)));
        assert!(before.len() < 10, "{}", before.len());
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 2);
            assert!(files_in(node, "packs").1 < 100_000);
            let blinded = pieces(node, &range(16, 40));
            assert_eq!(blinded.len(), before.len());
            assert!(!blinded.iter().any(|one| matches!(one, Piece::Ready(_))));
            assert!(both.answer(node, &range(16, 40)) == before);
        });
    });
}

#[test]
fn an_archive_keeps_its_blocks_whole() {
    let client = Client::new("old-archive");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-archive", engine, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        node.database.keep_archive(64);
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 100);
            assert_eq!(whole_ones(node, &blocks), slots);
            assert_eq!(client.asked_old.load(SeqCst), 0);
        });
    });
}

#[test]
fn only_blocks_from_before_gloas_are_blinded_in_packs() {
    let client = Client::new("old-gloas");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    // Slot 72 is the first of Gloas, in the second pack.
    with_gloas("old-gloas", engine, 9, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        assert!(has_payload(&blocks[63].1) && !has_payload(&blocks[64].1));
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        // Two have payloads beside them, which stay whole.
        let s = node.settings.spec.at(Fork::Gloas);
        let mut envelopes = Vec::new();
        for (root, signed) in [&blocks[70], &blocks[80]] {
            let mut envelope = SignedExecutionPayloadEnvelope::zero(&s);
            envelope.message.beacon_block_root = *root;
            let bytes = vec![7; 1000];
            let payload = &mut envelope.message.payload;
            payload.transactions.push(Transaction::new(bytes));
            let slot = signed.message.slot;
            envelopes.push(Record::envelope(slot, *root, encode(&s, &envelope)));
        }
        node.database.save(&envelopes).unwrap();
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 100);
            let mut whole = Vec::new();
            for slot in &slots {
                if *slot >= 72 || slot % 5 == 0 {
                    whole.push(*slot);
                }
            }
            assert_eq!(whole_ones(node, &blocks), whole);
            let asked = client.asked_old.load(SeqCst);
            assert_eq!(asked, 64 - whole.iter().filter(|slot| **slot < 72).count());
            // The payloads are in the pack, too.
            assert_eq!(files_in(node, "envelopes").0, 0);
            for record in &envelopes {
                assert_eq!(record.name.kind, Kind::Envelope);
                let there = node.database.envelope(&record.name.root).unwrap();
                assert!(there.as_ref() == Some(&record.content));
            }
        });
    });
}

#[test]
fn a_node_that_starts_again_reads_what_was_blinded() {
    let client = Client::new("old-again");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_engine("old-again", engine, |node| {
        let slots: Vec<u64> = (8..=140).collect();
        let blocks = save_blocks(node, &slots);
        *client.old_bodies.lock().unwrap() = Some(bodies_of(&blocks));
        let before = ready(pieces(node, &range(1, 128)));
        with_both(node, |node, both| {
            both.run_until(node, |node| files_in(node, "packs").0 == 2);
            both.pass(node, 2);
        });
        // What blocks say beside their transactions is read without the execution client.
        let link = crate::backfill::read_block(node, &blocks[5].0).unwrap();
        assert_eq!(link.0.parent, blocks[4].0);
        assert_eq!(link.1.message.slot, 13);
        // Its new threads ask for no body again, and fill the blocks as before.
        let asked = client.asked_old.load(SeqCst);
        with_both(node, |node, both| {
            both.pass(node, 100);
            assert_eq!(client.asked_old.load(SeqCst), asked);
            assert!(both.answer(node, &range(1, 128)) == before);
        });
    });
}
