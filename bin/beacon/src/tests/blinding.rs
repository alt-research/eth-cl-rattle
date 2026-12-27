// Old payloads that are kept without their bodies, and are given out whole again.

use super::desk::with_gloas;
use super::execution::{Client, Mood};
use crate::blinding::Blinding;
use crate::network::Order;
use crate::node::Node;
use crate::queue::Queue;
use crate::serve::{Library, Piece};
use json::to_hex;
use reqresp::{Request, SlotRange};
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};
use store::{Checkpoint, Keep, Place, Pointers, Record};
use types::{
    BeaconState, ExecutionPayload, Fork, Root, Seq, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, Ssz, Transaction, Withdrawal, encode,
};

const FIRST: u64 = 8;
const COUNT: u64 = 7;

/// How many payloads are before the anchors of the pointers that stay.
const OLD: usize = 5;

/// Saves blocks with payloads in slots 8 to 14, each on the one before, and pointers whose
/// anchors are the last two blocks, as a node keeps the pointers of the anchor before. Gives
/// the blocks' roots and the envelopes.
fn save_chain(node: &mut Node) -> (Vec<Root>, Vec<SignedExecutionPayloadEnvelope>) {
    save_from(node, FIRST)
}

fn save_from(node: &mut Node, first: u64) -> (Vec<Root>, Vec<SignedExecutionPayloadEnvelope>) {
    let (mut roots, mut envelopes) = (Vec::new(), Vec::new());
    let mut parent_hash = [0xee; 32];
    for slot in first..first + COUNT {
        let s = node.spec_at(slot);
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.parent_root = roots.last().copied().unwrap_or([0; 32]);
        let bid = &mut signed.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = parent_hash;
        bid.block_hash = [slot as u8; 32];
        parent_hash = bid.block_hash;
        let root = signed.message.root(&s);
        let mut envelope = SignedExecutionPayloadEnvelope::zero(&s);
        envelope.message.beacon_block_root = root;
        envelope.signature = [slot as u8; 96];
        let payload = &mut envelope.message.payload;
        payload.slot_number = slot;
        payload.block_number = slot;
        if s.has_8288() {
            payload.dependency_proof = Seq::new(vec![slot as u8; 1000]);
        }
        payload.block_hash = [slot as u8; 32];
        for i in 0..20 {
            let bytes = vec![slot as u8 ^ i as u8; 500 + i];
            payload.transactions.push(Transaction::new(bytes));
        }
        payload.withdrawals.push(Withdrawal {
            index: slot,
            validator_index: 3,
            address: [0x11; 20],
            amount: 1000 + slot,
        });
        payload.block_access_list = Seq::new(vec![0xc0, slot as u8]);
        let records = [
            Record::block(root, encode(&s, &signed)).unwrap(),
            Record::envelope(slot, root, encode(&s, &envelope)),
        ];
        node.database.save(&records).unwrap();
        roots.push(root);
        envelopes.push(envelope);
    }
    for i in OLD..roots.len() {
        let anchor = Place {
            slot: first + i as u64,
            root: roots[i],
        };
        let s = node.spec_at(anchor.slot);
        let mut state = BeaconState::zero(&s);
        state.slot = anchor.slot;
        let record = Record::state(anchor.root, encode(&s, &state)).unwrap();
        node.database.save(&[record]).unwrap();
        let checkpoint = Checkpoint {
            epoch: 1,
            root: anchor.root,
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
    node.anchor.slot = first + COUNT;
    (roots, envelopes)
}

/// A body as the Engine API has it.
fn body(payload: &ExecutionPayload) -> String {
    let mut transactions = Vec::new();
    for transaction in payload.transactions.iter() {
        transactions.push(format!("\"{}\"", to_hex(transaction)));
    }
    let mut withdrawals = Vec::new();
    for w in payload.withdrawals.iter() {
        withdrawals.push(format!(
            r#"{{"index":"0x{:x}","validatorIndex":"0x{:x}","address":"{}","amount":"0x{:x}"}}"#,
            w.index,
            w.validator_index,
            to_hex(&w.address),
            w.amount
        ));
    }
    format!(
        r#"{{"transactions":[{}],"withdrawals":[{}],"blockAccessList":"{}"}}"#,
        transactions.join(","),
        withdrawals.join(","),
        to_hex(&payload.block_access_list)
    )
}

fn bodies(envelopes: &[SignedExecutionPayloadEnvelope]) -> Vec<([u8; 32], String)> {
    let mut bodies = Vec::new();
    for envelope in envelopes {
        let payload = &envelope.message.payload;
        bodies.push((payload.block_hash, body(payload)));
    }
    bodies
}

fn pieces(node: &Node, request: &Request) -> Vec<Piece> {
    let library = Library {
        node,
        columns: &[],
        earliest: 0,
    };
    library.answer(request).unwrap()
}

/// The chunks of an answer in which all are ready.
fn ready(pieces: Vec<Piece>) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    for piece in pieces {
        match piece {
            Piece::Ready(chunk) => chunks.push(chunk),
            Piece::Blinded { .. } => panic!("a blinded envelope"),
        }
    }
    chunks
}

/// The files in a folder of the database, and their bytes.
fn files_in(node: &Node, folder: &str) -> (usize, u64) {
    let path = format!("{}/{folder}", node.settings.folder);
    let (mut count, mut bytes) = (0, 0);
    for entry in std::fs::read_dir(path).into_iter().flatten() {
        // The node may have replaced a file since the folder was read.
        if let Ok(metadata) = entry.unwrap().metadata() {
            count += 1;
            bytes += metadata.len();
        }
    }
    (count, bytes)
}

/// Lets the chain's side of the thread go on until `done` says so.
fn run_until(
    node: &mut Node,
    blinding: &mut Blinding,
    orders: &Queue<Order>,
    mut done: impl FnMut(&mut Node, &mut Blinding) -> bool,
) {
    let start = Instant::now();
    while !done(node, blinding) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "it took too long"
        );
        blinding.run(node, orders, false);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The answer to another node, once the thread has filled it.
fn answer(
    node: &mut Node,
    blinding: &mut Blinding,
    orders: &Queue<Order>,
    request: &Request,
) -> Vec<Vec<u8>> {
    let network = orders.other_end();
    let pieces = pieces(node, request);
    Blinding::answer(Some(&*blinding), orders, 1, 2, pieces);
    let mut answer = None;
    run_until(node, blinding, orders, |_, _| {
        for order in network.take() {
            if let Order::Answer {
                peer: 1,
                stream: 2,
                chunks,
            } = order
            {
                answer = Some(chunks);
            }
        }
        answer.is_some()
    });
    answer.unwrap()
}

#[test]
fn old_payloads_are_kept_blinded_and_given_out_as_they_came() {
    let client = Client::new("blinding");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_gloas("blinding", engine, 1, |node| {
        let s = node.settings.spec.at(Fork::Gloas);
        let (roots, envelopes) = save_chain(node);
        *client.bodies.lock().unwrap() = Some(bodies(&envelopes));
        let range = Request::PayloadsByRange(SlotRange {
            start_slot: FIRST,
            count: COUNT,
        });
        let by_root = Request::PayloadsByRoot(Seq::new(roots.clone()));
        // The last one is that of the head, which counts only if it is full.
        let before = (ready(pieces(node, &range)), ready(pieces(node, &by_root)));
        assert_eq!((before.0.len(), before.1.len()), (6, 7));
        let (_, whole_bytes) = files_in(node, "envelopes");

        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        // All before the anchor, and the whole ones go once the blinded ones are there.
        run_until(node, &mut blinding, &orders, |node, _| {
            files_in(node, "envelopes").0 == 2 && files_in(node, "blinded_envelopes").0 == OLD
        });
        let index = node.database.index();
        for (i, root) in roots.iter().enumerate() {
            let is_old = i < OLD;
            assert_eq!(index.envelope(root).is_none(), is_old);
            assert_eq!(index.blinded(root).is_some(), is_old);
            assert!(index.has_envelope(root));
        }
        let (_, blinded_bytes) = files_in(node, "blinded_envelopes");
        let (_, left_bytes) = files_in(node, "envelopes");
        // The two that stay are the same files.
        assert!(blinded_bytes * 10 < whole_bytes - left_bytes);

        // Other nodes get the same bytes as before.
        assert!(
            !pieces(node, &range)
                .iter()
                .all(|piece| matches!(piece, Piece::Ready(_)))
        );
        assert_eq!(answer(node, &mut blinding, &orders, &range), before.0);
        assert_eq!(answer(node, &mut blinding, &orders, &by_root), before.1);
        // And so does the Beacon API, once the thread has the envelope.
        let piece = |node: &Node, i: usize| Piece::Blinded {
            slot: FIRST + i as u64,
            content: node.database.blinded(&roots[i]).unwrap().unwrap(),
        };
        assert!(blinding.envelope(&roots[0]).is_none());
        assert!(blinding.is_coming(&roots[0], piece(node, 0)));
        run_until(node, &mut blinding, &orders, |_, blinding| {
            blinding.envelope(&roots[0]).is_some()
        });
        assert_eq!(
            blinding.envelope(&roots[0]),
            Some(encode(&s, &envelopes[0]))
        );
        assert!(!blinding.is_coming(&roots[0], piece(node, 0)));

        // A body that isn't the payload's, and one that the execution client doesn't have:
        // those envelopes are left out, but not the others.
        let mut changed = bodies(&envelopes);
        changed[1].1 = changed[1].1.replacen("0x", "0x00", 1);
        changed.remove(2);
        *client.bodies.lock().unwrap() = Some(changed);
        let some = Request::PayloadsByRoot(Seq::new(roots[1..4].to_vec()));
        let answered = answer(node, &mut blinding, &orders, &some);
        assert_eq!(answered, before.1[3..4]);
        assert!(blinding.is_coming(&roots[1], piece(node, 1)));
        run_until(node, &mut blinding, &orders, |node, blinding| {
            !blinding.is_coming(&roots[1], piece(node, 1))
        });
        assert!(blinding.envelope(&roots[1]).is_none());
        // Without an answer from the execution client, all of them are.
        client.be(Mood::Confused);
        assert!(answer(node, &mut blinding, &orders, &some).is_empty());

        drop(blinding);
        thread.join().unwrap();
    });
}

#[test]
fn payloads_are_blinded_and_given_out_even_if_the_execution_client_gives_few_at_once() {
    let client = Client::new("few");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_gloas("few", engine, 1, |node| {
        let (roots, envelopes) = save_chain(node);
        *client.bodies.lock().unwrap() = Some(bodies(&envelopes));
        let by_root = Request::PayloadsByRoot(Seq::new(roots.clone()));
        let before = ready(pieces(node, &by_root));
        client.be(Mood::Few(2));
        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        // It asks for fewer at a time, until the execution client answers.
        run_until(node, &mut blinding, &orders, |node, _| {
            files_in(node, "envelopes").0 == 2 && files_in(node, "blinded_envelopes").0 == OLD
        });
        // And an answer gets them all, a few at a time.
        assert_eq!(answer(node, &mut blinding, &orders, &by_root), before);
        drop(blinding);
        thread.join().unwrap();
    });
}

#[test]
fn payloads_stay_whole_unless_the_execution_client_gives_them_back() {
    let client = Client::new("whole");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_gloas("whole", engine, 1, |node| {
        let (roots, envelopes) = save_chain(node);
        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        // Without the method, nothing is blinded.
        let start = Instant::now();
        run_until(node, &mut blinding, &orders, |_, _| {
            start.elapsed() > Duration::from_millis(500)
        });
        assert_eq!(files_in(node, "envelopes").0, 7);
        assert_eq!(files_in(node, "blinded_envelopes").0, 0);
        drop(blinding);
        thread.join().unwrap();

        // With it, those whose bodies it doesn't have, or which come to other bytes, stay.
        let mut changed = bodies(&envelopes);
        changed[0].1 = changed[0].1.replacen("0x", "0x00", 1);
        changed.remove(3);
        *client.bodies.lock().unwrap() = Some(changed);
        let (blinder, mut blinding) = node.blinder().unwrap();
        let thread = std::thread::spawn(move || blinder.run());
        run_until(node, &mut blinding, &orders, |node, _| {
            files_in(node, "blinded_envelopes").0 == 3 && files_in(node, "envelopes").0 == 4
        });
        let index = node.database.index();
        for (i, root) in roots.iter().enumerate() {
            let is_blinded = [1, 2, 4].contains(&i);
            assert_eq!(index.blinded(root).is_some(), is_blinded);
            assert_eq!(index.envelope(root).is_none(), is_blinded);
        }
        drop(blinding);
        thread.join().unwrap();
    });
}

/// The bodies as an execution client has them that got the blocks from other nodes, and never
/// ran them.
fn bodies_without_lists(envelopes: &[SignedExecutionPayloadEnvelope]) -> Vec<([u8; 32], String)> {
    let mut bodies = bodies(envelopes);
    for (_, body) in &mut bodies {
        let start = body.find("\"blockAccessList\"").unwrap();
        body.replace_range(start.., "\"blockAccessList\":null}");
    }
    bodies
}

#[test]
fn an_execution_client_without_access_lists_is_enough() {
    let client = Client::new("lists");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_gloas("lists", engine, 1, |node| {
        let (roots, envelopes) = save_chain(node);
        *client.bodies.lock().unwrap() = Some(bodies_without_lists(&envelopes));
        let by_root = Request::PayloadsByRoot(Seq::new(roots.clone()));
        let before = ready(pieces(node, &by_root));
        // One that an older version blinded, without its access list: only a client that has the
        // list can give it out again.
        let s = node.settings.spec.at(Fork::Gloas);
        let mut bare = envelopes[0].clone();
        let payload = &mut bare.message.payload;
        payload.transactions = Seq::new(Vec::new());
        payload.withdrawals = Seq::new(Vec::new());
        payload.block_access_list = Seq::new(Vec::new());
        let whole = encode(&s, &envelopes[0]);
        let bare = encode(&s, &bare);
        let record = Record::blinded(FIRST, roots[0], &whole, &bare);
        node.database.save(&[record]).unwrap();
        let nothing_old = Keep {
            blocks_from: 0,
            columns_from: 0,
            periods_from: 0,
        };
        node.database.prune(&nothing_old).unwrap();
        assert_eq!(files_in(node, "envelopes").0, 6);

        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        run_until(node, &mut blinding, &orders, |node, _| {
            files_in(node, "envelopes").0 == 2 && files_in(node, "blinded_envelopes").0 == OLD
        });
        let answered = answer(node, &mut blinding, &orders, &by_root);
        assert_eq!(answered, before[1..]);
        *client.bodies.lock().unwrap() = Some(bodies(&envelopes));
        assert_eq!(answer(node, &mut blinding, &orders, &by_root), before);
        drop(blinding);
        thread.join().unwrap();
    });
}

#[test]
fn payloads_that_stay_whole_are_tried_again_after_a_day() {
    const MINUTE: u64 = 60_000;
    let client = Client::new("day");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    with_gloas("day", engine, 1, |node| {
        let (_, envelopes) = save_chain(node);
        // It only has the bodies of some.
        *client.bodies.lock().unwrap() = Some(bodies(&envelopes[..2]));
        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        let mut now = 1_000 * MINUTE;
        // Lets so many minutes go by, with time for the thread after each.
        let mut pass = |node: &mut Node, blinding: &mut Blinding, minutes: u64| {
            for _ in 0..minutes {
                now += MINUTE;
                blinding.run_at(now, node, &orders, false);
                std::thread::sleep(Duration::from_millis(if minutes < 100 { 20 } else { 1 }));
            }
        };
        pass(node, &mut blinding, 20);
        assert_eq!(files_in(node, "blinded_envelopes").0, 2);
        assert_eq!(client.asked_bodies.load(SeqCst), OLD);
        // They aren't asked for again that day, though the client has them now.
        *client.bodies.lock().unwrap() = Some(bodies(&envelopes));
        pass(node, &mut blinding, 23 * 60);
        assert_eq!(client.asked_bodies.load(SeqCst), OLD);
        pass(node, &mut blinding, 90);
        assert_eq!(files_in(node, "blinded_envelopes").0, OLD);
        assert_eq!(client.asked_bodies.load(SeqCst), OLD + 3);
        drop(blinding);
        thread.join().unwrap();
    });
}

/// Saves blocks after the first look, which finds nothing, and gives how many of their payloads are
/// blinded 3 s, 13 s and 10 minutes later.
fn blinded_after(name: &str, is_fetching: bool) -> [u64; 3] {
    let client = Client::new(name);
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    let mut counts = [0; 3];
    with_gloas(name, engine, 1, |node| {
        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        blinding.run_at(1_000_000, node, &orders, is_fetching);
        std::thread::sleep(Duration::from_millis(100));
        blinding.run_at(1_000_100, node, &orders, is_fetching);
        let (_, envelopes) = save_chain(node);
        *client.bodies.lock().unwrap() = Some(bodies(&envelopes));
        for (seconds, count) in [3, 13, 600].into_iter().zip(&mut counts) {
            // The thread gets time between the turns.
            for turn in 0..10 {
                let now = 1_000_100 + seconds * 1000 + turn;
                blinding.run_at(now, node, &orders, is_fetching);
                std::thread::sleep(Duration::from_millis(20));
            }
            *count = files_in(node, "blinded_envelopes").0 as u64;
        }
        drop(blinding);
        thread.join().unwrap();
    });
    counts
}

#[test]
fn payloads_of_fetched_blocks_are_blinded_within_seconds() {
    let all = OLD as u64;
    assert_eq!(blinded_after("fetched", true), [0, all, all]);
    // Otherwise there is hardly anything new, so it looks less often.
    assert_eq!(blinded_after("unfetched", false), [0, 0, all]);
}

#[test]
fn eip8288_blinded_range_keeps_proofs_across_activation_and_pruning() {
    let client = Client::new("blinding-8288");
    let engine = Some((client.url.as_str(), client.secret.as_str()));
    super::desk::with_schedule("blinding-8288", engine, 1, 2, |node| {
        // Slot 16 switches layouts in the middle of the archive batch.
        let (roots, envelopes) = save_from(node, 14);
        assert!(envelopes[1].message.payload.dependency_proof.is_empty());
        assert_eq!(envelopes[2].message.payload.dependency_proof.len(), 1000);
        let mut pruned = bodies(&envelopes);
        for (_, body) in &mut pruned {
            body.pop();
            body.push_str(r#","dependencyProof":null}"#);
        }
        *client.bodies.lock().unwrap() = Some(pruned);
        let query = Request::PayloadsByRoot(Seq::new(roots.clone()));
        let before = ready(pieces(node, &query));
        assert_eq!(before.len(), roots.len());
        let (blinder, mut blinding) = node.blinder().unwrap();
        let orders = Queue::new();
        let thread = std::thread::spawn(move || blinder.run());
        run_until(node, &mut blinding, &orders, |node, _| {
            files_in(node, "blinded_envelopes").0 == OLD
        });
        assert_eq!(answer(node, &mut blinding, &orders, &query), before);
        drop(blinding);
        thread.join().unwrap();
    });
}
