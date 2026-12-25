// A node that started from a block of Gloas fetches the older blocks and their payloads from
// others. The signatures of the payloads of an answer are checked together, beside the chain.

use super::backfill::{
    ANCHOR, Made, SETUP, Way, key, run, start_at_anchor, status, with_nodes_from,
};
use super::gloas::genesis;
use crate::backfill::Backfiller;
use crate::node::Node;
use crate::prover::Prover;
use payload_hash::block_hash;
use std::collections::HashMap;
use std::sync::Arc;
use store::{Place, Record};
use transition::constants::{DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, SELF_BUILD};
use transition::signing;
use types::{
    ExecutionPayload, ExecutionPayloadEnvelope, FAR_FUTURE, FORKS, Fork, Root, Seq,
    SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

/// Fulu, and Gloas from epoch 1 on.
fn spec() -> Spec {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = match fork {
            Fork::Gloas => 1,
            fork if fork < Fork::Gloas => 0,
            _ => FAR_FUTURE,
        };
    }
    spec
}

/// The payload of a block, and whether the next block builds on it.
struct Payload {
    signed: SignedExecutionPayloadEnvelope,
    is_built_on: bool,
}

/// A chain of signed blocks after the genesis, with payloads from Gloas on. No block builds on
/// every fifth payload. Every sixth is by a builder whose key the state doesn't have, so that
/// nobody can check its signature.
fn chain(node: &Node) -> (Vec<Made>, HashMap<Root, Payload>) {
    let genesis_root = node.store.genesis_validators_root;
    let mut parent = node.anchor.root;
    let mut parent_hash = [0xee; 32];
    let mut made = Vec::new();
    let mut payloads = HashMap::new();
    for slot in 1..=ANCHOR {
        if slot % 7 == 3 {
            continue;
        }
        let s = node.spec_at(slot);
        let proposer = slot % 64;
        let sign = |object: &dyn Fn(&Root) -> Root, purpose, by: u64| {
            let domain = signing::domain(&s, purpose, s.version_of(s.fork), genesis_root);
            key(by).sign(&object(&domain)).to_bytes()
        };
        let mut signed = SignedBeaconBlock::zero(&s);
        let block = &mut signed.message;
        block.slot = slot;
        block.proposer_index = proposer;
        block.parent_root = parent;
        block.state_root = [slot as u8; 32];
        let mut envelope = ExecutionPayloadEnvelope::zero(&s);
        if s.has(Fork::Gloas) {
            let mut payload = ExecutionPayload::zero(&s);
            payload.slot_number = slot;
            payload.parent_hash = parent_hash;
            payload.gas_limit = 30_000_000;
            payload.prev_randao = [slot as u8; 32];
            payload.transactions = Seq::new(vec![Seq::new(vec![slot as u8; 100])]);
            payload.block_hash = block_hash(&s, &payload, &parent, &envelope.execution_requests);
            let bid = &mut block.body.signed_execution_payload_bid.message;
            bid.builder_index = if slot % 6 == 1 { 3 } else { SELF_BUILD };
            bid.slot = slot;
            bid.gas_limit = payload.gas_limit;
            bid.prev_randao = payload.prev_randao;
            bid.parent_block_hash = parent_hash;
            bid.block_hash = payload.block_hash;
            bid.execution_requests_root = envelope.execution_requests.root(&s);
            envelope.builder_index = bid.builder_index;
            envelope.payload = payload;
            envelope.parent_beacon_block_root = parent;
        }
        signed.signature = sign(
            &|domain| signing::signing_root(&s, &signed.message, domain),
            DOMAIN_BEACON_PROPOSER,
            proposer,
        );
        let root = signed.message.root(&s);
        if s.has(Fork::Gloas) {
            envelope.beacon_block_root = root;
            let by = if envelope.builder_index == SELF_BUILD {
                proposer
            } else {
                1000
            };
            let signature = sign(
                &|domain| signing::signing_root(&s, &envelope, domain),
                DOMAIN_BEACON_BUILDER,
                by,
            );
            let is_built_on = slot % 5 != 0 && slot != ANCHOR;
            if is_built_on {
                parent_hash = envelope.payload.block_hash;
            }
            let signed = SignedExecutionPayloadEnvelope {
                message: envelope,
                signature,
                pq_signature: Seq::new(Vec::new()),
            };
            payloads.insert(
                root,
                Payload {
                    signed,
                    is_built_on,
                },
            );
        }
        made.push(Made {
            signed,
            root,
            blobs: Vec::new(),
        });
        parent = root;
    }
    (made, payloads)
}

/// The client has all blocks, and those payloads that others build on.
fn check(client: &Node, made: &[Made], payloads: &HashMap<Root, Payload>) {
    let mut count = 0;
    for one in made {
        let slot = one.signed.message.slot;
        let s = client.spec_at(slot);
        let ssz = client.database.block(&one.root).unwrap();
        assert_eq!(ssz, Some(encode(&s, &one.signed)), "slot {slot}");
        let Some(payload) = payloads.get(&one.root) else {
            continue;
        };
        let is_here = client.database.index().has_envelope(&one.root);
        assert_eq!(is_here, payload.is_built_on, "slot {slot}");
        if is_here {
            let ssz = client.database.envelope(&one.root).unwrap();
            assert_eq!(ssz, Some(encode(&s, &payload.signed)), "slot {slot}");
            count += 1;
        }
    }
    assert!(count > 30, "{count}");
}

#[test]
fn payloads_of_older_blocks_come_from_others() {
    let spec = spec();
    let state = genesis(&spec);
    for way in [Way::Honest, Way::BadPayload, Way::OtherPayload] {
        for is_beside in [false, true] {
            with_nodes_from(&spec, &state, "payloads", 3, |nodes| {
                let (made, payloads) = chain(&nodes[0]);
                for server in nodes[1..].iter_mut() {
                    for one in &made {
                        let slot = one.signed.message.slot;
                        let s = server.spec_at(slot);
                        let block = Record::block(one.root, encode(&s, &one.signed)).unwrap();
                        let mut records = vec![block];
                        if let Some(payload) = payloads.get(&one.root) {
                            let ssz = encode(&s, &payload.signed);
                            records.push(Record::envelope(slot, one.root, ssz));
                        }
                        server.database.save(&records).unwrap();
                    }
                    // So that it knows which block comes after a range's last payload.
                    server.anchor = Place {
                        slot: ANCHOR,
                        root: made.last().unwrap().root,
                    };
                }
                start_at_anchor(&mut nodes[0], &made);
                let mut backfill = Backfiller::new(&nodes[0], Vec::new(), 0);
                let writer = backfill.take_writer().unwrap();
                let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
                for peer in 1..=2 {
                    backfill.update(peer, status(), Vec::new());
                }
                let mut blames = HashMap::new();
                let ways = [way, Way::Honest];
                let mut thread = None;
                if is_beside {
                    backfill.set_proving(Some(proving));
                    // As long as nobody checks the payloads, the node doesn't have them.
                    run(nodes, &ways, &mut backfill, Some(&writer), 30, &mut blames);
                    assert_ne!(backfill.earliest(&nodes[0]), 0);
                    let index = nodes[0].database.index();
                    assert!(!payloads.keys().any(|root| index.has_envelope(root)));
                    thread = Some(std::thread::spawn(move || prover.run()));
                }
                run(
                    nodes,
                    &ways,
                    &mut backfill,
                    Some(&writer),
                    10_000,
                    &mut blames,
                );
                assert_eq!(backfill.earliest(&nodes[0]), 0);
                check(&nodes[0], &made, &payloads);
                let has_lied = blames.get(&1).is_some_and(|count| *count > 0);
                assert_eq!(has_lied, way != Way::Honest);
                assert!(!blames.contains_key(&2));
                drop(backfill);
                if let Some(thread) = thread {
                    thread.join().unwrap();
                }
            });
        }
    }
}
