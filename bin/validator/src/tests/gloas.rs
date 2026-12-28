// The whole program against a node that is made up here, while the network goes from Fulu to
// Gloas. Some of the node's answers are wrong.

use super::folder;
use super::hostile::{
    AGE, OURS, SLOT, SLOTS_PER_EPOCH, THEIRS, bytes, new_block, query, serve_heads, write_keystore,
};
use crate::running::{Settings, Signer, run};
use bls::SecretKey;
use json::{Json, to_hex};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use types::builder::BlindedBeaconBlock;
use types::{
    BeaconBlock, ExecutionPayloadEnvelope, Fork, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    Spec, Ssz, encode,
};
use validator_core::bodies;
use validator_core::per_key::Defaults;
use validator_core::signing::Chain;

/// The first epoch of Gloas is the one after that in which the program starts.
const FORK: u64 = AGE / SLOTS_PER_EPOCH + 1;
const FIRST: u64 = FORK * SLOTS_PER_EPOCH;
const PROOFS: [u8; 48] = [4; 48];
const BLOB: [u8; 200] = [5; 200];

/// Something that the program has sent.
struct Sent {
    path: String,
    head: String,
    body: Vec<u8>,
    status: u16,
    /// In milliseconds since the genesis.
    time: u64,
}

/// The builder whose bid the block of the last slot of an epoch takes.
const BUILDER: &str = "http://builder.test:18550";

/// The slot of a request for a block.
fn slot_of(path: &str) -> u64 {
    path.split(['/', '?']).nth(5).unwrap().parse().unwrap()
}

/// Whether the answer to a request for a block takes a builder's bid: in the last slot of an
/// epoch, and in the third one, where the bid is wrong. Never if no builder may bid.
fn takes_bid(path: &str, body: &[u8]) -> bool {
    [2, 7].contains(&(slot_of(path) % SLOTS_PER_EPOCH)) && body != bodies::NO_BUILDERS
}

/// Whether the node has a block with a builder's payload before Gloas, which is wrong: in the
/// seventh slot of an epoch, if builders count.
fn is_blinded(path: &str) -> bool {
    path.starts_with("/eth/v3/validator/blocks/")
        && slot_of(path) % SLOTS_PER_EPOCH == 6
        && query(path, "builder_boost_factor") != "0"
}

/// The answer names the builder that the node asked.
fn block_heads(path: &str, body: &[u8]) -> String {
    if path.starts_with("/eth/v4/validator/blocks/") && takes_bid(path, body) {
        return format!("Eth-Execution-Payload-Included: false\r\nEth-Builder-Url: {BUILDER}\r\n");
    }
    if is_blinded(path) {
        return "Eth-Execution-Payload-Blinded: true\r\n".to_string();
    }
    String::new()
}

/// A block, its payload, a proof and a blob. Some are wrong. With a builder's bid, the block
/// alone.
fn late_block(path: &str, body: &[u8]) -> Vec<u8> {
    let slot = slot_of(path);
    let s = Spec::minimal(Fork::Gloas);
    let mut envelope = ExecutionPayloadEnvelope::zero(&s);
    envelope.payload.slot_number = slot;
    envelope.payload.fee_recipient = OURS;
    envelope.payload.block_hash = [6; 32];
    envelope.builder_index = u64::MAX;
    let mut block = BeaconBlock::zero(&s);
    block.slot = slot;
    block.proposer_index = 9;
    block.body.randao_reveal = bytes(&query(path, "randao_reveal"));
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.builder_index = u64::MAX;
    bid.block_hash = [6; 32];
    bid.execution_requests_root = envelope.execution_requests.root(&s);
    if slot % SLOTS_PER_EPOCH == 1 {
        envelope.payload.fee_recipient = THEIRS;
    }
    if takes_bid(path, body) {
        bid.builder_index = 3;
        // In the third slot, the builder pays somebody else.
        bid.fee_recipient = if slot % SLOTS_PER_EPOCH == 7 {
            OURS
        } else {
            THEIRS
        };
        bid.slot = slot;
        return encode(&s, &block);
    }
    envelope.beacon_block_root = block.root(&s);
    if slot % SLOTS_PER_EPOCH == 3 {
        envelope.beacon_block_root = [1; 32];
    }
    let mut out = Vec::new();
    let parts = [
        encode(&s, &block),
        encode(&s, &envelope),
        PROOFS.to_vec(),
        BLOB.to_vec(),
    ];
    let mut place = 16;
    for part in &parts {
        out.extend_from_slice(&(place as u32).to_le_bytes());
        place += part.len();
    }
    out.extend(parts.concat());
    out
}

/// What the node has seen of a payload.
fn seen(slot: u64) -> (u16, String) {
    let (about, is_present) = match slot % SLOTS_PER_EPOCH {
        // There is no block.
        4 => return (204, String::new()),
        5 => (slot + 1, true),
        6 => (slot, false),
        _ => (slot, true),
    };
    let root = to_hex(&[8; 32]);
    let text = format!(
        r#"{{"version":"gloas","data":{{"beacon_block_root":"{root}","slot":"{about}",
        "payload_present":{is_present},"blob_data_available":{is_present}}}}}"#
    );
    (200, text)
}

/// Votes with an index, which only votes in Gloas may have.
fn vote(slot: u64) -> String {
    let epoch = slot / SLOTS_PER_EPOCH;
    let root = to_hex(&[2; 32]);
    format!(
        r#"{{"data":{{"slot":"{slot}","index":"1","beacon_block_root":"{root}",
        "source":{{"epoch":"{}","root":"{root}"}},
        "target":{{"epoch":"{epoch}","root":"{root}"}}}}}}"#,
        epoch - 1
    )
}

/// The same validator in each slot of an epoch.
fn duties(path: &str, pubkey: &str, more: &str) -> String {
    let first = path.rsplit('/').next().unwrap().parse::<u64>().unwrap() * SLOTS_PER_EPOCH;
    let duties: Vec<String> = (first..first + SLOTS_PER_EPOCH)
        .map(|slot| {
            format!(r#"{{"pubkey":"{pubkey}","validator_index":"9",{more}"slot":"{slot}"}}"#)
        })
        .collect();
    format!(
        r#"{{"dependent_root":"{}","execution_optimistic":false,"data":[{}]}}"#,
        to_hex(&[9; 32]),
        duties.join(",")
    )
}

#[test]
fn a_validator_goes_into_gloas() {
    let base = folder("gloas");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let pubkey = write_keystore(&keys, &passwords);
    let now = || UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    let genesis = (now() - AGE * SLOT) / 1000;
    let sent: Arc<Mutex<Vec<Sent>>> = Arc::default();
    let record = sent.clone();
    let node = serve_heads(
        Arc::new(move |path, body, head| {
            let time = now() - genesis * 1000;
            let text = if path == "/eth/v1/beacon/genesis" {
                format!(
                    r#"{{"data":{{"genesis_time":"{genesis}","genesis_validators_root":"{}","genesis_fork_version":"0x00000001"}}}}"#,
                    to_hex(&[7; 32])
                )
            } else if path == "/eth/v1/config/spec" {
                format!(
                    r#"{{"data":{{"PRESET_BASE":"minimal","SLOT_DURATION_MS":"{SLOT}","ALTAIR_FORK_EPOCH":"0",
                "BELLATRIX_FORK_EPOCH":"0","CAPELLA_FORK_EPOCH":"0","DENEB_FORK_EPOCH":"0",
                "ELECTRA_FORK_EPOCH":"0","FULU_FORK_EPOCH":"0","GLOAS_FORK_EPOCH":"{FORK}"}}}}"#
                )
            } else if path == "/eth/v1/node/syncing" {
                r#"{"data":{"head_slot":"1","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#
                .to_string()
            } else if path.ends_with("/head/validators") {
                format!(
                    r#"{{"data":[{{"index":"9","status":"active_ongoing","validator":{{"pubkey":"{pubkey}"}}}}]}}"#
                )
            } else if path.starts_with("/eth/v1/validator/duties/attester/") {
                let more = r#""committee_index":"0","committee_length":"1000","committees_at_slot":"1","validator_committee_index":"3","#;
                duties(path, &pubkey, more)
            } else if path.starts_with("/eth/v1/validator/duties/proposer/")
                || path.starts_with("/eth/v2/validator/duties/proposer/")
            {
                duties(path, &pubkey, "")
            } else if path.starts_with("/eth/v1/validator/duties/ptc/") {
                if time / SLOT < FIRST {
                    return (500, b"asked too early".to_vec());
                }
                duties(path, &pubkey, "")
            } else if path.starts_with("/eth/v1/validator/duties/sync/") {
                r#"{"execution_optimistic":false,"data":[]}"#.to_string()
            } else if path.starts_with("/eth/v1/validator/attestation_data") {
                vote(query(path, "slot").parse().unwrap())
            } else if path.starts_with("/eth/v1/validator/payload_attestation_data") {
                let (status, text) = seen(query(path, "slot").parse().unwrap());
                return (status, text.into_bytes());
            } else if is_blinded(path) {
                // It has another reveal.
                let s = Spec::minimal(Fork::Fulu);
                let mut block = BlindedBeaconBlock::zero(&s);
                block.slot = slot_of(path);
                block.proposer_index = 9;
                return (200, encode(&s, &block));
            } else if path.starts_with("/eth/v3/validator/blocks/") {
                return (200, new_block(path));
            } else if path.starts_with("/eth/v4/validator/blocks/") {
                assert!(head.starts_with("POST") && head.contains("Eth-Consensus-Version: gloas"));
                // Builders may bid, and count as much as the node's own payload. Only after a
                // wrong block, one is asked for without them.
                let is_again = body == bodies::NO_BUILDERS;
                let is_wrong = (1..4).contains(&(slot_of(path) % SLOTS_PER_EPOCH));
                assert!(body == bodies::builders(100) || is_again && is_wrong);
                assert!(query(path, "include_payload").starts_with("true"));
                return (200, late_block(path, body));
            } else if path.starts_with("/eth/v1/events") {
                // It has the payload of this slot, and says nothing more, so it's asked again.
                assert!(path.ends_with("topics=head,execution_payload_available"));
                format!(
                    "event: execution_payload_available\ndata: {{\"slot\":\"{}\",\"block_root\":\"{}\"}}\n\n",
                    time / SLOT,
                    to_hex(&[8; 32])
                )
            } else {
                let mut record = record.lock().unwrap();
                // The first time, the node doesn't know the payload's block yet.
                let is_new = !record.iter().any(|sent| sent.body == body);
                let is_early = path == "/eth/v1/beacon/execution_payload_envelopes" && is_new;
                let status = if is_early { 500 } else { 200 };
                record.push(Sent {
                    path: path.to_string(),
                    head: head.to_string(),
                    body: body.to_vec(),
                    status,
                    time,
                });
                return (status, Vec::new());
            };
            (200, text.into_bytes())
        }),
        block_heads,
    );

    let data = format!("{base}/data");
    std::thread::spawn(move || {
        let ended = run(&Settings {
            nodes: &format!("http://127.0.0.1:{node}"),
            folder: &data,
            keystores: &keys,
            passwords: &passwords,
            defaults: Defaults {
                fee_recipient: OURS,
                gas_limit: 36_000_000,
                graffiti: [6; 32],
            },
            signer: Signer {
                url: None,
                keys: None,
                timeout_ms: 5000,
            },
            manager: None,
            builders: Some(crate::board::Builders {
                boost_factor: 100,
                min_bid: 0,
                definitions: Default::default(),
            }),
            spec: None,
            looks_out: false,
            may_be_new: true,
            threads: 1,
            tls: Default::default(),
            distributed: false,
        });
        eprintln!("it has ended: {ended:?}");
    });
    // An epoch before the fork at most, and two after it.
    std::thread::sleep(Duration::from_millis(3 * SLOTS_PER_EPOCH * SLOT));

    let sent = sent.lock().unwrap();
    let mut spec = Spec::minimal(Fork::Fulu);
    spec.epochs[Fork::Gloas.index()] = FORK;
    let chain = Chain {
        spec,
        genesis_validators_root: [7; 32],
    };
    let mut secret = [0; 32];
    secret[31] = 77;
    let key = SecretKey::from_bytes(&secret).unwrap();
    let s = Spec::minimal(Fork::Gloas);
    let to = |path: &'static str| sent.iter().filter(move |sent| sent.path == path);

    // Before Gloas the validator registers with builders. From the epoch before it on, it
    // tells builders what it wants for its next blocks, once for each block.
    assert!(to("/eth/v1/validator/register_validator").count() >= 1);
    let mut preferred = Vec::new();
    for one in to("/eth/v1/validator/proposer_preferences") {
        assert!(one.head.contains("Eth-Consensus-Version: gloas"));
        for item in json::parse(&one.body).unwrap().items() {
            let message = item.get("message").unwrap();
            let text = |name: &str| message.get(name).and_then(Json::text).unwrap().to_string();
            let slot: u64 = text("proposal_slot").parse().unwrap();
            assert!(slot >= FIRST && slot > one.time / SLOT, "{slot}");
            assert_eq!(text("fee_recipient"), to_hex(&OURS));
            assert_eq!(text("target_gas_limit"), "36000000");
            assert_eq!(text("dependent_root"), to_hex(&[9; 32]));
            let wanted = types::network::ProposerPreferences {
                dependent_root: [9; 32],
                proposal_slot: slot,
                validator_index: 9,
                fee_recipient: OURS,
                target_gas_limit: 36_000_000,
            };
            let expected = key.sign(chain.preferences(&wanted).signing_root());
            let signature = item.get("signature").and_then(Json::text).unwrap();
            assert_eq!(signature, to_hex(&expected.to_bytes()));
            assert!(!preferred.contains(&slot));
            preferred.push(slot);
        }
    }
    assert!(
        preferred.len() >= 2 * SLOTS_PER_EPOCH as usize,
        "{preferred:?}"
    );

    // Only votes in Gloas can have the index, and there is one for each epoch.
    let mut votes = Vec::new();
    for one in to("/eth/v2/beacon/pool/attestations") {
        let list = json::parse(&one.body).unwrap();
        let data = list.items()[0].get("data").unwrap();
        assert_eq!(data.get("index").and_then(Json::text), Some("1"));
        votes.push(one.time / SLOT / SLOTS_PER_EPOCH);
    }
    assert!(votes.len() >= 2 && votes[0] == FORK, "{votes:?}");
    assert!(votes.windows(2).all(|two| two[0] < two[1]), "{votes:?}");

    // Blocks go alone, and only if they are right. One with a builder's bid names the builder
    // that the node asked, which publishes the payload. If the bid was wrong, the slot has a
    // block with the node's own payload.
    let mut roots = Vec::new();
    let (mut bids, mut instead) = (0, 0);
    for one in to("/eth/v2/beacon/blocks") {
        if one.head.contains("Eth-Consensus-Version: fulu") {
            continue;
        }
        let signed = SignedBeaconBlock::read(&s, &one.body).unwrap();
        let slot = signed.message.slot;
        assert!(slot >= FIRST && ![1, 3].contains(&(slot % SLOTS_PER_EPOCH)));
        assert_eq!(slot, one.time / SLOT);
        instead += u64::from(slot % SLOTS_PER_EPOCH == 2);
        let named = one
            .head
            .contains(&format!("Eth-Builder-Url: {BUILDER}\r\n"));
        assert_eq!(named, slot % SLOTS_PER_EPOCH == 7, "{}", one.head);
        if named {
            bids += 1;
        } else {
            roots.push(signed.message.root(&s));
        }
    }
    assert!(roots.len() >= 6 && bids >= 1, "{} blocks", roots.len());
    assert!(instead >= 1, "a wrong bid has cost the slot");
    // The same before Gloas, if a block with a builder's payload was wrong.
    let is_saved = to("/eth/v2/beacon/blocks").any(|one| one.time / SLOT == FIRST - 2);
    assert!(is_saved, "a wrong blinded block has cost the slot");
    assert!(to("/eth/v2/beacon/blinded_blocks").next().is_none());
    // Each of their payloads follows with its blobs, again and again until the node takes it.
    let place = |bytes: &[u8], i: usize| {
        u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()) as usize
    };
    let mut taken = Vec::new();
    for one in to("/eth/v1/beacon/execution_payload_envelopes") {
        assert!(one.head.contains("Eth-Blob-Data-Included: true"));
        let (proofs, blobs) = (place(&one.body, 1), place(&one.body, 2));
        let signed = SignedExecutionPayloadEnvelope::read(&s, &one.body[12..proofs]).unwrap();
        assert!(one.body[proofs..blobs] == PROOFS && one.body[blobs..] == BLOB);
        let message = chain.payload(&signed.message);
        assert!(signed.signature == key.sign(message.signing_root()).to_bytes());
        if one.status == 200 {
            taken.push(signed.message.beacon_block_root);
        }
    }
    // The newest one may still be on its way.
    assert!(taken == roots || taken == roots[..roots.len() - 1]);

    // In each slot one message about its payload, or none if there is nothing to say.
    let mut slots = Vec::new();
    let mut early = 0;
    for one in to("/eth/v1/beacon/pool/payload_attestations") {
        let list = json::parse(&one.body).unwrap();
        let message = &list.items()[0];
        let data = message.get("data").unwrap();
        let slot: u64 = data
            .get("slot")
            .and_then(Json::text)
            .unwrap()
            .parse()
            .unwrap();
        let is_present = matches!(data.get("payload_present"), Some(Json::Bool(true)));
        assert_eq!(slot, one.time / SLOT);
        assert_eq!(is_present, slot % SLOTS_PER_EPOCH != 6);
        let signed = types::PayloadAttestationData {
            beacon_block_root: [8; 32],
            slot,
            payload_present: is_present,
            blob_data_available: is_present,
        };
        let expected = key.sign(chain.payload_vote(&signed).signing_root());
        let signature = message.get("signature").and_then(Json::text).unwrap();
        assert_eq!(signature, to_hex(&expected.to_bytes()));
        if one.time % SLOT < SLOT * 3 / 4 {
            assert!(is_present);
            early += 1;
        }
        slots.push(slot);
    }
    println!("payload votes in {slots:?}, {early} of them early");
    assert!(slots.len() >= 8 && slots[0] >= FIRST);
    assert!(early >= 1 && early < slots.len());
    for (i, slot) in slots.iter().enumerate() {
        assert!(![4, 5].contains(&(slot % SLOTS_PER_EPOCH)));
        assert!(!slots[..i].contains(slot));
    }
}
