// The whole program with keys in remote signers that are made up here: one key is signed well,
// one slowly, one with another key, and the signer of one isn't there at all. A local key must
// never wait for them, nothing wrong may be published, and slashing protection must hold for
// remote keys before the signer is even asked.

use super::folder;
use super::hostile::{
    AGE, OURS, SLOT, SLOTS_PER_EPOCH, bytes, query, serve, vote_data, write_keystore,
};
use crate::running::{Settings, Signer, run};
use bls::{PublicKey, SecretKey, verify};
use json::to_hex;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use types::{AttestationData, BeaconBlock, Checkpoint, Fork, Spec, Ssz, encode};
use validator_core::answers::read_spec;
use validator_core::per_key::Defaults;
use validator_core::signing::Chain;

/// The validators: one with a local key, three in the signer, and one in a signer that is away.
const LOCAL: u64 = 1;
const GOOD: u64 = 2;
const SLOW: u64 = 3;
const WRONG: u64 = 4;
const AWAY: u64 = 5;

/// How long the slow key takes, longer than the program waits.
const SLOW_MS: u64 = 3000;
const TIMEOUT_MS: u64 = 1000;

fn now() -> u64 {
    UNIX_EPOCH.elapsed().unwrap().as_millis() as u64
}

fn secret(index: u64) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[30] = 200;
    bytes[31] = index as u8;
    SecretKey::from_bytes(&bytes).unwrap()
}

fn pubkey(index: u64) -> [u8; 48] {
    secret(index).public_key().to_bytes()
}

/// Who makes the block of a slot.
fn proposer(slot: u64) -> u64 {
    match slot % SLOTS_PER_EPOCH {
        2 => GOOD,
        3 => SLOW,
        4 => WRONG,
        5 => AWAY,
        6 => LOCAL,
        _ => 0,
    }
}

fn settings(genesis: u64, path: &str) -> Option<String> {
    match path {
        "/eth/v1/beacon/genesis" => Some(format!(
            r#"{{"data":{{"genesis_time":"{genesis}","genesis_validators_root":"{}","genesis_fork_version":"0x00000001"}}}}"#,
            to_hex(&[7; 32])
        )),
        "/eth/v1/config/spec" => Some(format!(
            r#"{{"data":{{"PRESET_BASE":"minimal","SLOT_DURATION_MS":"{SLOT}","ALTAIR_FORK_EPOCH":"0",
            "BELLATRIX_FORK_EPOCH":"0","CAPELLA_FORK_EPOCH":"0","DENEB_FORK_EPOCH":"0",
            "ELECTRA_FORK_EPOCH":"0","FULU_FORK_EPOCH":"0"}}}}"#
        )),
        "/eth/v1/node/syncing" => Some(
            r#"{"data":{"head_slot":"1","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#
                .to_string(),
        ),
        _ => None,
    }
}

/// A block of a slot by its proposer, as the node hands it over.
fn new_block(path: &str) -> Vec<u8> {
    let slot: u64 = path.split(['/', '?']).nth(5).unwrap().parse().unwrap();
    let s = Spec::minimal(Fork::Fulu);
    let mut block = BeaconBlock::zero(&s);
    block.slot = slot;
    block.proposer_index = proposer(slot);
    block.body.randao_reveal = bytes(&query(path, "randao_reveal"));
    block.body.graffiti = bytes(&query(path, "graffiti"));
    block.body.execution_payload.fee_recipient = OURS;
    let block = encode(&s, &block);
    let end = 12 + block.len() as u32;
    let mut out = Vec::new();
    for place in [12, end, end] {
        out.extend_from_slice(&place.to_le_bytes());
    }
    out.extend_from_slice(&block);
    out
}

/// What a signer was asked: the key and the request.
type Asked = Arc<Mutex<Vec<([u8; 48], json::Json)>>>;

/// A signer that signs the root that it is sent, each key in its own way.
fn signer(keys: Vec<(u64, &'static str)>, asked: Asked) -> u16 {
    serve(Arc::new(move |path, body, _| {
        let Some(key) = path.strip_prefix("/api/v1/eth2/sign/") else {
            return (404, Vec::new());
        };
        let Some((index, behavior)) = keys
            .iter()
            .find(|(index, _)| to_hex(&pubkey(*index)) == key)
        else {
            return (404, b"{\"message\":\"no such key\"}".to_vec());
        };
        let request = json::parse(body).unwrap();
        // All but a registration with builders is signed for a fork.
        let is_registration = request.get("type").unwrap().text() == Some("VALIDATOR_REGISTRATION");
        assert_eq!(request.get("fork_info").is_none(), is_registration);
        let root: [u8; 32] = bytes(request.get("signingRoot").unwrap().text().unwrap());
        asked.lock().unwrap().push((pubkey(*index), request));
        let signature = match *behavior {
            "slow" => {
                std::thread::sleep(Duration::from_millis(SLOW_MS));
                secret(*index).sign(&root)
            }
            "wrong" => secret(index + 100).sign(&root),
            _ => secret(*index).sign(&root),
        };
        let text = format!("{{\"signature\":\"{}\"}}", to_hex(&signature.to_bytes()));
        (200, text.into_bytes())
    }))
}

/// What the program sent to the node: the path, the body, and when.
type Sent = Arc<Mutex<Vec<(String, Vec<u8>, u64)>>>;

/// The key of a validator, in hex.
fn key_of(local: &str, index: u64) -> String {
    if index == LOCAL {
        local.to_string()
    } else {
        to_hex(&pubkey(index))
    }
}

/// A node where all vote in the second slot of each epoch, and `GOOD` once more in the sixth,
/// for another block with the same target.
fn node(genesis: u64, local: String, sent: Sent) -> u16 {
    let all = [LOCAL, GOOD, SLOW, WRONG, AWAY];
    serve(Arc::new(move |path, body, _| {
        if let Some(text) = settings(genesis, path) {
            return (200, text.into_bytes());
        }
        let root = to_hex(&[9; 32]);
        let text = if path.ends_with("/head/validators") {
            let known: Vec<String> = all
                .iter()
                .map(|index| {
                    format!(
                        r#"{{"index":"{index}","status":"active_ongoing","validator":{{"pubkey":"{}"}}}}"#,
                        key_of(&local, *index)
                    )
                })
                .collect();
            format!(r#"{{"data":[{}]}}"#, known.join(","))
        } else if let Some(epoch) = path.strip_prefix("/eth/v1/validator/duties/attester/") {
            let first = epoch.parse::<u64>().unwrap() * SLOTS_PER_EPOCH;
            let mut duties = Vec::new();
            for index in all {
                let mut slots = vec![first + 1];
                if index == GOOD {
                    slots.push(first + 5);
                }
                for slot in slots {
                    duties.push(format!(
                        r#"{{"pubkey":"{}","validator_index":"{index}","committee_index":"0","committee_length":"1000",
                        "committees_at_slot":"1","validator_committee_index":"{index}","slot":"{slot}"}}"#,
                        key_of(&local, index)
                    ));
                }
            }
            format!(
                r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{}]}}"#,
                duties.join(",")
            )
        } else if let Some(epoch) = path.strip_prefix("/eth/v1/validator/duties/proposer/") {
            let first = epoch.parse::<u64>().unwrap() * SLOTS_PER_EPOCH;
            let mut duties = Vec::new();
            for slot in first..first + SLOTS_PER_EPOCH {
                let index = proposer(slot);
                if all.contains(&index) {
                    duties.push(format!(
                        r#"{{"pubkey":"{}","validator_index":"{index}","slot":"{slot}"}}"#,
                        key_of(&local, index)
                    ));
                }
            }
            format!(
                r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{}]}}"#,
                duties.join(",")
            )
        } else if path.starts_with("/eth/v1/validator/duties/sync/") {
            r#"{"execution_optimistic":false,"data":[]}"#.to_string()
        } else if path.starts_with("/eth/v1/validator/attestation_data") {
            let slot: u64 = query(path, "slot").parse().unwrap();
            let epoch = slot / SLOTS_PER_EPOCH;
            vote_data(slot, epoch - 1, epoch, (slot % SLOTS_PER_EPOCH) as u8)
        } else if path.starts_with("/eth/v3/validator/blocks/") {
            return (200, new_block(path));
        } else if path.starts_with("/eth/v1/events") {
            return (404, Vec::new());
        } else {
            sent.lock()
                .unwrap()
                .push((path.to_string(), body.to_vec(), now()));
            String::new()
        };
        (200, text.into_bytes())
    }))
}

#[test]
fn remote_keys_that_are_good_slow_wrong_or_away() {
    let base = folder("remote");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let local = write_keystore(&keys, &passwords);
    let genesis = (now() - AGE * SLOT) / 1000;
    let asked: Asked = Arc::default();
    let signer = signer(
        vec![(GOOD, "good"), (SLOW, "slow"), (WRONG, "wrong")],
        asked.clone(),
    );
    // A port that nobody listens on any more.
    let away = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let sent: Sent = Arc::default();
    let node = node(genesis, local.clone(), sent.clone());

    let data = format!("{base}/data");
    // The key that is away was added by the key manager before.
    std::fs::create_dir_all(&data).unwrap();
    let file = format!(
        r#"[{{"pubkey":"{}","url":"http://127.0.0.1:{away}"}}]"#,
        to_hex(&pubkey(AWAY))
    );
    std::fs::write(format!("{data}/remote-keys.json"), file).unwrap();
    std::thread::spawn(move || {
        let nodes = format!("http://127.0.0.1:{node}");
        let url = format!("http://127.0.0.1:{signer}");
        let ended = run(&Settings {
            nodes: &nodes,
            folder: &data,
            keystores: &keys,
            passwords: &passwords,
            defaults: Defaults {
                fee_recipient: OURS,
                gas_limit: 60_000_000,
                graffiti: [6; 32],
            },
            signer: Signer {
                url: Some(&url),
                keys: Some(vec![pubkey(GOOD), pubkey(SLOW), pubkey(WRONG)]),
                timeout_ms: TIMEOUT_MS,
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
    std::thread::sleep(Duration::from_millis(3 * SLOTS_PER_EPOCH * SLOT));

    let spec = read_spec(settings(genesis, "/eth/v1/config/spec").unwrap().as_bytes()).unwrap();
    let chain = Chain {
        spec,
        genesis_validators_root: [7; 32],
    };
    let start = genesis * 1000;
    let mut voted: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    let mut blocks = Vec::new();
    let mut registered = Vec::new();
    for (path, body, time) in sent.lock().unwrap().iter() {
        if path == "/eth/v2/beacon/pool/attestations" {
            for vote in json::parse(body).unwrap().items() {
                let text = |json: Option<&json::Json>| json.unwrap().text().unwrap().to_string();
                let index: u64 = text(vote.get("attester_index")).parse().unwrap();
                let data = vote.get("data").unwrap();
                let slot: u64 = text(data.get("slot")).parse().unwrap();
                let root: [u8; 32] = bytes(&text(data.get("beacon_block_root")));
                let epoch = slot / SLOTS_PER_EPOCH;
                let data = AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root: root,
                    source: Checkpoint {
                        epoch: epoch - 1,
                        root,
                    },
                    target: Checkpoint { epoch, root },
                };
                // What was published is the key's signature of the vote.
                let key: [u8; 48] = bytes(&key_of(&local, index));
                let signing_root = chain.vote(&key, &data).signing_root;
                let signature: [u8; 96] = bytes(&text(vote.get("signature")));
                let key = PublicKey::from_bytes(&key).unwrap();
                assert!(verify(&key, &signing_root, &signature), "validator {index}");
                let late = time - start - slot * SLOT;
                voted.entry(index).or_default().push((slot, late));
            }
        } else if path == "/eth/v1/validator/register_validator" {
            for one in json::parse(body).unwrap().items() {
                let text = |json: Option<&json::Json>| json.unwrap().text().unwrap().to_string();
                let message = one.get("message").unwrap();
                let key: [u8; 48] = bytes(&text(message.get("pubkey")));
                let registration = types::builder::ValidatorRegistration {
                    fee_recipient: bytes(&text(message.get("fee_recipient"))),
                    gas_limit: text(message.get("gas_limit")).parse().unwrap(),
                    timestamp: text(message.get("timestamp")).parse().unwrap(),
                    pubkey: key,
                };
                let harmless = chain.registration(&registration);
                let signature: [u8; 96] = bytes(&text(one.get("signature")));
                let public = PublicKey::from_bytes(&key).unwrap();
                assert!(verify(&public, harmless.signing_root(), &signature));
                registered.push(to_hex(&key));
            }
        } else if path == "/eth/v2/beacon/blocks" {
            blocks.push(u64::from_le_bytes(body[112..120].try_into().unwrap()));
        }
    }
    println!("votes {voted:?}");
    println!("blocks {blocks:?}");

    // Builders hear of the keys that sign, and of no key whose signature is wrong or missing.
    for index in [LOCAL, GOOD] {
        assert!(registered.contains(&key_of(&local, index)), "{index}");
    }
    for index in [WRONG, AWAY] {
        assert!(!registered.contains(&key_of(&local, index)), "{index}");
    }

    // The local key votes in each epoch, at a third of the slot as if there were no signer.
    let first_votes = &voted[&LOCAL];
    assert!(first_votes.len() >= 2);
    for (slot, late) in first_votes {
        assert_eq!(slot % SLOTS_PER_EPOCH, 1);
        assert!(*late < SLOT / 3 + 150, "the local key waited {late} ms");
    }
    // The good remote key votes in each epoch too, but only once, and it doesn't wait for the
    // slow key of the same signer.
    let good = &voted[&GOOD];
    assert!(good.len() >= 2);
    for (_, late) in good {
        assert!(*late < SLOT / 3 + 150, "the good key waited {late} ms");
    }
    // One in each epoch: the second duty, for another block, is refused. If the program began
    // after the first duty of an epoch, the second is its only vote there.
    let mut epochs: Vec<u64> = good
        .iter()
        .map(|(slot, _)| slot / SLOTS_PER_EPOCH)
        .collect();
    epochs.dedup();
    assert_eq!(epochs.len(), good.len(), "{good:?}");
    for index in [SLOW, WRONG, AWAY] {
        assert!(!voted.contains_key(&index), "validator {index} voted");
    }
    // Slashing protection said no before the signer was asked: it saw one vote for each target.
    let asked = asked.lock().unwrap();
    let mut targets = Vec::new();
    for (key, request) in asked.iter() {
        if *key == pubkey(GOOD) && request.get("type").unwrap().text() == Some("ATTESTATION") {
            let target = request.get("attestation").unwrap().get("target").unwrap();
            targets.push(target.get("epoch").unwrap().text().unwrap().to_string());
        }
    }
    let mut once = targets.clone();
    once.dedup();
    assert!(targets.len() >= 2);
    assert_eq!(once, targets);
    // Blocks of the local key and the good one, and no others.
    assert!(
        blocks.iter().any(|slot| proposer(*slot) == GOOD),
        "{blocks:?}"
    );
    assert!(
        blocks.iter().any(|slot| proposer(*slot) == LOCAL),
        "{blocks:?}"
    );
    for slot in &blocks {
        assert!([GOOD, LOCAL].contains(&proposer(*slot)), "slot {slot}");
    }
    // The block of the good key was asked for as a block, with its header.
    let has_block = asked.iter().any(|(_, request)| {
        request.get("type").unwrap().text() == Some("BLOCK_V2")
            && request
                .get("beacon_block")
                .unwrap()
                .get("block_header")
                .is_some()
    });
    assert!(has_block);
}
