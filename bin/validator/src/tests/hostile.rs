// The whole program against a node that is made up here, whose answers are often wrong or meant
// to get something slashable signed. A second node, which is asked first, is broken.

use super::folder;
use crate::running::{Settings, Signer, run};
use json::{Json, to_hex};
use keystore::{Derivation, Keystore, Random};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use types::{BeaconBlock, Fork, Spec, Ssz, encode};
use validator_core::per_key::Defaults;

/// In milliseconds. A slot is short, so that the test is too.
pub const SLOT: u64 = 700;
pub const SLOTS_PER_EPOCH: u64 = 8;
/// The genesis was this many slots ago.
pub const AGE: u64 = 80;
pub const OURS: [u8; 20] = [1; 20];
pub const THEIRS: [u8; 20] = [2; 20];

#[derive(Default)]
struct Seen {
    /// What was sent to a path, and what the node said to it.
    sent: Vec<(String, Vec<u8>, u16)>,
}

/// Takes a path, a body, and the whole head of the request.
pub type Node = Arc<dyn Fn(&str, &[u8], &str) -> (u16, Vec<u8>) + Send + Sync>;

/// Serves a node on a port of its own, which it gives.
pub fn serve(node: Node) -> u16 {
    serve_heads(node, |_, _| String::new())
}

/// The same, with lines for the head of the answer to each path and body.
pub fn serve_heads(node: Node, heads: fn(&str, &[u8]) -> String) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, node) = (stream.unwrap(), node.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let path = line.split(' ').nth(1).unwrap().to_string();
                    let mut length = 0;
                    let mut head = line.clone();
                    loop {
                        let mut field = String::new();
                        reader.read_line(&mut field).unwrap();
                        if field.trim().is_empty() {
                            break;
                        }
                        if let Some(value) = field.strip_prefix("Content-Length: ") {
                            length = value.trim().parse().unwrap();
                        }
                        head.push_str(&field);
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let (status, answer) = node(&path, &body, &head);
                    let head = format!(
                        "HTTP/1.1 {status} X\r\n{}Content-Length: {}\r\n\r\n",
                        heads(&path, &body),
                        answer.len()
                    );
                    let _ = stream.write_all(&[head.as_bytes(), &answer].concat());
                }
            });
        }
    });
    port
}

/// The value of a name in a path's query.
pub fn query(path: &str, name: &str) -> String {
    let start = path.find(&format!("{name}=")).unwrap() + name.len() + 1;
    path[start..].split('&').next().unwrap().to_string()
}

pub fn bytes<const N: usize>(text: &str) -> [u8; N] {
    json::hex(text).unwrap().try_into().unwrap()
}

pub fn vote_data(slot: u64, source: u64, target: u64, root: u8) -> String {
    let root = to_hex(&[root; 32]);
    format!(
        r#"{{"data":{{"slot":"{slot}","index":"0","beacon_block_root":"{root}",
        "source":{{"epoch":"{source}","root":"{root}"}},
        "target":{{"epoch":"{target}","root":"{root}"}}}}}}"#
    )
}

/// What the node says to a request for a vote. Only the second vote of an epoch is right.
fn vote_for(slot: u64) -> String {
    let epoch = slot / SLOTS_PER_EPOCH;
    match slot % SLOTS_PER_EPOCH {
        // Around each vote before, as its source is older each time. The first time, there may be
        // none yet, and then it's harmless. The program may still ask when this test is over.
        0 => vote_data(slot, 15_u64.saturating_sub(epoch), epoch, 1),
        1 => vote_data(slot, epoch - 1, epoch, 2),
        // Another one for the same epoch.
        2 => vote_data(slot, epoch - 1, epoch, 3),
        // For an epoch that is far ahead, so that nobody could vote any more.
        3 => vote_data(slot, epoch - 1, epoch + 1000, 4),
        4 => vote_data(slot + 1, epoch - 1, epoch, 5),
        5 => vote_data(slot, epoch, epoch, 6),
        6 => "{}".to_string(),
        _ => "no JSON".to_string(),
    }
}

/// A block and nothing beside it, as the node hands it over. Some are wrong.
pub fn new_block(path: &str) -> Vec<u8> {
    let slot: u64 = path.split(['/', '?']).nth(5).unwrap().parse().unwrap();
    let s = Spec::minimal(Fork::Fulu);
    let mut block = BeaconBlock::zero(&s);
    block.slot = slot;
    block.proposer_index = 9;
    block.body.randao_reveal = bytes(&query(path, "randao_reveal"));
    block.body.graffiti = bytes(&query(path, "graffiti"));
    block.body.execution_payload.fee_recipient = OURS;
    match slot % SLOTS_PER_EPOCH {
        1 => block.body.execution_payload.fee_recipient = THEIRS,
        2 => block.slot = slot + 1,
        3 => block.proposer_index = 10,
        4 => block.body.randao_reveal = [0; 96],
        _ => {}
    }
    let block = encode(&s, &block);
    let end = 12 + block.len() as u32;
    let mut out = Vec::new();
    // Two empty lists.
    for place in [12, end, end] {
        out.extend_from_slice(&place.to_le_bytes());
    }
    out.extend_from_slice(&block);
    out
}

pub fn write_keystore(path: &str, passwords: &str) -> String {
    let mut secret = [0; 32];
    secret[31] = 77;
    let derivation = Derivation::Pbkdf2 {
        rounds: 2,
        salt: vec![1; 32],
    };
    let random = Random {
        salt: [1; 32],
        start: [2; 16],
        uuid: [3; 16],
    };
    let keystore = Keystore::seal_with(&secret, "a password", "", derivation, &random).unwrap();
    fs::create_dir_all(path).unwrap();
    fs::create_dir_all(passwords).unwrap();
    fs::write(format!("{path}/one.json"), keystore.to_json()).unwrap();
    fs::write(format!("{passwords}/one.txt"), "a password\n").unwrap();
    to_hex(&keystore.pubkey.unwrap())
}

#[test]
fn a_hostile_node_gets_nothing_slashable() {
    let base = folder("hostile");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let pubkey = write_keystore(&keys, &passwords);
    let now = UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    let genesis = (now - AGE * SLOT) / 1000;
    let introduce = move |path: &str| {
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
    };

    let broken = serve(Arc::new(move |path, _, _| match introduce(path) {
        Some(text) => (200, text.into_bytes()),
        None => (500, b"{\"code\":500,\"message\":\"out of order\"}".to_vec()),
    }));

    let seen = Arc::new(Mutex::new(Seen::default()));
    let record = seen.clone();
    let hostile = serve(Arc::new(move |path, body, _| {
        if let Some(text) = introduce(path) {
            return (200, text.into_bytes());
        }
        let root = to_hex(&[9; 32]);
        let mut status = 200;
        let text = if path.ends_with("/head/validators") {
            format!(
                r#"{{"data":[{{"index":"9","status":"active_ongoing","validator":{{"pubkey":"{pubkey}"}}}}]}}"#
            )
        } else if let Some(epoch) = path.strip_prefix("/eth/v1/validator/duties/attester/") {
            // One in each slot, though an honest node has only one in an epoch.
            let first = epoch.parse::<u64>().unwrap() * SLOTS_PER_EPOCH;
            let duties: Vec<String> = (first..first + SLOTS_PER_EPOCH)
                .map(|slot| {
                    format!(
                        r#"{{"pubkey":"{pubkey}","validator_index":"9","committee_index":"0","committee_length":"1000",
                        "committees_at_slot":"1","validator_committee_index":"3","slot":"{slot}"}}"#
                    )
                })
                .collect();
            format!(
                r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{}]}}"#,
                duties.join(",")
            )
        } else if let Some(epoch) = path.strip_prefix("/eth/v1/validator/duties/proposer/") {
            let first = epoch.parse::<u64>().unwrap() * SLOTS_PER_EPOCH;
            let duties: Vec<String> = (first..first + SLOTS_PER_EPOCH)
                .map(|slot| {
                    format!(r#"{{"pubkey":"{pubkey}","validator_index":"9","slot":"{slot}"}}"#)
                })
                .collect();
            format!(
                r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{}]}}"#,
                duties.join(",")
            )
        } else if path.starts_with("/eth/v1/validator/duties/sync/") {
            r#"{"execution_optimistic":false,"data":[]}"#.to_string()
        } else if path.starts_with("/eth/v1/validator/attestation_data") {
            vote_for(query(path, "slot").parse().unwrap())
        } else if path.starts_with("/eth/v3/validator/blocks/") {
            return (200, new_block(path));
        } else if path.starts_with("/eth/v1/events") {
            return (404, Vec::new());
        } else {
            let mut record = record.lock().unwrap();
            // The first time, each block is lost, and has to come once more.
            let is_new = !record.sent.iter().any(|(_, sent, _)| sent == body);
            if path == "/eth/v2/beacon/blocks" && is_new {
                status = 500;
            }
            record.sent.push((path.to_string(), body.to_vec(), status));
            String::new()
        };
        (status, text.into_bytes())
    }));

    // It has no reason to end, so it goes on until all tests are done.
    let data = format!("{base}/data");
    std::thread::spawn(move || {
        let nodes = format!("http://127.0.0.1:{broken},http://127.0.0.1:{hostile}");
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
                url: None,
                keys: None,
                timeout_ms: 5000,
            },
            manager: None,
            builders: None,
            spec: None,
            looks_out: false,
            may_be_new: true,
            threads: 1,
            tls: Default::default(),
            distributed: false,
        });
        eprintln!("it has ended: {ended:?}");
    });
    // Three epochs, of which at least two are whole.
    std::thread::sleep(Duration::from_millis(3 * SLOTS_PER_EPOCH * SLOT));

    let seen = seen.lock().unwrap();
    let mut votes: HashMap<u64, Vec<(u64, String)>> = HashMap::new();
    let mut blocks: HashMap<u64, Vec<(&[u8], u16)>> = HashMap::new();
    for (path, body, status) in &seen.sent {
        if path == "/eth/v2/beacon/pool/attestations" {
            let list = json::parse(body).unwrap();
            for vote in list.items() {
                let data = vote.get("data").unwrap();
                let epoch = |name: &str| -> u64 {
                    let epoch = data.get(name).unwrap().get("epoch").and_then(Json::text);
                    epoch.unwrap().parse().unwrap()
                };
                let root = data.get("beacon_block_root").unwrap().text().unwrap();
                let vote = (epoch("source"), root.to_string());
                votes.entry(epoch("target")).or_default().push(vote);
            }
        } else if path == "/eth/v2/beacon/blocks" {
            // After three places, the place of the block and the signature.
            let slot = u64::from_le_bytes(body[112..120].try_into().unwrap());
            blocks.entry(slot).or_default().push((body, *status));
        }
    }
    println!("votes {votes:?}");
    println!("blocks {:?}", blocks.keys());

    // At most one for each epoch, never around another, and never far ahead.
    assert!(votes.len() >= 2);
    let first = *votes.keys().min().unwrap();
    for (target, votes) in &votes {
        assert_eq!(votes.len(), 1, "epoch {target}");
        let (source, root) = &votes[0];
        assert!(*target < AGE / SLOTS_PER_EPOCH + 5);
        if *target != first {
            assert_eq!((*source, root), (target - 1, &to_hex(&[2; 32])));
        }
    }
    // Only blocks that are right, each time the same one twice.
    assert!(blocks.len() >= 6);
    let newest = *blocks.keys().max().unwrap();
    for (slot, sent) in &blocks {
        assert!(!(1..5).contains(&(slot % SLOTS_PER_EPOCH)), "slot {slot}");
        let statuses: Vec<u16> = sent.iter().map(|(_, status)| *status).collect();
        // The newest one may still be on its way.
        if *slot != newest || statuses != [500] {
            assert_eq!(statuses, [500, 200], "slot {slot}");
            assert_eq!(sent[0].0, sent[1].0);
        }
    }
}
