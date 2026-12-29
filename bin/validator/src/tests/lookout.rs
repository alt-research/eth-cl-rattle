// Looking out for others with our keys, in the whole program: a key that the key manager adds
// while it runs waits as long as those that were there from the start, and a key that someone
// else signs with ends the program before it signs anything.

use super::hostile::{AGE, OURS, SLOT, SLOTS_PER_EPOCH, query, serve, vote_data, write_keystore};
use super::manager::{Sent, call, statuses};
use super::{folder, free_port};
use crate::running::{Manager, Settings, Signer, run};
use json::{Json, to_hex};
use keystore::{Derivation, Keystore, Random};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};
use validator_core::per_key::Defaults;

const TOKEN: &str = "a-token-of-ours";

fn now() -> u64 {
    UNIX_EPOCH.elapsed().unwrap().as_millis() as u64
}

/// A keystore of a key other than `write_keystore`'s, and its key.
fn other_keystore() -> (String, String) {
    let mut secret = [0; 32];
    secret[31] = 78;
    let derivation = Derivation::Pbkdf2 {
        rounds: 2,
        salt: vec![1; 32],
    };
    let random = Random {
        salt: [1; 32],
        start: [2; 16],
        uuid: [4; 16],
    };
    let keystore = Keystore::seal_with(&secret, "a password", "", derivation, &random).unwrap();
    (keystore.to_json(), to_hex(&keystore.pubkey.unwrap()))
}

/// The indices that a body asks about.
fn asked(body: &[u8]) -> Vec<u64> {
    let list = json::parse(body).unwrap();
    let items = list.items();
    items
        .iter()
        .map(|item| item.text().unwrap().parse().unwrap())
        .collect()
}

/// A node that knows our validators, with their keys and indices, and whether someone else
/// signs with them. Each votes in the second slot of each epoch.
fn node(genesis: u64, validators: Vec<(String, u64, bool)>, sent: Sent) -> u16 {
    serve(Arc::new(move |path, body, _| {
        let duty_root = to_hex(&[9; 32]);
        let text = match path {
            "/eth/v1/beacon/genesis" => format!(
                r#"{{"data":{{"genesis_time":"{genesis}","genesis_validators_root":"{}","genesis_fork_version":"0x00000001"}}}}"#,
                to_hex(&[7; 32])
            ),
            "/eth/v1/config/spec" => format!(
                r#"{{"data":{{"PRESET_BASE":"minimal","SLOT_DURATION_MS":"{SLOT}","ALTAIR_FORK_EPOCH":"0",
                "BELLATRIX_FORK_EPOCH":"0","CAPELLA_FORK_EPOCH":"0","DENEB_FORK_EPOCH":"0",
                "ELECTRA_FORK_EPOCH":"0","FULU_FORK_EPOCH":"0"}}}}"#
            ),
            "/eth/v1/node/syncing" => r#"{"data":{"head_slot":"1","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#
                .to_string(),
            "/eth/v1/beacon/states/head/validators" => {
                let mut items = Vec::new();
                for (pubkey, index, _) in &validators {
                    items.push(format!(
                        r#"{{"index":"{index}","status":"active_ongoing","validator":{{"pubkey":"{pubkey}"}}}}"#
                    ));
                }
                format!(r#"{{"data":[{}]}}"#, items.join(","))
            }
            _ if path.starts_with("/eth/v1/validator/duties/attester/") => {
                let epoch: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
                let slot = epoch * SLOTS_PER_EPOCH + 1;
                let mut items = Vec::new();
                for (place, (pubkey, index, _)) in validators.iter().enumerate() {
                    if asked(body).contains(index) {
                        items.push(format!(
                            r#"{{"pubkey":"{pubkey}","validator_index":"{index}","committee_index":"0",
                            "committee_length":"1000","committees_at_slot":"1",
                            "validator_committee_index":"{place}","slot":"{slot}"}}"#
                        ));
                    }
                }
                format!(
                    r#"{{"dependent_root":"{duty_root}","execution_optimistic":false,"data":[{}]}}"#,
                    items.join(",")
                )
            }
            _ if path.starts_with("/eth/v1/validator/duties/proposer/") => {
                format!(r#"{{"dependent_root":"{duty_root}","execution_optimistic":false,"data":[]}}"#)
            }
            _ if path.starts_with("/eth/v1/validator/duties/sync/") => {
                r#"{"execution_optimistic":false,"data":[]}"#.to_string()
            }
            _ if path.starts_with("/eth/v1/validator/liveness/") => {
                let mut items = Vec::new();
                for (_, index, is_live) in &validators {
                    if asked(body).contains(index) {
                        items.push(format!(r#"{{"index":"{index}","is_live":{is_live}}}"#));
                    }
                }
                format!(r#"{{"data":[{}]}}"#, items.join(","))
            }
            _ if path.starts_with("/eth/v1/validator/attestation_data") => {
                let slot: u64 = query(path, "slot").parse().unwrap();
                let epoch = slot / SLOTS_PER_EPOCH;
                vote_data(slot, epoch - 1, epoch, 2)
            }
            _ if path.starts_with("/eth/v1/events") => return (404, Vec::new()),
            _ => {
                sent.lock().unwrap().push((path.to_string(), body.to_vec(), now()));
                String::new()
            }
        };
        (200, text.into_bytes())
    }))
}

/// Who voted, and for which target.
fn votes(sent: &Sent) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    for (path, body, _) in sent.lock().unwrap().iter() {
        if path == "/eth/v2/beacon/pool/attestations" {
            for vote in json::parse(body).unwrap().items() {
                let index = vote.get("attester_index").unwrap().text().unwrap();
                let target = vote.get("data").unwrap().get("target").unwrap();
                let epoch = target.get("epoch").unwrap().text().unwrap();
                found.push((index.parse().unwrap(), epoch.parse().unwrap()));
            }
        }
    }
    found
}

/// Starts the whole program with its lookout and a key manager, and gives why it ended.
fn start(node: u16, base: &str, port: u16) -> JoinHandle<Result<String, String>> {
    let base = base.to_string();
    std::thread::spawn(move || {
        let nodes = format!("http://127.0.0.1:{node}");
        let token = format!("{base}/token");
        let (data, keys, passwords) = (
            format!("{base}/data"),
            format!("{base}/keys"),
            format!("{base}/passwords"),
        );
        run(&Settings {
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
                timeout_ms: 1000,
            },
            manager: Some(Manager {
                address: "127.0.0.1",
                port,
                token_path: Some(&token),
                hosts: None,
            }),
            builders: None,
            spec: None,
            looks_out: true,
            may_be_new: true,
            threads: 1,
            tls: Default::default(),
            distributed: false,
        })
    })
}

/// Waits until something is true, for some epochs at most.
fn wait_for(what: &str, epochs: u64, mut is_done: impl FnMut() -> bool) {
    let begin = Instant::now();
    let most = Duration::from_millis(epochs * SLOTS_PER_EPOCH * SLOT);
    while !is_done() {
        assert!(begin.elapsed() < most, "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_key_that_comes_later_is_looked_out_for() {
    let base = folder("lookout");
    let first = write_keystore(&format!("{base}/keys"), &format!("{base}/passwords"));
    let (text, second) = other_keystore();
    fs::write(format!("{base}/token"), format!("{TOKEN}\n")).unwrap();
    fs::set_permissions(format!("{base}/token"), fs::Permissions::from_mode(0o600)).unwrap();
    let genesis = (now() - AGE * SLOT) / 1000;
    let epoch = || (now() - genesis * 1000) / SLOT / SLOTS_PER_EPOCH;
    let sent: Sent = Arc::new(Mutex::new(Vec::new()));
    // Nobody else signs with the first key. Someone else signs with the second.
    let validators = vec![(first, 1, false), (second, 2, true)];
    let node = node(genesis, validators, sent.clone());
    let port = free_port();
    let started = epoch();
    let ended = start(node, &base, port);

    // Started in epoch N, the first key waits until the end of N + 2.
    wait_for("vote of the first key", 6, || !votes(&sent).is_empty());
    let (index, target) = votes(&sent)[0];
    assert_eq!(index, 1);
    assert!(target >= started + 3, "it voted in epoch {target}");

    // The second key comes through the key manager, while the first one signs.
    let body = format!(
        r#"{{"keystores":[{}],"passwords":["a password"]}}"#,
        json::write(&Json::Text(text))
    );
    let (status, answer) = call(port, "POST", "/eth/v1/keystores", Some(TOKEN), &body).unwrap();
    assert_eq!(
        (status, statuses(&answer)),
        (200, vec!["imported".to_string()])
    );
    // The lookout sees the other program, and the second key never signs.
    wait_for("end", 5, || {
        ended.is_finished() || votes(&sent).iter().any(|(index, _)| *index == 2)
    });
    let theirs: Vec<_> = votes(&sent)
        .into_iter()
        .filter(|(index, _)| *index == 2)
        .collect();
    assert!(theirs.is_empty(), "the second key voted: {theirs:?}");
    let reason = ended.join().unwrap().unwrap();
    assert!(
        reason.contains("someone else signs for validator 2"),
        "{reason}"
    );
}
