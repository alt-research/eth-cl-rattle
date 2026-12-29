// The key manager of the whole program, through HTTP: a key moves from one running program to
// another with what it signed, and a program that is killed while keys come and go keeps
// nothing that could sign without its slashing protection.

use super::hostile::{
    AGE, OURS, SLOT, SLOTS_PER_EPOCH, THEIRS, query, serve, vote_data, write_keystore,
};
use super::{folder, free_port};
use crate::keeper::{Keeper, Start};
use crate::keys::Keys;
use crate::running::{Manager, Settings, Signer, run};
use json::{Json, to_hex};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};
use validator_core::per_key::Defaults;
use validator_core::signing::{Promise, Saying};

const INDEX: u64 = 1;

fn now() -> u64 {
    UNIX_EPOCH.elapsed().unwrap().as_millis() as u64
}

/// Asks the key manager, and gives the status and the body of its answer.
pub(super) fn call(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    let token = match token {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{token}Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).ok()?;
    let answer = String::from_utf8(answer).ok()?;
    let status = answer.split(' ').nth(1)?.parse().ok()?;
    let body = answer.split_once("\r\n\r\n")?.1.to_string();
    Some((status, body))
}

fn parse(text: &str) -> Json {
    json::parse(text.as_bytes()).unwrap()
}

/// The statuses of an answer.
pub(super) fn statuses(text: &str) -> Vec<String> {
    let answer = parse(text);
    let list = answer.get("data").unwrap().items();
    list.iter()
        .map(|one| one.get("status").unwrap().text().unwrap().to_string())
        .collect()
}

/// A keystore and its key, made in a folder of its own.
fn keystore(base: &str) -> (String, String) {
    let (keys, passwords) = (format!("{base}/made"), format!("{base}/made-passwords"));
    let pubkey = write_keystore(&keys, &passwords);
    (
        fs::read_to_string(format!("{keys}/one.json")).unwrap(),
        pubkey,
    )
}

/// What was posted to a node: the path, the body, and when.
pub(super) type Sent = Arc<Mutex<Vec<(String, Vec<u8>, u64)>>>;

/// A node where our validator, if it has the key, votes in the second slot of each epoch, for
/// a block whose root is `root`.
pub(super) fn node(genesis: u64, pubkey: String, root: u8, sent: Sent) -> u16 {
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
            "/eth/v1/beacon/states/head/validators" => format!(
                r#"{{"data":[{{"index":"{INDEX}","status":"active_ongoing","validator":{{"pubkey":"{pubkey}"}}}}]}}"#
            ),
            _ if path.starts_with("/eth/v1/validator/duties/attester/") => {
                let epoch: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
                let slot = epoch * SLOTS_PER_EPOCH + 1;
                format!(
                    r#"{{"dependent_root":"{duty_root}","execution_optimistic":false,"data":[{{"pubkey":"{pubkey}",
                    "validator_index":"{INDEX}","committee_index":"0","committee_length":"1000","committees_at_slot":"1",
                    "validator_committee_index":"0","slot":"{slot}"}}]}}"#
                )
            }
            _ if path.starts_with("/eth/v1/validator/duties/proposer/") => {
                format!(r#"{{"dependent_root":"{duty_root}","execution_optimistic":false,"data":[]}}"#)
            }
            _ if path.starts_with("/eth/v1/validator/duties/sync/") => {
                r#"{"execution_optimistic":false,"data":[]}"#.to_string()
            }
            _ if path.starts_with("/eth/v1/validator/attestation_data") => {
                let slot: u64 = query(path, "slot").parse().unwrap();
                let epoch = slot / SLOTS_PER_EPOCH;
                vote_data(slot, epoch - 1, epoch, root)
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

/// The targets of the votes of our validator that were posted, and when.
fn votes(sent: &Sent) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    for (path, body, time) in sent.lock().unwrap().iter() {
        if path == "/eth/v2/beacon/pool/attestations" {
            for vote in json::parse(body).unwrap().items() {
                let target = vote.get("data").unwrap().get("target").unwrap();
                let epoch = target.get("epoch").unwrap().text().unwrap();
                found.push((epoch.parse().unwrap(), *time));
            }
        }
    }
    found
}

/// Starts the whole program on a thread of its own, with a key manager.
fn start(node: u16, base: &str, port: u16, token_path: Option<String>) -> JoinHandle<()> {
    start_at(node, base, ("127.0.0.1", port, None), token_path)
}

/// The same with the key manager at an address and a port, and the names that it is limited to.
fn start_at(
    node: u16,
    base: &str,
    place: (&'static str, u16, Option<&'static str>),
    token_path: Option<String>,
) -> JoinHandle<()> {
    let (address, port, hosts) = place;
    let base = base.to_string();
    std::thread::spawn(move || {
        let nodes = format!("http://127.0.0.1:{node}");
        let (data, keys, passwords) = (
            format!("{base}/data"),
            format!("{base}/keys"),
            format!("{base}/passwords"),
        );
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&passwords).unwrap();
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
                timeout_ms: 1000,
            },
            manager: Some(Manager {
                address,
                port,
                token_path: token_path.as_deref(),
                hosts,
            }),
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
    })
}

/// The rights of a file, without its kind.
fn rights(path: &str) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Whether a folder can't be written to, by this user: not if it runs as root.
fn is_closed(folder: &str) -> bool {
    let probe = format!("{folder}/probe");
    let is_closed = fs::write(&probe, b"").is_err();
    let _ = fs::remove_file(&probe);
    is_closed
}

#[test]
fn a_token_open_to_others_is_refused() {
    let base = folder("token");
    fs::create_dir_all(&base).unwrap();
    let path = format!("{base}/token.txt");
    let made = crate::keymanager::token(&path).unwrap();
    assert_eq!(rights(&path), 0o600);
    assert_eq!(crate::keymanager::token(&path).unwrap(), made);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(crate::keymanager::token(&path).unwrap(), made);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let refused = crate::keymanager::token(&path).unwrap_err();
    assert!(refused.contains("open to all users"), "{refused}");
    // Nor is a file that a crash left under the new name used with its rights.
    let other = format!("{base}/other.txt");
    fs::write(format!("{other}.new"), b"old").unwrap();
    fs::set_permissions(format!("{other}.new"), fs::Permissions::from_mode(0o666)).unwrap();
    crate::keymanager::token(&other).unwrap();
    assert_eq!(rights(&other), 0o600);
}

/// Waits until something is true, for a few seconds at most.
fn wait_for(what: &str, mut is_done: impl FnMut() -> bool) {
    let begin = Instant::now();
    while !is_done() {
        assert!(begin.elapsed() < Duration::from_secs(20), "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_key_in_two_files_is_refused() {
    // The key manager would delete one of them and say that the key is gone, and after a
    // restart the key would sign here again, while it signs where it was moved to.
    let base = folder("twice");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    write_keystore(&keys, &passwords);
    fs::create_dir_all(format!("{keys}/two")).unwrap();
    let copy = format!("{keys}/two/voting-keystore.json");
    fs::copy(format!("{keys}/one.json"), &copy).unwrap();
    fs::copy(
        format!("{passwords}/one.txt"),
        format!("{passwords}/two.txt"),
    )
    .unwrap();
    let refused = Keys::open(&keys, &passwords, 1, 1000).err().unwrap();
    assert!(refused.contains("has the same key as"), "{refused}");
    assert!(
        refused.contains("one.json") && refused.contains(&copy),
        "{refused}"
    );
}

#[test]
fn a_key_moves_with_what_it_signed() {
    let base = folder("move");
    let (from, to) = (format!("{base}/from"), format!("{base}/to"));
    let (text, pubkey) = keystore(&base);
    // The first one has the key from the start, as a file of its own.
    write_keystore(&format!("{from}/keys"), &format!("{from}/passwords"));
    fs::write(format!("{base}/token"), "a-token-of-ours\n").unwrap();
    fs::set_permissions(format!("{base}/token"), fs::Permissions::from_mode(0o600)).unwrap();
    let genesis = (now() - AGE * SLOT) / 1000;
    let (sent_from, sent_to): (Sent, Sent) = (Arc::default(), Arc::default());
    // They get votes for other blocks, so that a vote of each would be slashable.
    let node_from = node(genesis, pubkey.clone(), 2, sent_from.clone());
    let node_to = node(genesis, pubkey.clone(), 3, sent_to.clone());
    let (port_from, port_to) = (free_port(), free_port());
    start(node_from, &from, port_from, Some(format!("{base}/token")));
    start(node_to, &to, port_to, None);
    let token = "a-token-of-ours";
    wait_for("key manager", || {
        call(port_from, "GET", "/eth/v1/keystores", Some(token), "").is_some()
    });
    wait_for("vote", || !votes(&sent_from).is_empty());

    // Without the token, or with another one, nothing.
    let (status, _) = call(port_from, "GET", "/eth/v1/keystores", None, "").unwrap();
    assert_eq!(status, 401);
    let (status, _) = call(port_from, "GET", "/eth/v1/keystores", Some("not-it"), "").unwrap();
    assert_eq!(status, 403);
    let (status, listed) = call(port_from, "GET", "/eth/v1/keystores", Some(token), "").unwrap();
    assert_eq!(status, 200);
    let listed = parse(&listed);
    let first = &listed.get("data").unwrap().items()[0];
    assert_eq!(
        first.get("validating_pubkey").unwrap().text(),
        Some(pubkey.as_str())
    );
    assert!(matches!(first.get("readonly"), Some(Json::Bool(false))));

    // It has the key already.
    let import = format!(
        r#"{{"keystores":[{}],"passwords":["a password"]}}"#,
        json::write(&Json::Text(text.clone()))
    );
    let (status, answer) =
        call(port_from, "POST", "/eth/v1/keystores", Some(token), &import).unwrap();
    assert_eq!(
        (status, statuses(&answer)),
        (200, vec!["duplicate".to_string()])
    );

    // Deleted, it signs nothing more, and gives what it signed.
    let unknown = to_hex(&[0xaa; 48]);
    let delete = format!(r#"{{"pubkeys":["{pubkey}","{pubkey}","{unknown}"]}}"#);
    let (status, answer) = call(
        port_from,
        "DELETE",
        "/eth/v1/keystores",
        Some(token),
        &delete,
    )
    .unwrap();
    let deleted_at = now();
    assert_eq!(status, 200);
    assert_eq!(statuses(&answer), ["deleted", "not_active", "not_found"]);
    let protection = parse(&answer)
        .get("slashing_protection")
        .unwrap()
        .text()
        .unwrap()
        .to_string();
    let exported = parse(&protection);
    let data = exported.get("data").unwrap().items();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].get("pubkey").unwrap().text(), Some(pubkey.as_str()));
    let last = data[0]
        .get("signed_attestations")
        .unwrap()
        .items()
        .iter()
        .map(|one| {
            one.get("target_epoch")
                .unwrap()
                .text()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        })
        .max()
        .unwrap();
    assert!(!fs::exists(format!("{from}/keys/one.json")).unwrap());
    assert!(!fs::exists(format!("{from}/passwords/one.txt")).unwrap());
    let (_, listed) = call(port_from, "GET", "/eth/v1/keystores", Some(token), "").unwrap();
    assert!(parse(&listed).get("data").unwrap().items().is_empty());

    // The other one takes the key with what it signed. Its token is in its data folder.
    let token_to = fs::read_to_string(format!("{to}/data/api-token.txt")).unwrap();
    let token_to = token_to.trim();
    assert!(token_to.starts_with("0x") && token_to.len() == 66);
    let import = format!(
        r#"{{"keystores":[{}],"passwords":["a password"],"slashing_protection":{}}}"#,
        json::write(&Json::Text(text)),
        json::write(&Json::Text(protection))
    );
    let (status, answer) = call(
        port_to,
        "POST",
        "/eth/v1/keystores",
        Some(token_to),
        &import,
    )
    .unwrap();
    assert_eq!(
        (status, statuses(&answer)),
        (200, vec!["imported".to_string()])
    );
    let stored = format!("{to}/keys/{pubkey}/voting-keystore.json");
    assert!(fs::exists(&stored).unwrap());
    assert!(fs::exists(format!("{to}/passwords/{pubkey}")).unwrap());
    // Only this user may read what the key manager wrote.
    for path in [
        stored.clone(),
        format!("{to}/passwords/{pubkey}"),
        format!("{to}/data/api-token.txt"),
    ] {
        assert_eq!(rights(&path), 0o600, "{path}");
    }

    // Its own fee recipient, which the node hears of.
    let path = format!("/eth/v1/validator/{pubkey}/feerecipient");
    let (status, answer) = call(port_to, "GET", &path, Some(token_to), "").unwrap();
    assert_eq!(status, 200);
    let address = |answer: &str| {
        let answer = parse(answer);
        answer
            .get("data")
            .unwrap()
            .get("ethaddress")
            .unwrap()
            .text()
            .unwrap()
            .to_string()
    };
    assert_eq!(address(&answer), to_hex(&OURS));
    let body = format!(r#"{{"ethaddress":"{}"}}"#, to_hex(&THEIRS));
    let (status, _) = call(port_to, "POST", &path, Some(token_to), &body).unwrap();
    assert_eq!(status, 202);
    let (_, answer) = call(port_to, "GET", &path, Some(token_to), "").unwrap();
    assert_eq!(address(&answer), to_hex(&THEIRS));
    assert!(
        fs::read_to_string(format!("{to}/data/per-key.json"))
            .unwrap()
            .contains(&to_hex(&THEIRS))
    );

    // The builders hear of it at once, and not in the next epoch.
    let registered = || {
        let mut found = Vec::new();
        for (path, body, _) in sent_to.lock().unwrap().iter() {
            if path == "/eth/v1/validator/register_validator" {
                for one in json::parse(body).unwrap().items() {
                    let message = one.get("message").unwrap();
                    let address = message.get("fee_recipient").unwrap().text().unwrap();
                    found.push(address.to_string());
                }
            }
        }
        found
    };
    wait_for("new registration", || {
        registered().last() == Some(&to_hex(&THEIRS))
    });

    // A remote key comes and goes.
    let remote = to_hex(
        &bls::SecretKey::from_bytes(&[3; 32])
            .unwrap()
            .public_key()
            .to_bytes(),
    );
    let body = format!(r#"{{"remote_keys":[{{"pubkey":"{remote}","url":"http://127.0.0.1:1"}}]}}"#);
    let (_, answer) = call(port_to, "POST", "/eth/v1/remotekeys", Some(token_to), &body).unwrap();
    assert_eq!(statuses(&answer), ["imported"]);
    let (_, answer) = call(port_to, "POST", "/eth/v1/remotekeys", Some(token_to), &body).unwrap();
    assert_eq!(statuses(&answer), ["duplicate"]);
    let (_, listed) = call(port_to, "GET", "/eth/v1/remotekeys", Some(token_to), "").unwrap();
    assert!(listed.contains(&remote) && listed.contains("http://127.0.0.1:1"));
    assert!(
        fs::read_to_string(format!("{to}/data/remote-keys.json"))
            .unwrap()
            .contains(&remote)
    );
    let body = format!(r#"{{"pubkeys":["{remote}"]}}"#);
    let (_, answer) = call(
        port_to,
        "DELETE",
        "/eth/v1/remotekeys",
        Some(token_to),
        &body,
    )
    .unwrap();
    assert_eq!(statuses(&answer), ["deleted"]);
    assert!(
        !fs::read_to_string(format!("{to}/data/remote-keys.json"))
            .unwrap()
            .contains(&remote)
    );
    assert_eq!(rights(&format!("{to}/data/remote-keys.json")), 0o600);

    // A remote key that can't be taken off the list on the disk isn't deleted: after a restart,
    // it would sign again.
    let body = format!(r#"{{"remote_keys":[{{"pubkey":"{remote}","url":"http://127.0.0.1:1"}}]}}"#);
    let (_, answer) = call(port_to, "POST", "/eth/v1/remotekeys", Some(token_to), &body).unwrap();
    assert_eq!(statuses(&answer), ["imported"]);
    let data = format!("{to}/data");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o555)).unwrap();
    if is_closed(&data) {
        let body = format!(r#"{{"pubkeys":["{remote}"]}}"#);
        let asked = call(
            port_to,
            "DELETE",
            "/eth/v1/remotekeys",
            Some(token_to),
            &body,
        );
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
        let (_, answer) = asked.unwrap();
        assert_eq!(statuses(&answer), ["error"], "{answer}");
        assert!(
            fs::read_to_string(format!("{data}/remote-keys.json"))
                .unwrap()
                .contains(&remote)
        );
        let (_, listed) = call(port_to, "GET", "/eth/v1/remotekeys", Some(token_to), "").unwrap();
        assert!(listed.contains(&remote));
    } else {
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let body = format!(r#"{{"pubkeys":["{remote}"]}}"#);
    let (_, answer) = call(
        port_to,
        "DELETE",
        "/eth/v1/remotekeys",
        Some(token_to),
        &body,
    )
    .unwrap();
    assert_eq!(statuses(&answer), ["deleted"]);

    // Two more epochs: it votes where the first one stopped, never for the same targets.
    std::thread::sleep(Duration::from_millis(2 * SLOTS_PER_EPOCH * SLOT));
    let (before, after) = (votes(&sent_from), votes(&sent_to));
    println!("votes of the first {before:?}, the last was {last}, and of the second {after:?}");
    assert!(before.iter().all(|(target, _)| *target <= last));
    assert!(before.iter().all(|(_, time)| *time <= deleted_at));
    assert!(!after.is_empty());
    assert!(after.iter().all(|(target, _)| *target > last));
    let told = sent_to.lock().unwrap().iter().any(|(path, body, _)| {
        path == "/eth/v1/validator/prepare_beacon_proposer"
            && String::from_utf8_lossy(body).contains(&to_hex(&THEIRS))
    });
    assert!(told);
}

/// Not a test of its own: the program that `killed_while_keys_come_and_go` starts and kills.
#[test]
fn program_that_is_killed() {
    let Ok(setting) = std::env::var("VALIDATOR_TEST_MANAGER") else {
        return;
    };
    let parts: Vec<&str> = setting.split(',').collect();
    let (node, base, port) = (
        parts[0].parse().unwrap(),
        parts[1],
        parts[2].parse().unwrap(),
    );
    // It ends at once if it can't listen on the port.
    let running = start(node, base, port, Some(format!("{base}/token")));
    running.join().unwrap();
}

/// What the key signed before it was imported.
const SIGNED: u64 = 1000;

/// Imports a key, or deletes it, and kills the program at a time that differs each time. Then
/// nothing is half there: a keystore that is there has its password and what it signed, and a
/// key whose deletion was answered is gone.
#[test]
fn killed_while_keys_come_and_go() {
    let base = folder("killed-manager");
    let (text, pubkey) = keystore(&base);
    let key: [u8; 48] = json::hex(&pubkey).unwrap().try_into().unwrap();
    fs::write(format!("{base}/token"), "token").unwrap();
    fs::set_permissions(format!("{base}/token"), fs::Permissions::from_mode(0o600)).unwrap();
    let protection = format!(
        r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{}"}},
        "data":[{{"pubkey":"{pubkey}","signed_blocks":[],
        "signed_attestations":[{{"source_epoch":"{}","target_epoch":"{SIGNED}"}}]}}]}}"#,
        to_hex(&[7; 32]),
        SIGNED - 1
    );
    let import = format!(
        r#"{{"keystores":[{}],"passwords":["a password"],"slashing_protection":{}}}"#,
        json::write(&Json::Text(text)),
        json::write(&Json::Text(protection))
    );
    let delete = format!(r#"{{"pubkeys":["{pubkey}"]}}"#);
    // The genesis is far ahead, so that it never votes.
    let genesis = now() / 1000 + 100_000;
    let node = node(genesis, pubkey.clone(), 2, Arc::default());
    let stored = format!("{base}/keys/{pubkey}/voting-keystore.json");
    let password = format!("{base}/passwords/{pubkey}");
    let (mut rounds, mut answered) = (0, [0, 0]);
    let begin = Instant::now();
    while rounds < 60 && begin.elapsed() < Duration::from_secs(90) {
        let mut port = free_port();
        let run = |port: u16| {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::manager::program_that_is_killed",
                    "--nocapture",
                ])
                .env("VALIDATOR_TEST_MANAGER", format!("{node},{base},{port}"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut child = run(port);
        let wait = Instant::now();
        // Another program can take the port first. It would give another answer, if any.
        while !call(port, "GET", "/eth/v1/keystores", Some("token"), "")
            .is_some_and(|(status, answer)| status == 200 && answer.starts_with(r#"{"data":["#))
        {
            if child.try_wait().unwrap().is_some() {
                port = free_port();
                child = run(port);
            }
            assert!(wait.elapsed() < Duration::from_secs(20), "no key manager");
            std::thread::sleep(Duration::from_millis(10));
        }
        let is_there = fs::exists(&stored).unwrap();
        let (method, body) = if is_there {
            ("DELETE", &delete)
        } else {
            ("POST", &import)
        };
        let asking = std::thread::spawn({
            let body = body.clone();
            move || call(port, method, "/eth/v1/keystores", Some("token"), &body)
        });
        // An import takes about 100 ms here, and a deletion less than 10 ms.
        std::thread::sleep(Duration::from_micros(
            rounds % 25 * 6000 + rounds * 300 % 1000,
        ));
        child.kill().unwrap();
        child.wait().unwrap();
        let answer = asking.join().unwrap();
        if let Some((200, answer)) = &answer {
            let statuses = statuses(answer);
            if is_there {
                assert_eq!(statuses, ["deleted"]);
                answered[1] += 1;
                assert!(
                    !fs::exists(&stored).unwrap(),
                    "a deleted keystore is still there"
                );
            } else {
                assert_eq!(statuses, ["imported"]);
                answered[0] += 1;
                assert!(
                    fs::exists(&stored).unwrap(),
                    "an imported keystore isn't there"
                );
            }
        }
        if fs::exists(&stored).unwrap() {
            assert!(
                fs::exists(&password).unwrap(),
                "a keystore without its password"
            );
            let (mut keeper, _) =
                super::open_for(&format!("{base}/data"), &[7; 32], Start::Old).unwrap();
            let vote = Promise {
                pubkey: key,
                saying: Saying::Vote {
                    source: SIGNED - 2,
                    target: SIGNED - 1,
                },
                signing_root: [1; 32],
            };
            let answers = keeper.approve(&[vote]).unwrap();
            assert!(answers[0].is_err(), "a keystore without what it signed");
            drop::<Keeper>(keeper);
        }
        rounds += 1;
    }
    println!(
        "{rounds} kills, with answers to {} imports and {} deletions",
        answered[0], answered[1]
    );
    assert!(rounds >= 20);
    assert!(answered[0] > 0 && answered[1] > 0);
    fs::remove_dir_all(&base).unwrap();
}

/// The status that a request to list the keys gets, with these headers.
fn status_of(port: u16, fields: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    let request = format!("GET /eth/v1/keystores HTTP/1.1\r\n{fields}\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    answer.split(' ').nth(1)?.parse().ok()
}

#[test]
fn the_key_manager_refuses_other_hosts_and_pages() {
    let genesis = now() / 1000 - 100;
    let mut ports = Vec::new();
    for (number, (address, hosts)) in [
        ("127.0.0.1", None),
        ("0.0.0.0", None),
        ("127.0.0.1", Some("a.example, b.example")),
        ("0.0.0.0", Some("a.example")),
        ("127.0.0.1", Some("*")),
    ]
    .into_iter()
    .enumerate()
    {
        let base = folder(&format!("hosts-{number}"));
        fs::create_dir_all(&base).unwrap();
        let path = format!("{base}/token");
        fs::write(&path, "a-token").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let node = node(genesis, to_hex(&[0x11; 48]), 1, Sent::default());
        let port = free_port();
        start_at(node, &base, (address, port, hosts), Some(path));
        ports.push(port);
    }
    let token = "Authorization: Bearer a-token\r\n";
    let local = "Host: localhost:5062\r\n";
    let page = "Origin: http://example.com\r\n";
    for port in &ports {
        wait_for("key manager", || status_of(*port, local).is_some());
    }
    for (fields, statuses) in [
        (format!("{local}{token}"), [200, 200, 200, 200, 200]),
        (format!("Host: 10.0.0.1\r\n{token}"), [200; 5]),
        (
            format!("Host: a.example\r\n{token}"),
            [403, 200, 200, 200, 200],
        ),
        (
            format!("Host: B.example:1\r\n{token}"),
            [403, 200, 200, 403, 200],
        ),
        (
            format!("Host: c.example\r\n{token}"),
            [403, 200, 403, 403, 200],
        ),
        (format!("{local}{page}{token}"), [403, 200, 403, 403, 200]),
        // Who may not ask isn't told what is wrong with the token.
        (local.to_string(), [401; 5]),
        (format!("{local}{page}"), [403, 401, 403, 403, 401]),
    ] {
        let found: Vec<u16> = ports
            .iter()
            .map(|port| status_of(*port, &fields).unwrap())
            .collect();
        assert_eq!(found, statuses, "{fields}");
    }
}
