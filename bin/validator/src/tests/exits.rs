// `validator exit` as a program of its own, against a node and a remote signer that are made up
// here: each exit that can't be valid is refused before anything is signed, nothing is sent
// without the phrase, and what is sent is a signature that the node checks. And the key
// manager's route, for a local key and a remote one.

use super::folder;
use super::hostile::{OURS, serve};
use crate::running::{Manager, Settings, Signer, run};
use bls::{PublicKey, SecretKey, verify};
use json::{Json, to_hex};
use keystore::{Derivation, Keystore, Random};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use types::{FAR_FUTURE, VoluntaryExit};
use validator_core::answers::read_spec;
use validator_core::exits::leaving;
use validator_core::per_key::Defaults;
use validator_core::signing::Chain;

/// In milliseconds, and short.
const SLOT: u64 = 500;
const SLOTS_PER_EPOCH: u64 = 8;
/// The genesis was so many epochs ago.
const EPOCHS: u64 = 10;
const PERIOD: u64 = 4;
const ROOT: [u8; 32] = [7; 32];
/// Validators with these secrets are known to the node, those of 120 and up aren't.
const FIRST: u8 = 101;

fn now() -> u64 {
    UNIX_EPOCH.elapsed().unwrap().as_millis() as u64
}

fn secret(number: u8) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[31] = number;
    bytes[30] = 3;
    SecretKey::from_bytes(&bytes).unwrap()
}

fn pubkey(number: u8) -> String {
    to_hex(&secret(number).public_key().to_bytes())
}

/// A keystore of a secret, with the password `a password`.
pub(super) fn keystore(folder: &str, number: u8) -> String {
    let mut bytes = [0; 32];
    bytes[31] = number;
    bytes[30] = 3;
    let random = Random {
        salt: [1; 32],
        start: [2; 16],
        uuid: [number; 16],
    };
    let derivation = Derivation::Pbkdf2 {
        rounds: 2,
        salt: vec![1; 32],
    };
    let keystore = Keystore::seal_with(&bytes, "a password", "", derivation, &random).unwrap();
    fs::create_dir_all(folder).unwrap();
    let path = format!("{folder}/{number}.json");
    fs::write(&path, keystore.to_json()).unwrap();
    fs::write(format!("{folder}/password.txt"), "a password\n").unwrap();
    path
}

/// A validator as the made-up node has it.
#[derive(Clone)]
struct Known {
    number: u8,
    activation: u64,
    exit: u64,
    slashed: bool,
    pending: u64,
}

fn known(number: u8) -> Known {
    Known {
        number,
        activation: 0,
        exit: FAR_FUTURE,
        slashed: false,
        pending: 0,
    }
}

struct World {
    genesis: u64,
    validators: Vec<Known>,
    is_syncing: bool,
    is_optimistic: bool,
    /// The exits that the node took.
    taken: Vec<VoluntaryExit>,
    /// Requests to the signer.
    signed: usize,
}

type Shared = Arc<Mutex<World>>;

fn world(validators: Vec<Known>) -> Shared {
    Arc::new(Mutex::new(World {
        genesis: (now() - EPOCHS * SLOTS_PER_EPOCH * SLOT) / 1000,
        validators,
        is_syncing: false,
        is_optimistic: false,
        taken: Vec::new(),
        signed: 0,
    }))
}

fn settings() -> String {
    format!(
        r#"{{"data":{{"PRESET_BASE":"minimal","SLOT_DURATION_MS":"{SLOT}","SLOTS_PER_EPOCH":"{SLOTS_PER_EPOCH}",
        "SHARD_COMMITTEE_PERIOD":"{PERIOD}","ALTAIR_FORK_EPOCH":"0","BELLATRIX_FORK_EPOCH":"0",
        "CAPELLA_FORK_EPOCH":"0","DENEB_FORK_EPOCH":"0","ELECTRA_FORK_EPOCH":"0","FULU_FORK_EPOCH":"0",
        "GLOAS_FORK_EPOCH":"2","CAPELLA_FORK_VERSION":"0x03000077"}}}}"#
    )
}

fn chain() -> Chain {
    Chain {
        spec: read_spec(settings().as_bytes()).unwrap(),
        genesis_validators_root: ROOT,
    }
}

fn current(world: &World) -> u64 {
    (now() - world.genesis * 1000) / SLOT / SLOTS_PER_EPOCH
}

fn standing(index: usize, one: &Known) -> String {
    let status = if one.slashed {
        "active_slashed"
    } else if one.exit != FAR_FUTURE {
        "active_exiting"
    } else if one.activation == FAR_FUTURE {
        "pending_initialized"
    } else {
        "active_ongoing"
    };
    let withdrawable = if one.exit == FAR_FUTURE {
        FAR_FUTURE
    } else {
        one.exit + 256
    };
    format!(
        r#"{{"index":"{index}","balance":"32000000000","status":"{status}","validator":{{"pubkey":"{}",
        "withdrawal_credentials":"0x{}","effective_balance":"32000000000","slashed":{},
        "activation_eligibility_epoch":"0","activation_epoch":"{}","exit_epoch":"{}","withdrawable_epoch":"{withdrawable}"}}}}"#,
        pubkey(one.number),
        "00".repeat(32),
        one.slashed,
        one.activation,
        one.exit
    )
}

/// Whether an exit is signed by its validator, for the network.
fn is_signed(world: &World, text: &[u8]) -> Option<VoluntaryExit> {
    let value = json::parse(text).ok()?;
    let message = value.get("message")?;
    let exit = VoluntaryExit {
        epoch: message.get("epoch")?.text()?.parse().ok()?,
        validator_index: message.get("validator_index")?.text()?.parse().ok()?,
    };
    let one = world.validators.get(exit.validator_index as usize)?;
    let signature: [u8; 96] = json::hex(value.get("signature")?.text()?)?
        .try_into()
        .ok()?;
    let root = *leaving(&chain(), &exit, current(world)).signing_root();
    let key = PublicKey::from_bytes(&secret(one.number).public_key().to_bytes())?;
    verify(&key, &root, &signature).then_some(exit)
}

/// The made-up node. It takes an exit only if it is signed well, and has it in its state at once.
fn node(world: Shared) -> u16 {
    serve(Arc::new(move |path, body, _| {
        let mut world = world.lock().unwrap();
        let text = match path {
            "/eth/v1/beacon/genesis" => format!(
                r#"{{"data":{{"genesis_time":"{}","genesis_validators_root":"{}","genesis_fork_version":"0x00000001"}}}}"#,
                world.genesis,
                to_hex(&ROOT)
            ),
            "/eth/v1/config/spec" => settings(),
            "/eth/v1/node/syncing" => {
                let head = current(&world) * SLOTS_PER_EPOCH;
                format!(
                    r#"{{"data":{{"head_slot":"{head}","sync_distance":"0","is_syncing":{},"is_optimistic":{},"el_offline":false}}}}"#,
                    world.is_syncing, world.is_optimistic
                )
            }
            "/eth/v1/beacon/states/head/pending_partial_withdrawals" => {
                let mut entries = Vec::new();
                for (index, one) in world.validators.iter().enumerate() {
                    if one.pending > 0 {
                        entries.push(format!(
                            r#"{{"validator_index":"{index}","amount":"{}","withdrawable_epoch":"5"}}"#,
                            one.pending
                        ));
                    }
                }
                format!(r#"{{"version":"gloas","data":[{}]}}"#, entries.join(","))
            }
            "/eth/v1/beacon/pool/voluntary_exits" => {
                let Some(exit) = is_signed(&world, body) else {
                    return (
                        400,
                        br#"{"code":400,"message":"a signature is wrong"}"#.to_vec(),
                    );
                };
                let epoch = current(&world) + 5;
                world.validators[exit.validator_index as usize].exit = epoch;
                world.taken.push(exit);
                String::new()
            }
            _ if path.starts_with("/eth/v1/beacon/states/head/validators/") => {
                let key = path.rsplit('/').next().unwrap();
                let found = world
                    .validators
                    .iter()
                    .enumerate()
                    .find(|(_, one)| pubkey(one.number) == key);
                match found {
                    Some((index, one)) => format!(r#"{{"data":{}}}"#, standing(index, one)),
                    None => return (404, br#"{"message":"no such validator"}"#.to_vec()),
                }
            }
            _ => return (404, Vec::new()),
        };
        (200, text.into_bytes())
    }))
}

/// A remote signer of the keys of `numbers`, which signs the root that it is sent if the fork
/// is the one of an exit.
fn signer(world: Shared, numbers: Vec<u8>) -> u16 {
    serve(Arc::new(move |path, body, _| {
        let Some(key) = path.strip_prefix("/api/v1/eth2/sign/") else {
            return (404, Vec::new());
        };
        let Some(number) = numbers.iter().find(|number| pubkey(**number) == key) else {
            return (404, Vec::new());
        };
        let request = json::parse(body).unwrap();
        assert_eq!(request.get("type").unwrap().text(), Some("VOLUNTARY_EXIT"));
        let fork = request.get("fork_info").unwrap().get("fork").unwrap();
        for name in ["previous_version", "current_version"] {
            assert_eq!(fork.get(name).unwrap().text(), Some("0x03000077"));
        }
        let root: [u8; 32] = json::hex(request.get("signingRoot").unwrap().text().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        world.lock().unwrap().signed += 1;
        let signature = secret(*number).sign(&root).to_bytes();
        let answer = format!(r#"{{"signature":"{}"}}"#, to_hex(&signature));
        (200, answer.into_bytes())
    }))
}

/// Runs the command in a program of its own. Gives whether it succeeded, what it wrote to the
/// standard output (only the lines of JSON), and to the standard error.
pub(super) fn exit_command(arguments: &[String], typed: &str) -> (bool, String, String) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::exits::child_that_exits", "--nocapture"])
        .env("VALIDATOR_EXIT_ARGUMENTS", arguments.join("\n"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let _ = input.write_all(typed.as_bytes());
    drop(input);
    let output = child.wait_with_output().unwrap();
    let out = String::from_utf8(output.stdout).unwrap();
    let mut json = String::new();
    for line in out.lines() {
        if line.starts_with('{') {
            json.push_str(line);
            json.push('\n');
        }
    }
    let error = String::from_utf8(output.stderr).unwrap();
    (output.status.success(), json, error)
}

/// The child of `exit_command`.
#[test]
fn child_that_exits() {
    let Ok(arguments) = std::env::var("VALIDATOR_EXIT_ARGUMENTS") else {
        return;
    };
    let arguments = arguments.split('\n').map(str::to_string).collect();
    let code = match crate::exits::command(arguments) {
        Ok(()) => 0,
        Err(reason) => {
            eprintln!("refused: {reason}");
            1
        }
    };
    std::process::exit(code);
}

fn with(node: u16, rest: &[&str]) -> Vec<String> {
    let mut arguments = vec![
        "--beacon-node".to_string(),
        format!("http://127.0.0.1:{node}"),
    ];
    arguments.extend(rest.iter().map(|text| text.to_string()));
    arguments
}

#[test]
fn exits_that_cant_be_valid_are_refused() {
    let base = folder("exits-refused");
    let path = |number| keystore(&base, number);
    let password = format!("{base}/password.txt");
    let mut young = known(FIRST + 1);
    young.activation = EPOCHS - 1;
    let mut leaving = known(FIRST + 2);
    leaving.exit = EPOCHS + 3;
    let mut slashed = known(FIRST + 3);
    slashed.slashed = true;
    slashed.exit = EPOCHS + 3;
    let mut withdrawing = known(FIRST + 4);
    withdrawing.pending = 1_000_000_000;
    let mut pending = known(FIRST + 5);
    pending.activation = FAR_FUTURE;
    let shared = world(vec![
        known(FIRST),
        young,
        leaving,
        slashed,
        withdrawing,
        pending,
    ]);
    let node = node(shared.clone());
    let one = |number: u8, rest: &[&str]| {
        let keystore = path(number);
        let mut all = vec![
            "--keystore",
            keystore.as_str(),
            "--password-file",
            &password,
        ];
        all.extend_from_slice(rest);
        with(node, &all)
    };
    let cases: Vec<(Vec<String>, &str, &str)> = vec![
        (one(FIRST + 1, &[]), "", "can't leave before epoch"),
        (one(FIRST + 2, &[]), "", "leaves already, in epoch"),
        (one(FIRST + 3, &[]), "", "has been slashed"),
        (
            one(FIRST + 4, &[]),
            "",
            "partial withdrawals of 1000000000 Gwei",
        ),
        (one(FIRST + 5, &[]), "", "isn't active yet"),
        (one(130, &[]), "", "doesn't know this validator"),
        (
            one(FIRST, &["--epoch", "30"]),
            "",
            "isn't valid before then",
        ),
        (
            one(FIRST, &["--genesis-validators-root", &to_hex(&[8; 32])]),
            "",
            "on another network",
        ),
        // Nothing goes out without the phrase.
        (one(FIRST, &[]), "", "nothing was sent"),
        (one(FIRST, &[]), "yes\n", "nothing was sent"),
        (one(FIRST, &[]), "exit my validator\n", "nothing was sent"),
        // One key that can't leave keeps the others from leaving too.
        (
            with(
                node,
                &[
                    "--keystore",
                    &path(FIRST),
                    "--keystore",
                    &path(FIRST + 1),
                    "--password-file",
                    &password,
                ],
            ),
            "Exit my validator\n",
            "nothing was signed",
        ),
        (with(node, &[]), "", "no key is named"),
        (
            with(node, &["--keystore", &path(FIRST)]),
            "",
            "needs a --password-file",
        ),
        (
            with(node, &["--epoch", "x"]),
            "",
            "--epoch needs a whole number",
        ),
        (with(node, &["--presign=1"]), "", "takes no value"),
    ];
    for (arguments, typed, expected) in &cases {
        let (is_done, _, error) = exit_command(arguments, typed);
        assert!(!is_done, "{arguments:?}");
        assert!(error.contains(expected), "{arguments:?}: {error}");
    }
    // A node that isn't synced, or not sure of its head.
    shared.lock().unwrap().is_syncing = true;
    let (is_done, _, error) = exit_command(&one(FIRST, &[]), "Exit my validator\n");
    assert!(!is_done && error.contains("still syncing"), "{error}");
    let mut world = shared.lock().unwrap();
    world.is_syncing = false;
    world.is_optimistic = true;
    drop(world);
    let (is_done, _, error) = exit_command(&one(FIRST, &[]), "Exit my validator\n");
    assert!(!is_done && error.contains("payload of its head"), "{error}");
    assert!(shared.lock().unwrap().taken.is_empty());
}

#[test]
fn exits_with_local_and_remote_keys() {
    let base = folder("exits-sent");
    let password = format!("{base}/password.txt");
    let shared = world(vec![known(FIRST), known(FIRST + 1), known(FIRST + 2)]);
    let node = node(shared.clone());
    let signer = signer(shared.clone(), vec![FIRST + 2]);
    let arguments = with(
        node,
        &[
            "--keystore",
            &keystore(&base, FIRST),
            "--keystore",
            &keystore(&base, FIRST + 1),
            "--password-file",
            &password,
            "--validators-external-signer-url",
            &format!("http://127.0.0.1:{signer}"),
            "--validators-external-signer-public-keys",
            &pubkey(FIRST + 2),
        ],
    );
    let begin = Instant::now();
    let (is_done, out, error) = exit_command(&arguments, "  Exit my validator \n");
    assert!(is_done, "{error}");
    assert!(out.is_empty());
    assert!(
        error.contains("WARNING: an exit can't be undone"),
        "{error}"
    );
    let world = shared.lock().unwrap();
    let mut indices: Vec<u64> = world
        .taken
        .iter()
        .map(|exit| exit.validator_index)
        .collect();
    indices.sort();
    assert_eq!(indices, [0, 1, 2]);
    for exit in &world.taken {
        assert!(exit.epoch >= EPOCHS && exit.epoch <= EPOCHS + 1);
    }
    assert_eq!(world.signed, 1);
    // It waited for each, and said when it leaves.
    assert_eq!(error.matches("leaves in epoch").count(), 3, "{error}");
    assert!(error.contains("keep it running"));
    assert!(begin.elapsed() < Duration::from_secs(20));
}

#[test]
fn exits_signed_to_keep() {
    let base = folder("exits-kept");
    let password = format!("{base}/password.txt");
    let mut young = known(FIRST + 1);
    young.activation = EPOCHS;
    let shared = world(vec![known(FIRST), young]);
    let node = node(shared.clone());
    let arguments = with(
        node,
        &[
            "--keystore",
            &keystore(&base, FIRST),
            "--keystore",
            &keystore(&base, FIRST + 1),
            "--password-file",
            &password,
            "--epoch",
            "20",
            "--presign",
        ],
    );
    let (is_done, out, error) = exit_command(&arguments, "");
    assert!(is_done, "{error}");
    assert!(shared.lock().unwrap().taken.is_empty());
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    // Each can be sent later as it is.
    let mut world = shared.lock().unwrap();
    world.genesis -= 11 * SLOTS_PER_EPOCH * SLOT / 1000;
    for (index, line) in lines.iter().enumerate() {
        let exit = is_signed(&world, line.as_bytes()).unwrap();
        assert_eq!((exit.validator_index, exit.epoch), (index as u64, 20));
    }
}

/// A port that was free a moment ago.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Asks the key manager, and gives the status and the body of its answer.
fn call(port: u16, method: &str, path: &str, token: &str, body: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).ok()?;
    let answer = String::from_utf8(answer).ok()?;
    let status = answer.split(' ').nth(1)?.parse().ok()?;
    Some((status, answer.split_once("\r\n\r\n")?.1.to_string()))
}

#[test]
fn the_key_manager_signs_exits() {
    let base = folder("exits-manager");
    let shared = world(vec![known(FIRST), known(FIRST + 1)]);
    let node = node(shared.clone());
    let signer = signer(shared.clone(), vec![FIRST + 1]);
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    keystore(&keys, FIRST);
    fs::create_dir_all(&passwords).unwrap();
    fs::rename(
        format!("{keys}/password.txt"),
        format!("{passwords}/{FIRST}.txt"),
    )
    .unwrap();
    let port = free_port();
    let token_path = format!("{base}/token");
    fs::create_dir_all(&base).unwrap();
    fs::write(&token_path, "secret").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let url = format!("http://127.0.0.1:{signer}");
    {
        let (base, url, token_path) = (base.clone(), url.clone(), token_path.clone());
        std::thread::spawn(move || {
            let nodes = format!("http://127.0.0.1:{node}");
            let ended = run(&Settings {
                nodes: &nodes,
                folder: &format!("{base}/data"),
                keystores: &keys,
                passwords: &passwords,
                defaults: Defaults {
                    fee_recipient: OURS,
                    gas_limit: 60_000_000,
                    graffiti: [6; 32],
                },
                signer: Signer {
                    url: Some(&url),
                    keys: Some(vec![secret(FIRST + 1).public_key().to_bytes()]),
                    timeout_ms: 2000,
                },
                manager: Some(Manager {
                    address: "127.0.0.1",
                    port,
                    token_path: Some(&token_path),
                }),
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
    }
    let path = |number: u8, query: &str| {
        format!("/eth/v1/validator/{}/voluntary_exit{query}", pubkey(number))
    };
    let begin = Instant::now();
    let answer = loop {
        if let Some(answer) = call(port, "POST", &path(FIRST, ""), "secret", "") {
            break answer;
        }
        assert!(begin.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    };
    let read = |text: &str| -> Json { json::parse(text.as_bytes()).unwrap() };
    assert_eq!(answer.0, 200, "{}", answer.1);
    let whole = read(&answer.1);
    let data = json::write(whole.get("data").unwrap());
    let world = shared.lock().unwrap();
    let exit = is_signed(&world, data.as_bytes()).unwrap();
    let epoch = current(&world);
    drop(world);
    assert_eq!(exit.validator_index, 0);
    assert!(exit.epoch == epoch || exit.epoch + 1 == epoch);

    // The remote key, for an epoch that is still to come.
    let answer = call(port, "POST", &path(FIRST + 1, "?epoch=99"), "secret", "").unwrap();
    assert_eq!(answer.0, 200, "{}", answer.1);
    let whole = read(&answer.1);
    let data = json::write(whole.get("data").unwrap());
    let world = shared.lock().unwrap();
    let exit = is_signed(&world, data.as_bytes()).unwrap();
    assert_eq!((exit.validator_index, exit.epoch), (1, 99));
    assert_eq!(world.signed, 1);
    // Nothing was sent to the node.
    assert!(world.taken.is_empty());
    drop(world);

    let refused = [
        ("POST", path(130, ""), "secret", 404),
        ("POST", path(FIRST, "?epoch=x"), "secret", 400),
        ("GET", path(FIRST, ""), "secret", 405),
        ("POST", path(FIRST, ""), "wrong", 403),
    ];
    for (method, path, token, status) in refused {
        let answer = call(port, method, &path, token, "").unwrap();
        assert_eq!(answer.0, status, "{method} {path}: {}", answer.1);
    }
    // A key that the program has, of a validator that the chain doesn't know yet.
    shared.lock().unwrap().validators.remove(0);
    let answer = call(port, "POST", &path(FIRST, ""), "secret", "").unwrap();
    assert_eq!(answer.0, 404, "{}", answer.1);
}
