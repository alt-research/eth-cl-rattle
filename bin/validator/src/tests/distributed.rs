// The whole program with `--distributed`, behind middleware that is made up here. The keys of
// four validators are split into four shares each, of which any three can sign for the key:
// the program has the first operator's shares, and the middleware has the others' and combines
// what three of them sign, with real BLS, as Charon does. Epoch by epoch, it combines the
// selection proofs well, late, wrongly, or not at all. Only a combined proof may decide who
// aggregates, nothing may wait for the middleware but aggregates, and a block that comes with
// the combined randao reveal is signed.

use super::folder;
use super::hostile::{AGE, OURS, SLOT, SLOTS_PER_EPOCH, bytes, query, vote_data};
use crate::running::{Settings, Signer, run};
use beacon_api::to_json;
use bls::{Field, Fr, G2Affine, PublicKey, Ring, SecretKey, verify};
use json::{Json, to_hex};
use keystore::{Derivation, Keystore, Random};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use types::network::{AggregateAndProof, SyncCommitteeContribution};
use types::{BeaconBlock, Fork, SignedBeaconBlock, Ssz};
use validator_core::answers::{read_aggregate, read_spec};
use validator_core::per_key::Defaults;
use validator_core::signing::{Chain, is_aggregator};

const VALIDATORS: [u64; 4] = [1, 2, 3, 4];
/// The operators, whose shares are the polynomial's values at these places.
const OPERATORS: [u64; 4] = [1, 2, 3, 4];
/// The program is the first operator, and the middleware takes the second and third with it.
const OTHERS: [u64; 2] = [2, 3];
const HEAD: [u8; 32] = [9; 32];

fn now() -> u64 {
    UNIX_EPOCH.elapsed().unwrap().as_millis() as u64
}

/// The polynomial of a validator's key: its value at 0 is the key, and any three values give it.
fn share(validator: u64, operator: u64) -> Fr {
    let x = Fr::from_u64(operator);
    let terms = [
        Fr::from_u64(1000 * validator + 7),
        Fr::from_u64(validator + 11),
        Fr::from_u64(validator + 23),
    ];
    let mut value = Fr::ZERO;
    let mut power = Fr::ONE;
    for term in terms {
        value = value.add(&term.mul(&power));
        power = power.mul(&x);
    }
    value
}

fn secret(validator: u64, operator: u64) -> SecretKey {
    SecretKey::from_bytes(&share(validator, operator).to_bytes()).unwrap()
}

fn master(validator: u64) -> SecretKey {
    SecretKey::from_bytes(&Fr::from_u64(1000 * validator + 7).to_bytes()).unwrap()
}

/// The key of the program's share, as Charon shows it to its validator client.
fn ours(validator: u64) -> [u8; 48] {
    secret(validator, 1).public_key().to_bytes()
}

/// Combines the signatures of some operators into the key's, by Lagrange's interpolation at 0.
fn combine(parts: &[(u64, [u8; 96])]) -> [u8; 96] {
    let mut sum = G2Affine::infinity().to_jacobian();
    for (i, signature) in parts {
        let mut factor = Fr::ONE;
        for (j, _) in parts {
            if j != i {
                let (xi, xj) = (Fr::from_u64(*i), Fr::from_u64(*j));
                factor = factor.mul(&xj.mul(&xj.sub(&xi).invert()));
            }
        }
        let point = G2Affine::from_bytes(signature).unwrap().to_jacobian();
        sum = sum.add(&point.mul(&factor.number()));
    }
    sum.to_affine().to_bytes()
}

/// What the middleware does with the selection proofs of an epoch.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way {
    Good,
    /// After the time to aggregate in the first slot that was asked about.
    Late,
    /// With proofs for other duties, and the partial ones as they came.
    Wrong,
    /// Holds the request for longer than a slot, and then gives up.
    Silent,
}

fn way(epoch: u64) -> Way {
    match epoch % 4 {
        2 => Way::Good,
        3 => Way::Late,
        0 => Way::Wrong,
        _ => Way::Silent,
    }
}

/// In committees of 32, about half of all proofs choose an aggregator, and in those of 16 all.
fn committee_length(epoch: u64) -> u64 {
    if way(epoch) == Way::Good { 32 } else { 16 }
}

#[derive(Default)]
struct Heard {
    /// What the program published: the path, the body, and when.
    sent: Vec<(String, Vec<u8>, u64)>,
    /// The paths of the requests for selections.
    asked: Vec<String>,
    /// Partial signatures that weren't the share's.
    bad: usize,
}

type Shared = Arc<Mutex<Heard>>;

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

fn chain(genesis: u64) -> Chain {
    let text = settings(genesis, "/eth/v1/config/spec").unwrap();
    Chain {
        spec: read_spec(text.as_bytes()).unwrap(),
        genesis_validators_root: [7; 32],
    }
}

/// An answer: its status, the type of its body, and the body.
type Answer = (u16, &'static str, Vec<u8>);
type Handler = Arc<dyn Fn(&str, &[u8]) -> Answer + Send + Sync>;

/// Serves on a port of its own, which it gives, with a thread for each connection.
fn serve(handler: Handler) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, handler) = (stream.unwrap(), handler.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let path = line.split(' ').nth(1).unwrap().to_string();
                    let mut length = 0;
                    loop {
                        let mut field = String::new();
                        if reader.read_line(&mut field).unwrap_or(0) == 0 {
                            return;
                        }
                        if field.trim().is_empty() {
                            break;
                        }
                        if let Some(value) = field.strip_prefix("Content-Length: ") {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    let (status, kind, answer) = handler(&path, &body);
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nEth-Consensus-Version: fulu\r\n\
                         Eth-Execution-Payload-Blinded: false\r\nContent-Length: {}\r\n\r\n",
                        answer.len()
                    );
                    if stream
                        .write_all(&[head.as_bytes(), &answer].concat())
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn text(value: Option<&Json>) -> String {
    value.unwrap().text().unwrap().to_string()
}

/// A selection that the program sent: the validator, the slot, the part, and the proof.
type Entry = (u64, u64, Option<u64>, [u8; 96]);

fn entries(body: &[u8], is_sync: bool) -> Vec<Entry> {
    let mut found = Vec::new();
    for item in json::parse(body).unwrap().items() {
        let part = if is_sync {
            Some(text(item.get("subcommittee_index")).parse().unwrap())
        } else {
            None
        };
        found.push((
            text(item.get("validator_index")).parse().unwrap(),
            text(item.get("slot")).parse().unwrap(),
            part,
            bytes(&text(item.get("selection_proof"))),
        ));
    }
    found
}

fn selections_answer(entries: &[Entry]) -> Vec<u8> {
    let mut items = Vec::new();
    for (index, slot, part, proof) in entries {
        let part = match part {
            Some(part) => format!(r#""subcommittee_index":"{part}","#),
            None => String::new(),
        };
        items.push(format!(
            r#"{{"validator_index":"{index}","slot":"{slot}",{part}"selection_proof":"{}"}}"#,
            to_hex(proof)
        ));
    }
    format!(r#"{{"data":[{}]}}"#, items.join(",")).into_bytes()
}

/// The middleware's own partial signatures of a root, combined with the program's.
fn combined_with(validator: u64, ours: &[u8; 96], root: &[u8]) -> [u8; 96] {
    let mut parts = vec![(1, *ours)];
    for operator in OTHERS {
        parts.push((operator, secret(validator, operator).sign(root).to_bytes()));
    }
    combine(&parts)
}

/// The aggregate of a slot's votes, as the node gives it.
fn aggregate_text(slot: u64) -> String {
    let epoch = slot / SLOTS_PER_EPOCH;
    let data = vote_data(slot, epoch - 1, epoch, 1);
    let data = &data[8..data.len() - 1];
    format!(
        r#"{{"version":"fulu","data":{{"aggregation_bits":"0x0b","committee_bits":"0x01","data":{data},"signature":"{}"}}}}"#,
        to_hex(&[0xc0; 96])
    )
}

/// Middleware in front of a node, which itself answers everything.
fn middleware(genesis: u64, heard: Shared) -> u16 {
    let chain = chain(genesis);
    let start = genesis * 1000;
    let s = chain.spec.at(Fork::Fulu);
    let first_slot = |epoch: u64| epoch * SLOTS_PER_EPOCH;
    let ok = |text: String| (200, "application/json", text.into_bytes());
    serve(Arc::new(move |path, body| {
        if let Some(text) = settings(genesis, path) {
            return ok(text);
        }
        let current = (now() - start) / SLOT / SLOTS_PER_EPOCH;
        let root = to_hex(&HEAD);
        if path.ends_with("/head/validators") {
            let known: Vec<String> = VALIDATORS
                .iter()
                .map(|index| {
                    format!(
                        r#"{{"index":"{index}","status":"active_ongoing","validator":{{"pubkey":"{}"}}}}"#,
                        to_hex(&ours(*index))
                    )
                })
                .collect();
            return ok(format!(r#"{{"data":[{}]}}"#, known.join(",")));
        }
        if let Some(epoch) = path.strip_prefix("/eth/v1/validator/duties/attester/") {
            let epoch: u64 = epoch.parse().unwrap();
            let length = committee_length(epoch);
            let duties: Vec<String> = VALIDATORS
                .iter()
                .map(|index| {
                    format!(
                        r#"{{"pubkey":"{}","validator_index":"{index}","committee_index":"0","committee_length":"{length}",
                        "committees_at_slot":"1","validator_committee_index":"{index}","slot":"{}"}}"#,
                        to_hex(&ours(*index)),
                        first_slot(epoch) + index
                    )
                })
                .collect();
            return ok(format!(
                r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{}]}}"#,
                duties.join(",")
            ));
        }
        if let Some(epoch) = path.strip_prefix("/eth/v1/validator/duties/proposer/") {
            let epoch: u64 = epoch.parse().unwrap();
            return ok(format!(
                r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{{"pubkey":"{}","validator_index":"1","slot":"{}"}}]}}"#,
                to_hex(&ours(1)),
                first_slot(epoch) + 6
            ));
        }
        if path.starts_with("/eth/v1/validator/duties/sync/") {
            let duties: Vec<String> = VALIDATORS
                .iter()
                .map(|index| {
                    format!(
                        r#"{{"pubkey":"{}","validator_index":"{index}","validator_sync_committee_indices":["{}"]}}"#,
                        to_hex(&ours(*index)),
                        (index - 1) * 8
                    )
                })
                .collect();
            return ok(format!(
                r#"{{"execution_optimistic":false,"data":[{}]}}"#,
                duties.join(",")
            ));
        }
        if path.starts_with("/eth/v1/validator/attestation_data") {
            let slot: u64 = query(path, "slot").parse().unwrap();
            let epoch = slot / SLOTS_PER_EPOCH;
            return ok(vote_data(slot, epoch - 1, epoch, 1));
        }
        if path.starts_with("/eth/v1/beacon/blocks/head/root") {
            return ok(format!(
                r#"{{"execution_optimistic":false,"data":{{"root":"{root}"}}}}"#
            ));
        }
        if path.starts_with("/eth/v2/validator/aggregate_attestation") {
            return ok(aggregate_text(query(path, "slot").parse().unwrap()));
        }
        if path.starts_with("/eth/v1/validator/sync_committee_contribution") {
            let mut contribution = SyncCommitteeContribution::zero(&s);
            contribution.slot = query(path, "slot").parse().unwrap();
            contribution.subcommittee_index = query(path, "subcommittee_index").parse().unwrap();
            contribution.beacon_block_root = HEAD;
            contribution.aggregation_bits.set(0, true);
            let data = String::from_utf8(to_json(&s, &contribution)).unwrap();
            return ok(format!(r#"{{"data":{data}}}"#));
        }
        if path.starts_with("/eth/v3/validator/blocks/") {
            // As Charon: the randao reveal is combined, and the block comes in JSON only.
            let slot: u64 = path.split(['/', '?']).nth(5).unwrap().parse().unwrap();
            let randao: [u8; 96] = bytes(&query(path, "randao_reveal"));
            let signing_root = *chain.randao(slot).signing_root();
            let key = PublicKey::from_bytes(&ours(1)).unwrap();
            if !verify(&key, &signing_root, &randao) {
                heard.lock().unwrap().bad += 1;
                return (400, "application/json", b"{}".to_vec());
            }
            let mut block = BeaconBlock::zero(&s);
            block.slot = slot;
            block.proposer_index = 1;
            block.body.randao_reveal = combined_with(1, &randao, &signing_root);
            block.body.execution_payload.fee_recipient = OURS;
            let block = String::from_utf8(to_json(&s, &block)).unwrap();
            return ok(format!(
                r#"{{"version":"fulu","execution_payload_blinded":false,"execution_payload_value":"1",
                "consensus_block_value":"1","data":{{"block":{block},"kzg_proofs":[],"blobs":[]}}}}"#
            ));
        }
        if path.starts_with("/eth/v1/events") {
            return (404, "application/json", Vec::new());
        }
        let is_sync = path == "/eth/v1/validator/sync_committee_selections";
        if is_sync || path == "/eth/v1/validator/beacon_committee_selections" {
            heard.lock().unwrap().asked.push(path.to_string());
            let asked = entries(body, is_sync);
            // As Charon, each partial proof is checked against the share.
            let mut good = Vec::new();
            for (index, slot, part, proof) in &asked {
                let root = match part {
                    Some(part) => *chain.sync_selection(*slot, *part).signing_root(),
                    None => *chain.selection(*slot).signing_root(),
                };
                let key = PublicKey::from_bytes(&ours(*index)).unwrap();
                if !verify(&key, &root, proof) {
                    heard.lock().unwrap().bad += 1;
                    return (500, "application/json", b"{}".to_vec());
                }
                good.push((*index, *slot, *part, combined_with(*index, proof, &root)));
            }
            let Some(earliest) = asked.iter().map(|(_, slot, _, _)| *slot).min() else {
                return ok(r#"{"data":[]}"#.to_string());
            };
            let epoch = earliest / SLOTS_PER_EPOCH;
            match way(epoch) {
                Way::Good => {}
                Way::Late if !is_sync && epoch > current => {
                    // The others haven't looked ahead.
                    return (408, "application/json", b"{}".to_vec());
                }
                Way::Late => {
                    let moment = start + earliest * SLOT + SLOT * 2 / 3 + 150;
                    std::thread::sleep(Duration::from_millis(moment.saturating_sub(now())));
                }
                Way::Wrong => {
                    let mut wrong = Vec::new();
                    for (index, slot, part, proof) in &good {
                        wrong.push((*index, slot + 1, *part, *proof));
                        wrong.push((index + 10, *slot, *part, *proof));
                    }
                    wrong.extend(asked.iter().copied());
                    return (200, "application/json", selections_answer(&wrong));
                }
                Way::Silent => {
                    std::thread::sleep(Duration::from_millis(3 * SLOT));
                    return (408, "application/json", b"{}".to_vec());
                }
            }
            return (200, "application/json", selections_answer(&good));
        }
        heard
            .lock()
            .unwrap()
            .sent
            .push((path.to_string(), body.to_vec(), now()));
        (200, "application/json", Vec::new())
    }))
}

fn write_keystores(keys: &str, passwords: &str) {
    fs::create_dir_all(keys).unwrap();
    fs::create_dir_all(passwords).unwrap();
    for validator in VALIDATORS {
        let derivation = Derivation::Pbkdf2 {
            rounds: 2,
            salt: vec![1; 32],
        };
        let random = Random {
            salt: [1; 32],
            start: [2; 16],
            uuid: [validator as u8; 16],
        };
        let secret = share(validator, 1).to_bytes();
        let keystore = Keystore::seal_with(&secret, "a password", "", derivation, &random).unwrap();
        fs::write(format!("{keys}/share-{validator}.json"), keystore.to_json()).unwrap();
        fs::write(format!("{passwords}/share-{validator}.txt"), "a password\n").unwrap();
    }
}

/// Runs the program behind the middleware for some time, and gives what was heard.
fn run_behind_middleware(name: &str, distributed: bool, epochs: u64) -> (u64, u64, Heard) {
    let base = folder(name);
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    write_keystores(&keys, &passwords);
    let genesis = (now() - AGE * SLOT) / 1000;
    let heard: Shared = Arc::default();
    let port = middleware(genesis, heard.clone());
    let data = format!("{base}/data");
    std::thread::spawn(move || {
        let nodes = format!("http://127.0.0.1:{port}");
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
            distributed,
        });
        eprintln!("it has ended: {ended:?}");
    });
    // Until the end of the epochs, from the start of the next whole one.
    let start = genesis * 1000;
    let next = ((now() - start) / SLOT / SLOTS_PER_EPOCH + 1) * SLOTS_PER_EPOCH;
    let end = start + (next + epochs * SLOTS_PER_EPOCH) * SLOT;
    std::thread::sleep(Duration::from_millis(end - now()));
    let heard = std::mem::take(&mut *heard.lock().unwrap());
    (genesis, next / SLOTS_PER_EPOCH, heard)
}

#[test]
fn three_of_four_shares_sign_for_the_key() {
    let message = [5; 32];
    let mut signatures = Vec::new();
    for operator in OPERATORS {
        signatures.push((operator, secret(2, operator).sign(&message).to_bytes()));
    }
    let wanted = master(2).sign(&message).to_bytes();
    for left_out in 0..4 {
        let mut three = signatures.clone();
        three.remove(left_out);
        assert_eq!(combine(&three), wanted);
    }
    assert_ne!(combine(&signatures[..2]), wanted);
    let key = master(2).public_key();
    assert!(verify(&key, &message, &combine(&signatures[1..])));
}

#[test]
fn shares_aggregate_by_the_combined_proofs() {
    let (genesis, first_epoch, heard) = run_behind_middleware("distributed", true, 4);
    let chain = chain(genesis);
    let start = genesis * 1000;
    println!(
        "from epoch {first_epoch}, asked {} times",
        heard.asked.len()
    );
    assert_eq!(heard.bad, 0, "a partial signature wasn't the share's");

    let mut votes: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut aggregated = HashSet::new();
    let mut sync_messages: HashMap<u64, usize> = HashMap::new();
    let mut contributed: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut blocks = Vec::new();
    let mut delayed = Vec::new();
    for (path, body, time) in &heard.sent {
        let late = time - start;
        match path.as_str() {
            "/eth/v2/beacon/pool/attestations" => {
                for vote in json::parse(body).unwrap().items() {
                    let index: u64 = text(vote.get("attester_index")).parse().unwrap();
                    let slot: u64 = text(vote.get("data").unwrap().get("slot")).parse().unwrap();
                    if late - slot * SLOT >= SLOT / 3 + 150 {
                        delayed.push((slot, late - slot * SLOT));
                    }
                    votes.entry(slot / SLOTS_PER_EPOCH).or_default().push(index);
                }
            }
            "/eth/v2/validator/aggregate_and_proofs" => {
                for signed in json::parse(body).unwrap().items() {
                    let message = signed.get("message").unwrap();
                    let index: u64 = text(message.get("aggregator_index")).parse().unwrap();
                    let proof: [u8; 96] = bytes(&text(message.get("selection_proof")));
                    let slot: u64 = text(
                        message
                            .get("aggregate")
                            .unwrap()
                            .get("data")
                            .unwrap()
                            .get("slot"),
                    )
                    .parse()
                    .unwrap();
                    // The proof is the validator's, and so the aggregate counts.
                    let root = chain.selection(slot).signing_root().to_vec();
                    assert!(
                        verify(&master(index).public_key(), &root, &proof),
                        "{index} {slot}"
                    );
                    // And the program signed it with its share, as the node gave it.
                    let s = chain.spec_at(slot);
                    let aggregate = read_aggregate(&s, aggregate_text(slot).as_bytes()).unwrap();
                    let whole = AggregateAndProof {
                        aggregator_index: index,
                        aggregate,
                        selection_proof: proof,
                    };
                    let signature: [u8; 96] = bytes(&text(signed.get("signature")));
                    let key = PublicKey::from_bytes(&ours(index)).unwrap();
                    assert!(verify(
                        &key,
                        chain.aggregate(&whole).signing_root(),
                        &signature
                    ));
                    aggregated.insert((index, slot));
                }
            }
            "/eth/v1/beacon/pool/sync_committees" => {
                for message in json::parse(body).unwrap().items() {
                    let slot: u64 = text(message.get("slot")).parse().unwrap();
                    if late - slot * SLOT >= SLOT / 3 + 150 {
                        delayed.push((slot, late - slot * SLOT));
                    }
                    *sync_messages.entry(slot).or_default() += 1;
                }
            }
            "/eth/v1/validator/contribution_and_proofs" => {
                for signed in json::parse(body).unwrap().items() {
                    let message = signed.get("message").unwrap();
                    let index: u64 = text(message.get("aggregator_index")).parse().unwrap();
                    let proof: [u8; 96] = bytes(&text(message.get("selection_proof")));
                    let contribution = message.get("contribution").unwrap();
                    let slot: u64 = text(contribution.get("slot")).parse().unwrap();
                    let part: u64 = text(contribution.get("subcommittee_index"))
                        .parse()
                        .unwrap();
                    assert_eq!(part, index - 1);
                    assert!(late - slot * SLOT < SLOT, "slot {slot}: {late}");
                    let root = chain.sync_selection(slot, part).signing_root().to_vec();
                    assert!(
                        verify(&master(index).public_key(), &root, &proof),
                        "{index} {slot}"
                    );
                    contributed.entry(slot).or_default().push(index);
                }
            }
            "/eth/v2/beacon/blocks" => {
                let s = chain.spec_at(0);
                let end = u32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
                let signed = SignedBeaconBlock::read(&s, &body[12..end]).unwrap();
                let block = &signed.message;
                // With the randao reveal of the key, which the middleware combined.
                let root = chain.randao(block.slot).signing_root().to_vec();
                assert!(verify(
                    &master(1).public_key(),
                    &root,
                    &block.body.randao_reveal
                ));
                blocks.push(block.slot);
            }
            _ => {}
        }
    }
    // Votes and sync messages never wait for the middleware, or all in two of the epochs would be
    // late. One or two may be on a busy machine.
    assert!(delayed.len() <= 2, "slots and milliseconds: {delayed:?}");
    println!("aggregated {aggregated:?}");
    println!("contributed {contributed:?}");
    println!("blocks {blocks:?}");

    let mut disagree = 0;
    for epoch in first_epoch..first_epoch + 4 {
        // All vote, whatever the middleware does.
        let mut voted = votes.get(&epoch).cloned().unwrap_or_default();
        voted.sort();
        assert_eq!(voted, VALIDATORS, "epoch {epoch}");
        // Blocks too.
        assert!(
            blocks.contains(&(epoch * SLOTS_PER_EPOCH + 6)),
            "epoch {epoch}"
        );
        for index in VALIDATORS {
            let slot = epoch * SLOTS_PER_EPOCH + index;
            let root = chain.selection(slot).signing_root().to_vec();
            let combined = master(index).sign(&root).to_bytes();
            let partial = secret(index, 1).sign(&root).to_bytes();
            let length = committee_length(epoch);
            let wanted = match way(epoch) {
                Way::Good => is_aggregator(length, &combined),
                // The answer came after the time to aggregate in the first slot.
                Way::Late => slot != epoch * SLOTS_PER_EPOCH + 1,
                Way::Wrong | Way::Silent => false,
            };
            if way(epoch) == Way::Good && is_aggregator(length, &partial) != wanted {
                disagree += 1;
            }
            assert_eq!(
                aggregated.contains(&(index, slot)),
                wanted,
                "{:?}: {index} in slot {slot}",
                way(epoch)
            );
        }
        for slot in epoch * SLOTS_PER_EPOCH..(epoch + 1) * SLOTS_PER_EPOCH {
            assert_eq!(sync_messages.get(&slot), Some(&4), "slot {slot}");
            let mut parts = contributed.get(&slot).cloned().unwrap_or_default();
            parts.sort();
            // In the minimal preset, every proof chooses, so all contribute if the proofs come,
            // even after contributions were due.
            let wanted: &[u64] = match way(epoch) {
                Way::Good | Way::Late => &VALIDATORS,
                Way::Wrong | Way::Silent => &[],
            };
            assert_eq!(parts, wanted, "{:?}: slot {slot}", way(epoch));
        }
    }
    // The partial proofs would have chosen others.
    assert!(disagree > 0);
}

#[test]
fn without_the_option_nothing_goes_to_middleware() {
    let (genesis, _, heard) = run_behind_middleware("not-distributed", false, 1);
    let chain = chain(genesis);
    assert!(heard.asked.is_empty(), "{:?}", heard.asked);
    let mut aggregates = 0;
    for (path, body, _) in &heard.sent {
        if path == "/eth/v2/validator/aggregate_and_proofs" {
            for signed in json::parse(body).unwrap().items() {
                let message = signed.get("message").unwrap();
                let index: u64 = text(message.get("aggregator_index")).parse().unwrap();
                let proof: [u8; 96] = bytes(&text(message.get("selection_proof")));
                let slot: u64 = text(
                    message
                        .get("aggregate")
                        .unwrap()
                        .get("data")
                        .unwrap()
                        .get("slot"),
                )
                .parse()
                .unwrap();
                // The share's own proof, as without middleware.
                let root = chain.selection(slot).signing_root().to_vec();
                assert!(verify(
                    &PublicKey::from_bytes(&ours(index)).unwrap(),
                    &root,
                    &proof
                ));
                aggregates += 1;
            }
        }
        // A block in JSON isn't taken without the option.
        assert_ne!(path, "/eth/v2/beacon/blocks");
    }
    assert!(aggregates > 0);
}
