// The whole program against a node that is made up here, while the network goes from Heze to
// Izar, and the validator from its BLS key to its post-quantum one.

use super::hostile::{AGE, OURS, SLOT, SLOTS_PER_EPOCH, bytes, query, serve, write_keystore};
use super::{folder, unlocked};
use crate::counter::Counter;
use crate::keeper::{Keeper, Start};
use crate::keys::{KEY_CACHE, Keys, VRF_CACHE};
use crate::making::{Wish, make};
use crate::registering;
use crate::running::{Settings, Signer, run};
use bls::SecretKey;
use json::{Json, to_hex};
use keystore::{Derivation, Keystore, PqSecrets, Random, pq_name};
use std::fs;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use types::{
    AttestationData, BeaconBlock, Checkpoint, ExecutionPayloadEnvelope, Fork,
    PayloadAttestationData, PqPubkey, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz,
    encode,
};
use validator_core::bodies;
use validator_core::leaves::Leaves;
use validator_core::per_key::Defaults;
use validator_core::post_quantum::{deposit, message, registration_root};
use validator_core::signing::Chain;

/// The first epoch of Izar is the one after that in which the program starts.
const FORK: u64 = AGE / SLOTS_PER_EPOCH + 1;
const FIRST: u64 = FORK * SLOTS_PER_EPOCH;
const NETWORK: [u8; 32] = [7; 32];
const PROOFS: [u8; 48] = [4; 48];
const BLOB: [u8; 200] = [5; 200];
/// The length of a slot here, in milliseconds. In Izar's first slot, a key signs several messages
/// one after the other, and each takes a search. So a slot has room for forty signatures at the
/// speed that the machine has beside all that runs on it.
fn slot_ms() -> u64 {
    static LENGTH: LazyLock<u64> = LazyLock::new(|| {
        let mut key = xmss::Key::generate(&[3; 32], 6).unwrap();
        let start = Instant::now();
        for leaf in 0..40 {
            key.sign(leaf, &message(&[leaf as u8; 32])).unwrap();
        }
        let length = start.elapsed().as_millis() as u64;
        eprintln!("forty signatures take {length} ms");
        length.clamp(SLOT, 5000)
    });
    *LENGTH
}

/// How many leaves the keys of these tests have.
const LEAVES: u64 = 1024;

/// Something that the program has sent, and when, in milliseconds since the genesis.
struct Sent {
    path: String,
    head: String,
    body: Vec<u8>,
    time: u64,
}

/// A validator's keys from Izar on, made from one byte. The key has few leaves, and of the tree
/// of secrets only the first part is real, since whole ones take hours.
fn new_keys(seed: u8) -> (xmss::Key, vrf::Tree, PqSecrets) {
    let (key_seed, vrf_seed) = ([seed; 32], [seed ^ 128; 32]);
    let key = xmss::Key::generate(&key_seed, 10).unwrap();
    let mut parts = vec![[7; 40]; vrf::parts(vrf::DEPTH) as usize];
    parts[0] = vrf::part(&vrf_seed, vrf::DEPTH, 0).unwrap();
    let tree = vrf::Tree::from_parts(&vrf_seed, vrf::DEPTH, &parts).unwrap();
    let secrets = PqSecrets {
        key_seed,
        vrf_seed,
        public_key: key.public_key(),
        vrf_root: tree.root(),
    };
    (key, tree, secrets)
}

/// Writes them as `NAME.json`, with the caches beside it.
fn write_keys(folder: &str, passwords: &str, name: &str, seed: u8) -> (PqPubkey, vrf::Tree) {
    let (key, tree, secrets) = new_keys(seed);
    let derivation = Derivation::Pbkdf2 {
        rounds: 2,
        salt: vec![1; 32],
    };
    let random = Random {
        salt: [1; 32],
        start: [2; 16],
        uuid: [3; 16],
    };
    let keystore = Keystore::seal_pq_with(&secrets, "another one", derivation, &random).unwrap();
    fs::create_dir_all(folder).unwrap();
    fs::create_dir_all(passwords).unwrap();
    fs::write(format!("{folder}/{name}.json"), keystore.to_json()).unwrap();
    fs::write(format!("{folder}/{name}.{KEY_CACHE}"), key.cache()).unwrap();
    fs::write(format!("{folder}/{name}.{VRF_CACHE}"), tree.cache()).unwrap();
    fs::write(format!("{passwords}/{name}"), "another one").unwrap();
    (secrets.public_key, tree)
}

/// Counts new keys in a data folder.
fn count(folder: &str, keys: &[PqPubkey]) {
    fs::create_dir_all(folder).unwrap();
    let mut counter = Counter::open(folder, &NETWORK, &[]).unwrap();
    for key in keys {
        counter.add(key, LEAVES).unwrap();
    }
}

/// A block of Izar with its payload, a proof and a blob. That of the second slot of an epoch
/// reveals something else than its proposer wants.
fn new_block(path: &str) -> Vec<u8> {
    let slot: u64 = path.split(['/', '?']).nth(5).unwrap().parse().unwrap();
    let s = Spec::minimal(if slot < FIRST { Fork::Heze } else { Fork::Izar });
    let mut envelope = ExecutionPayloadEnvelope::zero(&s);
    envelope.payload.slot_number = slot;
    envelope.payload.fee_recipient = OURS;
    envelope.payload.block_hash = [6; 32];
    envelope.builder_index = u64::MAX;
    let mut block = BeaconBlock::zero(&s);
    block.slot = slot;
    block.proposer_index = 9;
    let reveal = query(path, "randao_reveal");
    if slot < FIRST {
        block.body.randao_reveal = bytes(&reveal);
    } else {
        let proof = json::hex(&reveal).unwrap();
        block.body.vrf_reveal = Ssz::read(&s, &proof).unwrap();
        if slot % SLOTS_PER_EPOCH == 1 {
            block.body.vrf_reveal[0][0] ^= 1;
        }
    }
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.builder_index = u64::MAX;
    bid.block_hash = [6; 32];
    bid.execution_requests_root = envelope.execution_requests.root(&s);
    envelope.beacon_block_root = block.root(&s);
    let parts = [
        encode(&s, &block),
        encode(&s, &envelope),
        PROOFS.to_vec(),
        BLOB.to_vec(),
    ];
    let mut out = Vec::new();
    let mut place = 16;
    for part in &parts {
        out.extend_from_slice(&(place as u32).to_le_bytes());
        place += part.len();
    }
    out.extend(parts.concat());
    out
}

/// What the validator votes for in a slot.
fn vote(slot: u64) -> AttestationData {
    let epoch = slot / SLOTS_PER_EPOCH;
    let at = |epoch| Checkpoint {
        epoch,
        root: [2; 32],
    };
    AttestationData {
        slot,
        index: 0,
        beacon_block_root: [2; 32],
        source: at(epoch - 1),
        target: at(epoch),
    }
}

/// The same validator in each slot of an epoch. From Izar on, it has its other key.
fn duties(path: &str, old: &str, new: &str, more: &str) -> String {
    let epoch: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
    let pubkey = if epoch < FORK { old } else { new };
    let first = epoch * SLOTS_PER_EPOCH;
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

fn settings<'a>(node: &'a str, data: &'a str, keys: &'a str, passwords: &'a str) -> Settings<'a> {
    Settings {
        nodes: node,
        folder: data,
        keystores: keys,
        passwords,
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
        threads: 2,
        tls: Default::default(),
        distributed: false,
    }
}

#[test]
fn a_validator_goes_into_izar() {
    let base = folder("izar");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let data = format!("{base}/data");
    let old = write_keystore(&keys, &passwords);
    let (public_key, tree) = write_keys(&keys, &passwords, "two", 5);
    count(&data, &[public_key]);
    let new = to_hex(&public_key);
    let now = || UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    let age = AGE * slot_ms();
    let genesis = (now() - age) / 1000;
    let sent: Arc<Mutex<Vec<Sent>>> = Arc::default();
    let (record, names) = (sent.clone(), (old.clone(), new.clone()));
    let node = serve(Arc::new(move |path, body, head| {
        let (old, new) = &names;
        let time = now() - genesis * 1000;
        let is_izar = time / slot_ms() >= FIRST;
        let text = if path == "/eth/v1/beacon/genesis" {
            format!(
                r#"{{"data":{{"genesis_time":"{genesis}","genesis_validators_root":"{}","genesis_fork_version":"0x00000001"}}}}"#,
                to_hex(&NETWORK)
            )
        } else if path == "/eth/v1/config/spec" {
            format!(
                r#"{{"data":{{"PRESET_BASE":"minimal","SLOT_DURATION_MS":"{}","ALTAIR_FORK_EPOCH":"0",
                "BELLATRIX_FORK_EPOCH":"0","CAPELLA_FORK_EPOCH":"0","DENEB_FORK_EPOCH":"0",
                "ELECTRA_FORK_EPOCH":"0","FULU_FORK_EPOCH":"0","GLOAS_FORK_EPOCH":"0",
                "HEZE_FORK_EPOCH":"0","IZAR_FORK_EPOCH":"{FORK}"}}}}"#,
                slot_ms()
            )
        } else if path == "/eth/v1/node/syncing" {
            r#"{"data":{"head_slot":"1","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#
                .to_string()
        } else if path.ends_with("/head/validators") {
            // Each key is asked for only when the chain knows it by that name.
            let asked = String::from_utf8(body.to_vec()).unwrap();
            let name = if asked.contains(old.as_str()) {
                old
            } else {
                new
            };
            assert!(
                asked.contains(name.as_str())
                    && !(asked.contains(old.as_str()) && asked.contains(new.as_str()))
            );
            if (name == new) != is_izar {
                return (400, b"no such name".to_vec());
            }
            format!(
                r#"{{"data":[{{"index":"9","status":"active_ongoing","validator":{{"pubkey":"{name}"}}}}]}}"#
            )
        } else if path.starts_with("/eth/v1/validator/duties/attester/") {
            let more = r#""committee_index":"0","committee_length":"1000","committees_at_slot":"1","validator_committee_index":"3","#;
            duties(path, old, new, more)
        } else if path.contains("/validator/duties/proposer/") || path.contains("/duties/ptc/") {
            duties(path, old, new, "")
        } else if path.starts_with("/eth/v1/validator/duties/sync/") {
            let epoch: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
            assert!(
                epoch < FORK,
                "there are no sync committees in epoch {epoch}"
            );
            r#"{"execution_optimistic":false,"data":[]}"#.to_string()
        } else if path.starts_with("/eth/v1/validator/attestation_data") {
            let data = vote(query(path, "slot").parse().unwrap());
            let at = |point: Checkpoint| {
                format!(
                    r#"{{"epoch":"{}","root":"{}"}}"#,
                    point.epoch,
                    to_hex(&point.root)
                )
            };
            format!(
                r#"{{"data":{{"slot":"{}","index":"0","beacon_block_root":"{}","source":{},"target":{}}}}}"#,
                data.slot,
                to_hex(&data.beacon_block_root),
                at(data.source),
                at(data.target)
            )
        } else if path.starts_with("/eth/v1/validator/payload_attestation_data") {
            format!(
                r#"{{"version":"izar","data":{{"beacon_block_root":"{}","slot":"{}",
                "payload_present":true,"blob_data_available":true}}}}"#,
                to_hex(&[8; 32]),
                query(path, "slot")
            )
        } else if path.starts_with("/eth/v4/validator/blocks/") {
            let fork = if is_izar { "izar" } else { "heze" };
            assert!(head.contains(&format!("Eth-Consensus-Version: {fork}")));
            assert!(body == bodies::builders(100));
            return (200, new_block(path));
        } else if path.starts_with("/eth/v1/events") {
            format!(
                "event: execution_payload_available\ndata: {{\"slot\":\"{}\",\"block_root\":\"{}\"}}\n\n",
                time / slot_ms(),
                to_hex(&[8; 32])
            )
        } else {
            record.lock().unwrap().push(Sent {
                path: path.to_string(),
                head: head.to_string(),
                body: body.to_vec(),
                time,
            });
            String::new()
        };
        (200, text.into_bytes())
    }));

    let folder_of_data = data.clone();
    std::thread::spawn(move || {
        let node = format!("http://127.0.0.1:{node}");
        let ended = run(&settings(&node, &folder_of_data, &keys, &passwords));
        eprintln!("it has ended: {ended:?}");
    });
    // An epoch before the fork at most, and two after it.
    std::thread::sleep(Duration::from_millis(3 * SLOTS_PER_EPOCH * slot_ms()));

    let sent = sent.lock().unwrap();
    let mut spec = Spec::minimal(Fork::Heze);
    spec.epochs[..Fork::Izar.index()].fill(0);
    spec.epochs[Fork::Izar.index()] = FORK;
    let chain = Chain {
        spec,
        genesis_validators_root: NETWORK,
    };
    let mut secret = [0; 32];
    secret[31] = 77;
    let old_key = SecretKey::from_bytes(&secret).unwrap();
    // Checks a signature by the key of its slot, and notes the leaf of a post-quantum one.
    let mut used = Vec::new();
    let mut check = |slot: u64, root: &[u8; 32], signature: &[u8]| {
        if slot < FIRST {
            assert!(signature == old_key.sign(root).to_bytes(), "slot {slot}");
            return;
        }
        assert!(
            xmss::verify(&public_key, &message(root), signature),
            "slot {slot}"
        );
        used.push(xmss::leaf_of(signature).unwrap());
    };
    let to = |path: &'static str| sent.iter().filter(move |sent| sent.path == path);
    let field = |json: &Json, name: &str| json.get(name).and_then(Json::text).unwrap().to_string();

    // One vote in each epoch, and the first one of Izar with the new key.
    let mut votes = Vec::new();
    for one in to("/eth/v2/beacon/pool/attestations") {
        let list = json::parse(&one.body).unwrap();
        let slot: u64 = field(list.items()[0].get("data").unwrap(), "slot")
            .parse()
            .unwrap();
        let root = chain.vote(&[0; 48], &vote(slot)).signing_root;
        let signature = json::hex(&field(&list.items()[0], "signature")).unwrap();
        check(slot, &root, &signature);
        votes.push(slot / SLOTS_PER_EPOCH);
    }
    assert!(votes.contains(&FORK) && votes.contains(&(FORK + 1)));
    assert!(votes.windows(2).all(|two| two[0] < two[1]), "{votes:?}");

    // Blocks reveal the secret of their slot, or they aren't signed.
    let mut roots = Vec::new();
    let mut slots = Vec::new();
    for one in to("/eth/v2/beacon/blocks") {
        let slot = one.time / slot_ms();
        let fork = if slot < FIRST { Fork::Heze } else { Fork::Izar };
        let s = Spec::minimal(fork);
        assert!(
            one.head
                .contains(&format!("Eth-Consensus-Version: {}", fork.name()))
        );
        let signed = SignedBeaconBlock::read(&s, &one.body).unwrap();
        assert_eq!(signed.message.slot, slot);
        let root = chain.block(&[0; 48], &signed.message).signing_root;
        if fork == Fork::Heze {
            check(slot, &root, &signed.signature);
        } else {
            assert_ne!(slot % SLOTS_PER_EPOCH, 1);
            assert!(signed.message.body.vrf_reveal.to_vec() == tree.proof(slot).unwrap());
            check(slot, &root, &signed.pq_signature);
            slots.push(slot);
        }
        roots.push(signed.message.root(&s));
    }
    assert!(slots.contains(&FIRST) && slots.len() >= 10, "{slots:?}");
    // Each of their payloads follows, signed by the same key.
    let mut taken = Vec::new();
    for one in to("/eth/v1/beacon/execution_payload_envelopes") {
        let s = chain.spec_at(one.time / slot_ms());
        let place =
            |i: usize| u32::from_le_bytes(one.body[4 * i..4 * i + 4].try_into().unwrap()) as usize;
        let signed = SignedExecutionPayloadEnvelope::read(&s, &one.body[12..place(1)]).unwrap();
        assert!(one.body[place(1)..place(2)] == PROOFS && one.body[place(2)..] == BLOB);
        let slot = signed.message.payload.slot_number;
        let root = *chain.payload(&signed.message).signing_root();
        let bytes: &[u8] = if slot < FIRST {
            &signed.signature
        } else {
            &signed.pq_signature
        };
        check(slot, &root, bytes);
        taken.push(signed.message.beacon_block_root);
    }
    assert!(taken == roots || taken == roots[..roots.len() - 1]);

    // In each slot, a message about its payload.
    let mut slots = Vec::new();
    for one in to("/eth/v1/beacon/pool/payload_attestations") {
        let list = json::parse(&one.body).unwrap();
        let item = &list.items()[0];
        let slot: u64 = field(item.get("data").unwrap(), "slot").parse().unwrap();
        let data = PayloadAttestationData {
            beacon_block_root: [8; 32],
            slot,
            payload_present: true,
            blob_data_available: true,
        };
        let root = *chain.payload_vote(&data).signing_root();
        check(slot, &root, &json::hex(&field(item, "signature")).unwrap());
        slots.push(slot);
    }
    assert!((FIRST..FIRST + 10).all(|slot| slots.contains(&slot)));

    // Builders hear what the proposer wants, but nothing about the first epoch of Izar.
    let mut preferred = Vec::new();
    for one in to("/eth/v1/validator/proposer_preferences") {
        for item in json::parse(&one.body).unwrap().items() {
            let slot: u64 = field(item.get("message").unwrap(), "proposal_slot")
                .parse()
                .unwrap();
            let wanted = types::network::ProposerPreferences {
                dependent_root: [9; 32],
                proposal_slot: slot,
                validator_index: 9,
                fee_recipient: OURS,
                target_gas_limit: 36_000_000,
            };
            let root = *chain.preferences(&wanted).signing_root();
            check(slot, &root, &json::hex(&field(item, "signature")).unwrap());
            preferred.push(slot / SLOTS_PER_EPOCH);
        }
    }
    assert!(!preferred.contains(&FORK) && preferred.contains(&(FORK + 1)));

    // What Izar doesn't have any more isn't sent.
    let known = [
        "/eth/v2/beacon/pool/attestations",
        "/eth/v2/beacon/blocks",
        "/eth/v1/beacon/execution_payload_envelopes",
        "/eth/v1/beacon/pool/payload_attestations",
        "/eth/v1/validator/proposer_preferences",
        "/eth/v1/validator/prepare_beacon_proposer",
        "/eth/v1/validator/beacon_committee_subscriptions",
    ];
    for one in sent.iter().filter(|one| one.time / slot_ms() >= FIRST) {
        assert!(known.contains(&one.path.as_str()), "{}", one.path);
    }

    // No leaf signed twice, and the disk has all of them as used.
    let count = used.len();
    used.sort();
    used.dedup();
    assert_eq!(used.len(), count);
    let file = fs::read(format!("{data}/leaves.journal")).unwrap();
    let (leaves, _) = Leaves::read(&file, 0).unwrap();
    let next = leaves.next(&public_key).unwrap();
    println!("{count} leaves are used, and the disk says {next}");
    assert!(count >= 40 && u64::from(*used.last().unwrap()) < next);
}

/// What `Keys` says of a folder of keys, and of the counts in a data folder. Other tests start
/// programs, which have a copy of this one's open files for a moment, and with them the locks.
/// So a folder that was just closed may take a while to be free.
fn start(keys: &str, passwords: &str, data: &str) -> Result<Keys, String> {
    let open = || {
        let mut keys = Keys::open(keys, passwords, 2, 1000)?;
        keys.start_post_quantum(data, &NETWORK)?;
        Ok(keys)
    };
    let mut found: Result<Keys, String> = open();
    for _ in 0..100 {
        match &found {
            Err(error) if error.contains("in use by another program") => {}
            _ => break,
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        found = open();
    }
    found
}

#[test]
fn post_quantum_keys_start_only_with_their_counts() {
    let base = folder("counts");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let data = format!("{base}/data");
    let (first, _) = write_keys(&keys, &passwords, "one", 5);
    let failed = |reason: &str| {
        let error = start(&keys, &passwords, &data).err().unwrap();
        assert!(error.contains(reason), "{error}");
    };
    fs::create_dir_all(&data).unwrap();
    failed("leaves.journal is missing");
    count(&data, &[first]);
    let opened = start(&keys, &passwords, &data).unwrap();
    assert_eq!(opened.pubkeys_of(true), [pq_name(&first)]);
    assert!(opened.pubkeys_of(false).is_empty() && opened.prepare().is_empty());
    // The key manager neither sees it nor takes it away.
    assert!(opened.locals().is_empty());
    for is_remote in [false, true] {
        let removed = opened.remove(&[pq_name(&first)], is_remote);
        assert!(removed[0].is_none() && opened.has(&pq_name(&first)));
    }
    drop(opened);
    // A second key that nobody has counted may have signed elsewhere, so none starts.
    let (second, _) = write_keys(&keys, &passwords, "two", 6);
    failed(&format!("doesn't count the key {}", to_hex(&second)));
    count(&data, &[second]);
    assert_eq!(start(&keys, &passwords, &data).unwrap().len(), 2);
    // Their counts move to another folder.
    let other = format!("{base}/other");
    fs::create_dir_all(&other).unwrap();
    let mut counter = Counter::open(&data, &NETWORK, &[first, second]).unwrap();
    let taken = counter.take(&[first, first, second]).unwrap();
    let taken: Vec<u64> = taken
        .into_iter()
        .map(|leaf| leaf.ok().unwrap().index())
        .collect();
    assert_eq!(taken, [0, 1, 0]);
    let text = counter.export().unwrap();
    let mut moved = Counter::open(&other, &NETWORK, &[]).unwrap();
    moved.import(text.as_bytes()).unwrap();
    assert!(moved.next(&first) >= Some(2) && moved.next(&second) >= Some(1));
    drop(moved);
    assert!(start(&keys, &passwords, &other).is_ok());
    let foreign = Counter::open(&other, &[8; 32], &[first]).err().unwrap();
    assert!(foreign.contains("another network"));
    // A cache of another key is noticed, and a file that was changed.
    let path = format!("{keys}/one.{KEY_CACHE}");
    let cache = fs::read(&path).unwrap();
    fs::copy(format!("{keys}/two.{KEY_CACHE}"), &path).unwrap();
    failed("isn't of the key in");
    fs::remove_file(&path).unwrap();
    failed("No such file");
    fs::write(&path, cache).unwrap();
    assert!(start(&keys, &passwords, &data).is_ok());
    let path = format!("{data}/leaves.journal");
    let mut file = fs::read(&path).unwrap();
    file[70] ^= 1;
    fs::write(&path, file).unwrap();
    failed("nothing may be signed");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn slashing_protection_and_counts_share_a_folder() {
    let data = format!("{}/data", folder("shared"));
    let (_keeper, _) = Keeper::open(&data, Some(&NETWORK), Start::OldOrNew).unwrap();
    let (_, _, secrets) = new_keys(9);
    count(&data, &[secrets.public_key]);
    // After a crash that cut the last words off, the next start still knows of all leaves
    // that were handed out before.
    let path = format!("{data}/leaves.journal");
    let mut counter = Counter::open(&data, &NETWORK, &[secrets.public_key]).unwrap();
    let mut last = 0;
    for _ in 0..200 {
        for leaf in counter.take(&[secrets.public_key]).unwrap() {
            last = leaf.ok().unwrap().index();
        }
        let file = fs::read(&path).unwrap();
        let (leaves, was_cut) = Leaves::read(&file, 0).unwrap();
        assert!(!was_cut && leaves.next(&secrets.public_key).unwrap() > last);
    }
    assert_eq!(last, 199);
    drop(counter);
    let mut counter = Counter::open(&data, &NETWORK, &[secrets.public_key]).unwrap();
    let next = counter.take(&[secrets.public_key]).unwrap().pop().unwrap();
    assert!(next.ok().unwrap().index() > last);
}

#[test]
fn a_key_is_made_in_parts() {
    let base = folder("made");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let data = format!("{base}/data");
    fs::create_dir_all(&base).unwrap();
    // Not on all processors, since other tests have to keep the time.
    let threads = std::thread::available_parallelism().unwrap().get();
    let threads = threads.div_ceil(4);
    let made = |height: Option<u32>| {
        unlocked(|| {
            make(&Wish {
                keystores: &keys,
                passwords: &passwords,
                data: &data,
                name: "new",
                height,
                threads,
            })
        })
    };
    let failed = |height: Option<u32>, reason: &str| {
        let error = made(height).unwrap_err();
        assert!(error.contains(reason), "{error}");
    };
    let path = |ending: &str| format!("{keys}/new.{ending}");
    failed(Some(18), "has no slashing protection");
    let (keeper, _) = Keeper::open(&data, Some(&NETWORK), Start::OldOrNew).unwrap();
    failed(Some(33), "--height is at most 32");
    // While the folder is in use, all is made, but nobody can use the key yet.
    failed(Some(18), "it can't be used before it is counted");
    drop(keeper);
    assert!(Keys::open(&keys, &passwords, 2, 1000).unwrap().waiting() == 0);
    failed(Some(17), "was begun with --height 18");
    let whole = fs::read(path("parts")).unwrap();
    let block = 256 * xmss::NODE + 8;
    assert_eq!(whole.len(), block + 4 * vrf::NODE + 8);

    // What a crash cut off or left wrong is made again, and the rest is taken as it is.
    let mut bad = whole.clone();
    bad[block + 5] ^= 1;
    for parts in [&bad[..], &whole[..block + 9], &whole[..block]] {
        fs::write(path("parts"), parts).unwrap();
        let keeper = open_soon(&data);
        failed(None, "it can't be used before it is counted");
        drop(keeper);
        assert!(fs::read(path("parts")).unwrap() == whole);
    }
    made(None).unwrap();
    failed(None, "is there already");
    let mut names: Vec<String> = fs::read_dir(&keys)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["new.json", "new.vrf-cache", "new.xmss-cache"]);

    // It signs, and reveals the secrets of the first slots.
    let open = || start(&keys, &passwords, &data).unwrap();
    let opened = open();
    let name = opened.pubkeys_of(true)[0];
    let public_key = types::key_in(&name).unwrap();
    assert!(opened.reveal(&name, 3 << 16).is_some());
    drop(opened);
    let mut counter = Counter::open(&data, &NETWORK, &[public_key]).unwrap();
    assert_eq!(counter.next(&public_key), Some(0));
    counter.take(&[public_key]).unwrap();
    drop(counter);

    // Lost caches come back as they were, and the count stays.
    let caches = [KEY_CACHE, VRF_CACHE].map(|cache| fs::read(path(cache)).unwrap());
    fs::remove_file(path(VRF_CACHE)).unwrap();
    made(Some(18)).unwrap();
    assert!(caches == [KEY_CACHE, VRF_CACHE].map(|cache| fs::read(path(cache)).unwrap()));
    drop(open());
    let counter = Counter::open(&data, &NETWORK, &[public_key]).unwrap();
    assert!(counter.next(&public_key) > Some(0));
    fs::remove_dir_all(&base).unwrap();
}

/// Each registration takes a leaf of its own, which the disk has as used before anyone sees it.
#[test]
fn a_registration_takes_a_leaf() {
    let base = folder("registered");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let data = format!("{base}/data");
    let (key, tree) = write_keys(&keys, &passwords, "new", 9);
    let request = |name: &str, chain_id: u64| {
        registering::request(&registering::Wish {
            keystores: &keys,
            passwords: &passwords,
            data: &data,
            name,
            validator: [3; 48],
            chain_id,
            sweep_threshold: 0x1234,
        })
    };
    let failed = |name: &str, reason: &str| {
        let error = request(name, 5).unwrap_err();
        assert!(error.contains(reason), "{error}");
    };
    failed("other", "isn't there");
    failed("new", "No such file");
    let (keeper, _) = Keeper::open(&data, Some(&NETWORK), Start::OldOrNew).unwrap();
    drop(keeper);
    // A key that nobody has counted may have signed anywhere.
    let error = request("new", 5).unwrap_err();
    assert!(error.contains("leaves"), "{error}");
    count(&data, &[key]);

    let mut used = Vec::new();
    for chain_id in [5, 5, 6] {
        let made = request("new", chain_id).unwrap();
        let (start, proof) = made.split_at(130);
        let known = [&[3; 48][..], &key, &tree.root(), &[0x34, 0x12]].concat();
        assert_eq!(start, known);
        let signed = message(&registration_root(chain_id, &[3; 48], &key));
        assert!(xmss::verify(&key, &signed, proof));
        used.push(u64::from(xmss::leaf_of(proof).unwrap()));
        let counter = Counter::open(&data, &NETWORK, &[key]).unwrap();
        assert!(counter.next(&key) > used.last().copied());
    }
    assert!(used[0] < used[1] && used[1] < used[2], "{used:?}");

    // While `run` has the folder, there is none.
    let keeper = open_soon(&data);
    assert!(request("new", 5).is_err());
    drop(keeper);
    fs::remove_dir_all(&base).unwrap();
}

/// A deposit names the key and the root of its tree of secrets, and takes no leaf.
#[test]
fn a_deposit_starts_a_validator() {
    let base = folder("deposited");
    let (keys, passwords) = (format!("{base}/keys"), format!("{base}/passwords"));
    let (key, tree) = write_keys(&keys, &passwords, "new", 9);
    let call = |name: &str, amount: u64| {
        registering::call(&registering::Stake {
            keystores: &keys,
            passwords: &passwords,
            name,
            address: [7; 20],
            amount,
            sweep_threshold: 0x1234,
        })
    };
    assert!(call("other", 32).unwrap_err().contains("isn't there"));
    assert!(call("new", u64::MAX).unwrap_err().contains("too large"));
    let made = call("new", 32).unwrap();
    let s = Spec::mainnet(Fork::Izar);
    assert_eq!(
        made,
        deposit(&s, &key, &tree.root(), &[7; 20], 0x1234, 32_000_000_000)
    );
    assert_eq!(made[172..212], key);
    assert_eq!(made[260..263], [2, 0x34, 0x12]);
    assert_eq!(made[272..292], [7; 20]);
    assert_eq!(made[324..364], tree.root());
    assert_ne!(call("new", 33).unwrap(), made);
    fs::remove_dir_all(&base).unwrap();
}

/// Holds a data folder, as a running program does.
fn open_soon(data: &str) -> Keeper {
    super::open(data, Start::Old).unwrap().0
}
