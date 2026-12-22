// A node that started from a block of Electra fetches the blocks and blobs before it from
// others, which answer as `Library` does. The blocks are signed, and the blobs proved.

use crate::backfill::{Backfiller, kept_epochs};
use crate::network::Order;
use crate::node::{Node, Origin, Settings, open};
use crate::queue::Queue;
use crate::serve::Library;
use bls::SecretKey;
use engine::BlobsBundle;
use follow::Genesis;
use kzg::Setup;
use peers::Fault;
use produce::blob_sidecars;
use reqresp::{AnswerReader, Chunk, StatusV2};
use std::collections::HashMap;
use std::sync::LazyLock;
use store::{Place, Record};
use transition::constants::DOMAIN_BEACON_PROPOSER;
use transition::{Shared, Step, signing};
use types::network::BlobSidecar;
use types::{
    BeaconState, FAR_FUTURE, FORKS, Fork, Memo, Root, SignedBeaconBlock, Spec, Ssz, Validator,
    encode,
};

static SETUP: LazyLock<Setup> = LazyLock::new(|| {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    Setup::from_json_text(text, false).unwrap()
});

/// The slot of the block that the node starts from.
pub(super) const ANCHOR: u64 = 60;

pub(super) fn key(index: u64) -> SecretKey {
    let mut secret = [0; 32];
    secret[24..].copy_from_slice(&(index + 1).to_be_bytes());
    SecretKey::from_bytes(&secret).unwrap()
}

fn spec() -> Spec {
    let mut spec = Spec::minimal(Fork::Electra);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Electra { 0 } else { FAR_FUTURE };
    }
    spec
}

fn genesis(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.genesis_time = 1_000_000;
    state.fork.current_version = s.version_of(Fork::Electra);
    state.fork.previous_version = state.fork.current_version;
    state.latest_execution_payload_header.block_hash = [0xee; 32];
    state.latest_block_header.body_root = types::BeaconBlockBody::zero(s).root(s);
    for index in 0..16 {
        state.validators.push(Validator {
            pubkey: key(index).public_key().to_bytes(),
            withdrawal_credentials: [1; 32],
            effective_balance: 32_000_000_000,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
        });
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    state.genesis_validators_root = state.validators.root(s);
    let mut shared = Shared::new();
    let step = &mut Step::new(s, &mut state, &mut shared);
    let committee = step.next_sync_committee().unwrap();
    step.state.current_sync_committee = Memo::new(committee.clone());
    step.state.next_sync_committee = Memo::new(committee);
    state
}

/// Nodes that start from the same genesis, each in its own folder.
pub(super) fn with_nodes(name: &str, count: usize, look: impl FnOnce(&mut [Node])) {
    let spec = spec();
    let state = genesis(&spec);
    let folder = std::env::temp_dir().join(format!("backfill-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&spec, &state)).unwrap();
    let paths: Vec<String> = (0..count)
        .map(|i| {
            folder
                .join(format!("node{i}"))
                .to_str()
                .unwrap()
                .to_string()
        })
        .collect();
    // The rules of a `config.yaml`, which begin with those of Phase 0.
    let rules = spec.at(Fork::Phase0);
    let settings: Vec<Settings> = paths
        .iter()
        .map(|path| Settings {
            spec: &rules,
            folder: path,
            start: "",
            engine: None,
            threads: 1,
            light: true,
            ignores_age: true,
            trusted: None,
        })
        .collect();
    let genesis = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let mut nodes: Vec<Node> = settings
        .iter()
        .map(|settings| open(settings, genesis, Origin::File(file.to_str().unwrap())).unwrap())
        .collect();
    look(&mut nodes);
    drop(nodes);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A block and its blobs.
pub(super) struct Made {
    pub(super) signed: SignedBeaconBlock,
    pub(super) root: Root,
    blobs: Vec<BlobSidecar>,
}

/// A chain of signed blocks after the genesis, with blobs in every fourth one. Some slots
/// have no block.
pub(super) fn chain(node: &Node, until: u64) -> Vec<Made> {
    let s = node.settings.spec.at(Fork::Electra);
    let genesis_root = node.store.genesis_validators_root;
    let mut parent = node.anchor.root;
    let mut made = Vec::new();
    for slot in 1..=until {
        if slot % 7 == 3 && slot != until {
            continue;
        }
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.proposer_index = slot % 16;
        signed.message.parent_root = parent;
        signed.message.state_root = [slot as u8; 32];
        let mut bundle = BlobsBundle {
            commitments: Vec::new(),
            proofs: Vec::new(),
            blobs: Vec::new(),
        };
        if slot % 4 == 0 {
            for i in 0..(1 + slot % 3) {
                let mut blob = vec![0; 131_072];
                blob[1] = slot as u8;
                blob[33] = i as u8;
                let commitment = SETUP.blob_to_kzg_commitment(&blob).unwrap();
                let proof = SETUP.compute_blob_kzg_proof(&blob, &commitment).unwrap();
                bundle.commitments.push(commitment);
                bundle.proofs.push(proof);
                bundle.blobs.push(blob);
                signed.message.body.blob_kzg_commitments.push(commitment);
            }
        }
        let domain = signing::domain(
            &s,
            DOMAIN_BEACON_PROPOSER,
            s.version_of(Fork::Electra),
            genesis_root,
        );
        let message = signing::signing_root(&s, &signed.message, &domain);
        signed.signature = key(slot % 16).sign(&message).to_bytes();
        let root = signed.message.root(&s);
        let blobs = if bundle.blobs.is_empty() {
            Vec::new()
        } else {
            blob_sidecars(&s, &signed, &bundle).unwrap()
        };
        made.push(Made {
            signed,
            root,
            blobs,
        });
        parent = root;
    }
    made
}

fn save(node: &mut Node, made: &Made) {
    let s = node.settings.spec.at(Fork::Electra);
    let slot = made.signed.message.slot;
    let mut records = Vec::new();
    for sidecar in &made.blobs {
        records.push(Record::blob(
            slot,
            made.root,
            sidecar.index,
            encode(&s, sidecar),
        ));
    }
    records.push(Record::block(made.root, encode(&s, &made.signed)).unwrap());
    node.database.save(&records).unwrap();
}

/// Makes a node one that started from the block at `ANCHOR`, without its blobs.
pub(super) fn start_at_anchor(node: &mut Node, made: &[Made]) {
    let anchor = made.last().unwrap();
    let s = node.settings.spec.at(Fork::Electra);
    let record = Record::block(anchor.root, encode(&s, &anchor.signed)).unwrap();
    node.database.save(&[record]).unwrap();
    node.anchor = Place {
        slot: ANCHOR,
        root: anchor.root,
    };
    node.first_block = None;
    // Halfway through a slot well after the anchor's.
    let ms = node.settings.spec.slot_duration_ms;
    node.store.time_ms = node.store.genesis_time_ms + (ANCHOR + 40) * ms + ms / 2;
}

fn status() -> StatusV2 {
    StatusV2 {
        fork_digest: [0; 4],
        finalized_root: [0; 32],
        finalized_epoch: 0,
        head_root: [0; 32],
        head_slot: ANCHOR + 40,
        earliest_available_slot: 0,
    }
}

/// How a node answers.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    Honest,
    /// It sends a block with another signature, as a bad copy of a good block.
    BadSignature,
    /// It sends a blob whose proof is another's.
    BadBlob,
}

/// Answers what the node asked for, as the others would. Gives how often each was blamed.
fn run(
    nodes: &mut [Node],
    ways: &[Way],
    backfill: &mut Backfiller,
    rounds: usize,
    blames: &mut HashMap<u64, usize>,
) -> usize {
    let (client, servers) = nodes.split_first_mut().unwrap();
    let orders = Queue::new();
    let mut asked = 0;
    for _ in 0..rounds {
        let now = client.store.time_ms;
        backfill.run(client, &orders, now, true);
        for order in orders.take() {
            let ask = match order {
                Order::Ask(ask) => ask,
                Order::Blame(peer, fault) => {
                    assert!(matches!(fault, Fault::Wrong | Fault::Useless));
                    *blames.entry(peer).or_default() += 1;
                    continue;
                }
                _ => continue,
            };
            asked += 1;
            let server = &servers[ask.peer as usize - 1];
            let way = ways[ask.peer as usize - 1];
            let library = Library {
                node: server,
                columns: &[],
                earliest: 0,
            };
            let spec = server.settings.spec;
            let mut reader = AnswerReader::new(spec, &ask.request);
            let mut chunks = Vec::new();
            for bytes in library.answer(&ask.request).unwrap() {
                reader
                    .feed(spec, server.genesis.validators_root, &bytes, &mut chunks)
                    .unwrap();
            }
            for chunk in chunks {
                let Chunk::Data(_, mut answer) = chunk else {
                    continue;
                };
                match (&mut answer, way) {
                    (reqresp::Answer::Block(signed), Way::BadSignature)
                        if signed.message.slot == 20 =>
                    {
                        signed.signature = key(99).sign(b"another").to_bytes();
                    }
                    (reqresp::Answer::Blob(sidecar), Way::BadBlob) if sidecar.index == 0 => {
                        sidecar.kzg_proof = SETUP
                            .compute_blob_kzg_proof(&vec![0; 131_072], &sidecar.kzg_commitment)
                            .unwrap();
                    }
                    _ => {}
                }
                backfill.take_part(client, &SETUP, ask.number, answer);
            }
            backfill.end(client, &SETUP, ask.number, true, now);
        }
        client.store.time_ms += 1_000;
        if backfill.earliest(client) == 0 {
            break;
        }
    }
    asked
}

/// All blocks and blobs of the chain are on the client's disk, byte for byte.
fn check(client: &Node, made: &[Made]) {
    let s = client.settings.spec.at(Fork::Electra);
    for one in made {
        let ssz = client.database.block(&one.root).unwrap();
        assert_eq!(
            ssz,
            Some(encode(&s, &one.signed)),
            "slot {}",
            one.signed.message.slot
        );
        for sidecar in &one.blobs {
            let blob = client.database.blob(&one.root, sidecar.index).unwrap();
            assert_eq!(
                blob,
                Some(encode(&s, sidecar)),
                "slot {}",
                one.signed.message.slot
            );
        }
    }
    let history = client.database.index().history().unwrap();
    assert_eq!(history.oldest.slot, 0);
}

fn begin(nodes: &mut [Node]) -> (Vec<Made>, Backfiller) {
    let made = chain(&nodes[0], ANCHOR);
    for server in nodes[1..].iter_mut() {
        for one in &made {
            save(server, one);
        }
    }
    start_at_anchor(&mut nodes[0], &made);
    let mut backfill = Backfiller::new(&nodes[0], Vec::new(), 0);
    for peer in 1..nodes.len() as u64 {
        backfill.update(peer, status(), Vec::new());
    }
    (made, backfill)
}

#[test]
fn blocks_and_blobs_come_from_another_node() {
    with_nodes("honest", 2, |nodes| {
        let (made, mut backfill) = begin(nodes);
        assert_eq!(backfill.earliest(&nodes[0]), ANCHOR + 1);
        let mut blames = HashMap::new();
        let asked = run(nodes, &[Way::Honest], &mut backfill, 200, &mut blames);
        assert!(blames.is_empty());
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check(&nodes[0], &made);
        // Two ranges of blocks, the blobs, and the genesis by its root.
        assert!(asked <= 12, "{asked}");
    });
}

#[test]
fn bad_copies_are_refused_and_fetched_again() {
    for way in [Way::BadSignature, Way::BadBlob] {
        with_nodes("bad", 3, |nodes| {
            let (made, mut backfill) = begin(nodes);
            let mut blames = HashMap::new();
            run(nodes, &[way, Way::Honest], &mut backfill, 500, &mut blames);
            assert_eq!(backfill.earliest(&nodes[0]), 0);
            check(&nodes[0], &made);
            assert!(blames.get(&1).is_some_and(|count| *count > 0));
            assert!(!blames.contains_key(&2));
        });
    }
}

#[test]
fn a_restart_goes_on_from_the_history() {
    with_nodes("restart", 2, |nodes| {
        let (made, mut backfill) = begin(nodes);
        let mut blames = HashMap::new();
        let mut halfway = ANCHOR + 1;
        for _ in 0..10 {
            run(nodes, &[Way::Honest], &mut backfill, 1, &mut blames);
            halfway = backfill.earliest(&nodes[0]);
            if halfway < ANCHOR {
                break;
            }
        }
        assert!(halfway > 0 && halfway < ANCHOR, "{halfway}");
        let history = nodes[0].database.index().history().unwrap();
        assert_eq!(history.oldest.slot, halfway);
        // As after a restart, from what is on the disk.
        let mut again = Backfiller::new(&nodes[0], Vec::new(), 0);
        assert_eq!(again.earliest(&nodes[0]), halfway);
        again.update(1, status(), Vec::new());
        run(nodes, &[Way::Honest], &mut again, 200, &mut blames);
        assert_eq!(again.earliest(&nodes[0]), 0);

        // Once validators have it keep more columns, only later slots have all of them,
        // however far back the blocks go, and however often this is asked.
        again.keep_columns(vec![0, 1, 2, 3], ANCHOR + 9);
        assert_eq!(again.earliest(&nodes[0]), ANCHOR + 9);
        again.keep_columns(vec![0, 1, 2, 3, 4], ANCHOR + 5);
        assert_eq!(again.earliest(&nodes[0]), ANCHOR + 9);
        check(&nodes[0], &made);
    });
}

#[test]
fn blocks_are_kept_as_long_as_the_specs_want() {
    let mainnet = Spec::mainnet(Fork::Gloas);
    let mut before = mainnet.clone();
    before.epochs[Fork::Gloas.index()] = FAR_FUTURE;
    assert_eq!(kept_epochs(&before, 1000), 33_024);
    let mut later = mainnet;
    later.epochs[Fork::Gloas.index()] = 10;
    assert_eq!(kept_epochs(&later, 9), 33_024);
    assert_eq!(kept_epochs(&later, 10), 14_299);
    let minimal = Spec::minimal(Fork::Electra);
    assert_eq!(kept_epochs(&minimal, 0), 272);
}
