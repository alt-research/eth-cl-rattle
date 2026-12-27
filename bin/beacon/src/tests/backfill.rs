// A node that started from a block of Electra fetches the blocks and blobs before it from
// others, which answer as `Library` does. The blocks are signed, and the blobs proved.

use crate::backfill::{Backfiller, good_signatures, kept_epochs};
use crate::clock::pause;
use crate::network::Order;
use crate::node::{Node, Origin, Settings, open};
use crate::prover::Prover;
use crate::queue::Queue;
use crate::serve::{Library, Piece};
use crate::writer::Writer;
use bls::SecretKey;
use database::Database;
use engine::BlobsBundle;
use follow::{Block, Genesis};
use kzg::Setup;
use peers::Fault;
use produce::blob_sidecars;
use reqresp::{AnswerReader, Chunk, StatusV2};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use store::{Place, Record};
use transition::constants::DOMAIN_BEACON_PROPOSER;
use transition::{Shared, Step, signing};
use types::network::BlobSidecar;
use types::{
    Aside, BeaconState, FAR_FUTURE, FORKS, Fork, Memo, Root, SignedBeaconBlock, Spec, Ssz,
    Validator, encode,
};

pub(super) static SETUP: LazyLock<Arc<Setup>> = LazyLock::new(|| {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    Arc::new(Setup::from_json_text(text, false).unwrap())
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
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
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
    with_nodes_from(&spec, &genesis(&spec), name, count, look);
}

/// The same from any genesis.
pub(super) fn with_nodes_from(
    spec: &Spec,
    state: &BeaconState,
    name: &str,
    count: usize,
    look: impl FnOnce(&mut [Node]),
) {
    let folder = std::env::temp_dir().join(format!("backfill-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(spec, state)).unwrap();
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
    pub(super) blobs: Vec<BlobSidecar>,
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
    let s = node.spec_at(anchor.signed.message.slot);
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

pub(super) fn status() -> StatusV2 {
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
pub(super) enum Way {
    Honest,
    /// It sends a block with another signature, as a bad copy of a good block.
    BadSignature,
    /// The same, but the signature is no point of the curve.
    NoSignature,
    /// As the first, for the block of this slot.
    BadBlock(u64),
    /// It sends a blob whose proof is another's.
    BadBlob,
    /// It sends some payloads with another signature.
    BadPayload,
    /// It sends some payloads that their blocks didn't promise.
    OtherPayload,
}

/// Writes what the backfiller gave its writer and takes it back, as the writer's thread and
/// the chain's would, until the writer has no job.
pub(super) fn write(backfill: &mut Backfiller, writer: &Writer, node: &mut Node) {
    let now = node.store.time_ms;
    while backfill.take_written(node, now) {
        writer.work();
    }
}

/// Answers what the node asked for, as the others would. Gives how often each was blamed.
/// Without a writer, nothing is written, as if the disk were too busy.
pub(super) fn run(
    nodes: &mut [Node],
    ways: &[Way],
    backfill: &mut Backfiller,
    writer: Option<&Writer>,
    rounds: usize,
    blames: &mut HashMap<u64, usize>,
) -> usize {
    let (client, servers) = nodes.split_first_mut().unwrap();
    let orders = Queue::new();
    let all: Vec<u64> = (0..128).collect();
    let mut asked = 0;
    for _ in 0..rounds {
        let now = client.store.time_ms;
        backfill.run(client, &orders, now, true);
        if let Some(writer) = writer {
            write(backfill, writer, client);
        }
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
                columns: &all,
                earliest: 0,
            };
            let spec = server.settings.spec;
            let mut reader = AnswerReader::new(spec, &ask.request);
            let mut chunks = Vec::new();
            for piece in library.answer(&ask.request).unwrap() {
                let Piece::Ready(bytes) = piece else {
                    panic!("an envelope isn't whole");
                };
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
                    (reqresp::Answer::Block(signed), Way::BadBlock(slot))
                        if signed.message.slot == slot =>
                    {
                        signed.signature = key(99).sign(b"another").to_bytes();
                    }
                    (reqresp::Answer::Block(signed), Way::NoSignature)
                        if signed.message.slot == 20 =>
                    {
                        signed.signature = [0xff; 96];
                    }
                    (reqresp::Answer::Blob(sidecar), Way::BadBlob) if sidecar.index == 0 => {
                        sidecar.kzg_proof = SETUP
                            .compute_blob_kzg_proof(&vec![0; 131_072], &sidecar.kzg_commitment)
                            .unwrap();
                    }
                    (reqresp::Answer::Payload(signed), Way::BadPayload)
                        if signed.message.payload.slot_number % 4 == 2 =>
                    {
                        signed.signature = key(99).sign(b"another").to_bytes();
                    }
                    (reqresp::Answer::Payload(signed), Way::OtherPayload)
                        if signed.message.payload.slot_number % 3 == 1 =>
                    {
                        signed.message.payload.gas_used ^= 1;
                    }
                    _ => {}
                }
                backfill.take_part(client, &SETUP, ask.number, answer);
            }
            backfill.end(client, &SETUP, ask.number, true, now);
        }
        client.store.time_ms += 1_000;
        // Others may check what came meanwhile.
        pause(1);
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

fn begin(nodes: &mut [Node]) -> (Vec<Made>, Backfiller, Writer) {
    let made = chain(&nodes[0], ANCHOR);
    for server in nodes[1..].iter_mut() {
        for one in &made {
            save(server, one);
        }
    }
    start_at_anchor(&mut nodes[0], &made);
    let mut backfill = Backfiller::new(&nodes[0], Vec::new(), 0);
    let writer = backfill.take_writer().unwrap();
    for peer in 1..nodes.len() as u64 {
        backfill.update(peer, status(), Vec::new());
    }
    (made, backfill, writer)
}

#[test]
fn blocks_and_blobs_come_from_another_node() {
    with_nodes("honest", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        assert_eq!(backfill.earliest(&nodes[0]), ANCHOR + 1);
        let mut blames = HashMap::new();
        let mut turns = |nodes: &mut [Node], backfill: &mut Backfiller, rounds: usize| {
            let ways = [Way::Honest];
            run(nodes, &ways, backfill, Some(&writer), rounds, &mut blames)
        };
        let mut asked = turns(nodes, &mut backfill, 1);
        assert!(backfill.is_fetching());
        asked += turns(nodes, &mut backfill, 200);
        // It notices in its next turn that it has all.
        asked += turns(nodes, &mut backfill, 1);
        assert!(!backfill.is_fetching());
        assert!(blames.is_empty());
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check(&nodes[0], &made);
        // Two ranges of blocks, the blobs, and the genesis by its root.
        assert!(asked <= 12, "{asked}");
    });
}

#[test]
fn bad_copies_are_refused_and_fetched_again() {
    for way in [Way::BadSignature, Way::NoSignature, Way::BadBlob] {
        for is_beside in [false, true] {
            with_nodes("bad", 3, |nodes| {
                let (made, mut backfill, writer) = begin(nodes);
                let mut blames = HashMap::new();
                let ways = [way, Way::Honest];
                let mut thread = None;
                if is_beside {
                    let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
                    backfill.set_proving(Some(proving));
                    thread = Some(std::thread::spawn(move || prover.run()));
                }
                let writer = Some(&writer);
                // The bad node is alone until it is blamed, so that it is asked for what it
                // has a bad copy of.
                backfill.remove(2, nodes[0].store.time_ms);
                for _ in 0..1_000 {
                    if blames.contains_key(&1) {
                        break;
                    }
                    run(nodes, &ways, &mut backfill, writer, 1, &mut blames);
                }
                assert!(blames.get(&1).is_some_and(|count| *count > 0));
                backfill.update(2, status(), Vec::new());
                run(nodes, &ways, &mut backfill, writer, 10_000, &mut blames);
                assert_eq!(backfill.earliest(&nodes[0]), 0);
                check(&nodes[0], &made);
                assert!(!blames.contains_key(&2));
                drop(backfill);
                if let Some(thread) = thread {
                    thread.join().unwrap();
                }
            });
        }
    }
}

/// The chain goes on while another thread checks the blocks' signatures. They are only saved
/// after that, and the node doesn't take them for saved before.
#[test]
fn older_blocks_wait_for_their_signatures() {
    with_nodes("signatures", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
        backfill.set_proving(Some(proving));
        let mut blames = HashMap::new();
        let ways = [Way::Honest];
        let writer = Some(&writer);
        // Nobody checks them yet.
        run(nodes, &ways, &mut backfill, writer, 100, &mut blames);
        assert!(backfill.is_fetching());
        assert_eq!(backfill.earliest(&nodes[0]), ANCHOR + 1);
        assert!(knows_none(&nodes[0].database, &made[..made.len() - 1]));
        let thread = std::thread::spawn(move || prover.run());
        run(nodes, &ways, &mut backfill, writer, 10_000, &mut blames);
        run(nodes, &ways, &mut backfill, writer, 1, &mut blames);
        assert!(!backfill.is_fetching() && blames.is_empty());
        check(&nodes[0], &made);
        drop(backfill);
        thread.join().unwrap();
    });
}

/// The writer takes one job at a time, so blocks that were checked wait while it has another.
#[test]
fn checked_blocks_wait_for_the_writer() {
    with_nodes("writer", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
        backfill.set_proving(Some(proving));
        let mut blames = HashMap::new();
        let ways = [Way::Honest];
        run(nodes, &ways, &mut backfill, Some(&writer), 100, &mut blames);
        // Now the newest block is to be checked, whose blobs came. Before that is done, the
        // writer gets a note of the columns that are kept.
        backfill.keep_columns(vec![0, 1, 2, 3], 0);
        run(nodes, &ways, &mut backfill, None, 1, &mut blames);
        let thread = std::thread::spawn(move || prover.run());
        run(nodes, &ways, &mut backfill, None, 300, &mut blames);
        // It writes all that it has, which is only the note.
        assert!(writer.work());
        let now = nodes[0].store.time_ms;
        backfill.take_written(&mut nodes[0], now);
        let newest = made.last().unwrap().root;
        let has_blob = |node: &Node| node.database.blob(&newest, 0).unwrap().is_some();
        assert!(!has_blob(&nodes[0]));
        run(
            nodes,
            &ways,
            &mut backfill,
            Some(&writer),
            9999,
            &mut blames,
        );
        assert!(has_blob(&nodes[0]));
        assert!(blames.is_empty());
        check(&nodes[0], &made);
        drop(backfill);
        thread.join().unwrap();
    });
}

/// Good signatures are counted up to the first block that isn't signed, or that nobody can have
/// signed, as its proposer isn't known.
#[test]
fn signatures_count_up_to_an_unknown_proposer() {
    with_nodes("proposer", 1, |nodes| {
        let mut made = chain(&nodes[0], 5);
        let s = nodes[0].spec_at(1);
        let mut good = |made: &[Made]| {
            let blocks: Vec<Block> = made
                .iter()
                .map(|one| Block {
                    place: follow::Place {
                        slot: one.signed.message.slot,
                        root: one.root,
                    },
                    signed: one.signed.clone(),
                    ssz: encode(&s, &one.signed),
                })
                .collect();
            let blocks: Vec<&Block> = blocks.iter().collect();
            good_signatures(&mut nodes[0], &blocks)
        };
        // Slot 3 has no block.
        assert_eq!(good(&made), 4);
        made[1].signed.message.proposer_index = 99;
        assert_eq!(good(&made), 1);
        made[0].signed.signature = made[2].signed.signature;
        assert_eq!(good(&made), 0);
    });
}

#[test]
fn a_restart_goes_on_from_the_history() {
    with_nodes("restart", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let mut blames = HashMap::new();
        let mut halfway = ANCHOR + 1;
        for _ in 0..10 {
            run(
                nodes,
                &[Way::Honest],
                &mut backfill,
                Some(&writer),
                1,
                &mut blames,
            );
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
        let writer = again.take_writer().unwrap();
        assert_eq!(again.earliest(&nodes[0]), halfway);
        again.update(1, status(), Vec::new());
        run(
            nodes,
            &[Way::Honest],
            &mut again,
            Some(&writer),
            200,
            &mut blames,
        );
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

/// Whether a database knows the blocks of the chain from a slot up to the anchor, and has
/// them byte for byte.
fn has_blocks(database: &Database, made: &[Made], from: u64) -> bool {
    let s = Spec::minimal(Fork::Electra);
    made.iter()
        .filter(|one| (from..ANCHOR).contains(&one.signed.message.slot))
        .all(|one| {
            let ssz = database.block(&one.root).unwrap();
            database.index().block(&one.root).is_some() && ssz == Some(encode(&s, &one.signed))
        })
}

/// Whether a database knows none of the blocks before the anchor.
fn knows_none(database: &Database, made: &[Made]) -> bool {
    made.iter()
        .filter(|one| one.signed.message.slot < ANCHOR)
        .all(|one| database.index().block(&one.root).is_none())
}

/// The files with histories in the node's folder, the oldest first.
pub(super) fn histories(node: &Node) -> Vec<std::path::PathBuf> {
    let folder = format!("{}/history", node.settings.folder);
    let mut files: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

/// Opens the node's folder again, as a restart would. Its lock goes first.
pub(super) fn restart(node: &mut Node) {
    let root = node.genesis.validators_root;
    let spare = format!("{}-spare", node.settings.folder);
    let other = Database::open(&spare, root).unwrap().database;
    drop(std::mem::replace(&mut node.database, other));
    node.database = Database::open(node.settings.folder, root).unwrap().database;
    std::fs::remove_dir_all(spare).unwrap();
}

#[test]
fn the_chain_does_not_wait_for_the_disk() {
    with_nodes("slow", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let before = nodes[0].database.index().history();
        let files = histories(&nodes[0]).len();
        let mut blames = HashMap::new();
        // The writer writes nothing, as if the disk were too busy, and the rounds go on.
        let asked = run(nodes, &[Way::Honest], &mut backfill, None, 50, &mut blames);
        assert!(blames.is_empty());
        assert!(asked <= 12, "{asked}");
        // What came waits, and none of it is known or told.
        assert_eq!(backfill.earliest(&nodes[0]), ANCHOR + 1);
        assert!(knows_none(&nodes[0].database, &made));
        assert_eq!(nodes[0].database.index().history(), before);
        assert_eq!(histories(&nodes[0]).len(), files);
        // The writer writes one job: the blocks, and then the history that names them.
        assert!(writer.work());
        assert!(!writer.work());
        assert_eq!(histories(&nodes[0]).len(), files + 1);
        // Only once the chain's thread hears that they are written does it tell of them.
        assert_eq!(backfill.earliest(&nodes[0]), ANCHOR + 1);
        assert!(knows_none(&nodes[0].database, &made));
        write(&mut backfill, &writer, &mut nodes[0]);
        // The first may be the anchor's own blobs.
        let history = nodes[0].database.index().history().unwrap();
        assert!(history.oldest.slot <= ANCHOR, "{}", history.oldest.slot);
        assert_eq!(backfill.earliest(&nodes[0]), history.oldest.slot);
        assert!(has_blocks(&nodes[0].database, &made, history.oldest.slot));
        // A restart finds the same.
        restart(&mut nodes[0]);
        assert_eq!(nodes[0].database.index().history(), Some(history));
        assert!(has_blocks(&nodes[0].database, &made, history.oldest.slot));
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            200,
            &mut blames,
        );
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check(&nodes[0], &made);
    });
}

#[test]
fn a_crash_before_the_history_loses_no_blocks() {
    with_nodes("crash", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let mut blames = HashMap::new();
        // A first job is written and taken.
        for _ in 0..10 {
            run(
                nodes,
                &[Way::Honest],
                &mut backfill,
                Some(&writer),
                1,
                &mut blames,
            );
            if backfill.earliest(&nodes[0]) < ANCHOR {
                break;
            }
        }
        let noted = nodes[0].database.index().history().unwrap();
        assert!(noted.oldest.slot > 0 && noted.oldest.slot < ANCHOR);
        // The next one is written, but the node stops before the history is. The writer
        // writes that last, so it is as if its file weren't there.
        let mut is_written = false;
        for _ in 0..10 {
            run(nodes, &[Way::Honest], &mut backfill, None, 1, &mut blames);
            if writer.work() {
                is_written = true;
                break;
            }
        }
        assert!(is_written);
        drop(backfill);
        restart(&mut nodes[0]);
        let lost = nodes[0].database.index().history().unwrap();
        assert!(lost.oldest.slot < noted.oldest.slot);
        std::fs::remove_file(histories(&nodes[0]).pop().unwrap()).unwrap();
        restart(&mut nodes[0]);
        assert_eq!(nodes[0].database.index().history(), Some(noted));

        // Then the blocks below the history are found on the disk, and not fetched again.
        let mut again = Backfiller::new(&nodes[0], Vec::new(), 0);
        let writer = again.take_writer().unwrap();
        assert_eq!(again.earliest(&nodes[0]), noted.oldest.slot);
        again.update(1, status(), Vec::new());
        run(
            nodes,
            &[Way::Honest],
            &mut again,
            Some(&writer),
            1,
            &mut blames,
        );
        let found = nodes[0].database.index().history().unwrap();
        assert_eq!(found, lost);
        assert!(again.earliest(&nodes[0]) <= lost.oldest.slot + 1);
        run(
            nodes,
            &[Way::Honest],
            &mut again,
            Some(&writer),
            200,
            &mut blames,
        );
        assert_eq!(again.earliest(&nodes[0]), 0);
        check(&nodes[0], &made);
    });
}

/// Lets the folders of blocks and blobs be written, or not. Gives whether that holds, which
/// it doesn't for a program that may write anything.
fn let_write(node: &Node, may: bool) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mode = if may { 0o755 } else { 0o555 };
    for kind in ["blocks", "blobs"] {
        let folder = format!("{}/{kind}", node.settings.folder);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let probe = format!("{}/blocks/probe", node.settings.folder);
    let is_written = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    is_written == may
}

#[test]
fn no_history_is_written_for_blocks_that_are_not() {
    with_nodes("refused", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let files = histories(&nodes[0]).len();
        let mut blames = HashMap::new();
        run(nodes, &[Way::Honest], &mut backfill, None, 10, &mut blames);
        if !let_write(&nodes[0], false) {
            let_write(&nodes[0], true);
            return;
        }
        // The blocks can't be written, so the history isn't either, and the node neither
        // knows nor tells of them.
        assert!(writer.work());
        assert_eq!(histories(&nodes[0]).len(), files);
        write(&mut backfill, &writer, &mut nodes[0]);
        assert_eq!(backfill.earliest(&nodes[0]), ANCHOR + 1);
        assert!(knows_none(&nodes[0].database, &made));
        assert!(nodes[0].database.index().history().is_none());
        // Once they can be, they are fetched again.
        assert!(let_write(&nodes[0], true));
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            200,
            &mut blames,
        );
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check(&nodes[0], &made);
    });
}

#[test]
fn the_writer_runs_beside_the_chain() {
    with_nodes("beside", 2, |nodes| {
        let (made, mut backfill, writer) = begin(nodes);
        let mut blames = HashMap::new();
        std::thread::scope(|scope| {
            let thread = scope.spawn(move || writer.run());
            for _ in 0..5_000 {
                run(nodes, &[Way::Honest], &mut backfill, None, 1, &mut blames);
                if backfill.earliest(&nodes[0]) == 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert_eq!(backfill.earliest(&nodes[0]), 0);
            check(&nodes[0], &made);
            // Once the chain's end is gone, so is the writer.
            drop(backfill);
            thread.join().unwrap();
        });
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
