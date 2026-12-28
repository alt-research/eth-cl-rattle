// A node of Fulu that keeps more columns now fetches those that its blocks lack from others,
// which answer as `Library` does. It tells a lower earliest slot only for what it saved.

use super::backfill::write;
use super::gloas::genesis;
use crate::backfill::Backfiller;
use crate::clock::pause;
use crate::network::Order;
use crate::node::{Node, Origin, Settings, open};
use crate::prover::Prover;
use crate::queue::Queue;
use crate::serve::{Library, MOST_BYTES, Piece};
use crate::writer::Writer;
use follow::Genesis;
use json::to_hex;
use kzg::{CellProver, Setup};
use peers::Fault;
use produce::column_sidecars;
use reqresp::{Answer, AnswerReader, Chunk, StatusV2};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use store::Record;
use types::network::DataColumnSidecar;
use types::{Checkpoint, FAR_FUTURE, FORKS, Fork, Root, Seq, SignedBeaconBlock, Spec, Ssz, encode};

static SETUP: LazyLock<Arc<Setup>> = LazyLock::new(|| {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    Arc::new(Setup::from_json_text(text, true).unwrap())
});

/// The columns that the node kept, and those that it keeps now.
const BEFORE: [u64; 2] = [10, 70];
const NOW: [u64; 4] = [10, 33, 70, 101];

/// The slot of the newest block, and the first slot from which the node kept all of `NOW`.
/// More blocks have blobs than are saved at once, or read in two turns.
const LAST: u64 = 120;
const CHANGE: u64 = LAST + 1;

fn spec() -> Spec {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    spec
}

/// A block, and its columns if it has blobs.
struct Made {
    signed: SignedBeaconBlock,
    root: Root,
    columns: Vec<DataColumnSidecar>,
}

/// Blocks after the genesis, with a blob in every fourth one. Some slots have none.
fn chain(node: &Node) -> Vec<Made> {
    let s = node.settings.spec.at(Fork::Fulu);
    let prover = CellProver::new(&SETUP);
    let mut parent = node.anchor.root;
    let mut made = Vec::new();
    for slot in 1..=LAST {
        if slot % 7 == 3 && slot != LAST {
            continue;
        }
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.parent_root = parent;
        signed.message.state_root = [slot as u8; 32];
        let mut columns = Vec::new();
        if slot % 4 == 0 {
            let mut blob = vec![0; 131_072];
            blob[1] = slot as u8;
            let commitment = SETUP.blob_to_kzg_commitment(&blob).unwrap();
            signed.message.body.blob_kzg_commitments.push(commitment);
            let (cells, proofs) = prover.compute_cells_and_kzg_proofs(&SETUP, &blob).unwrap();
            columns = column_sidecars(&s, &signed, &[cells], &proofs).unwrap();
        }
        let root = signed.message.root(&s);
        made.push(Made {
            signed,
            root,
            columns,
        });
        parent = root;
    }
    made
}

/// Saves the blocks, with some of their columns.
fn save(node: &mut Node, made: &[Made], columns: &[u64]) {
    let s = node.settings.spec.at(Fork::Fulu);
    for one in made {
        let mut records = vec![Record::block(one.root, encode(&s, &one.signed)).unwrap()];
        let kept: Vec<(u64, Vec<u8>)> = one
            .columns
            .iter()
            .filter(|sidecar| columns.contains(&sidecar.index))
            .map(|sidecar| (sidecar.index, encode(&s, sidecar)))
            .collect();
        if !kept.is_empty() {
            records.push(Record::columns(one.signed.message.slot, one.root, kept).unwrap());
        }
        node.database.save(&records).unwrap();
    }
}

fn status() -> StatusV2 {
    StatusV2 {
        fork_digest: [0; 4],
        finalized_root: [0; 32],
        finalized_epoch: 0,
        head_root: [0; 32],
        head_slot: LAST + 20,
        earliest_available_slot: 0,
    }
}

/// How a node answers.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    Honest,
    /// Its column 33 has a proof that isn't that column's.
    BadProof,
    /// Its column 33 doesn't show that the block has its commitments.
    BadPath,
}

/// What the node did while others answered it.
struct Seen {
    /// How often it blamed each of them.
    blames: HashMap<u64, usize>,
    /// The lowest slot that it asked for, and the number of its requests.
    lowest: u64,
    asked: usize,
}

/// The blocks from `from` on that have blobs have all columns of `NOW`.
fn has_all_from(node: &Node, made: &[Made], from: u64) -> bool {
    made.iter().all(|one| {
        let slot = one.signed.message.slot;
        let here = node.database.index().columns(&one.root, &NOW);
        slot < from || one.columns.is_empty() || here == NOW
    })
}

/// Answers what the node asks for, as the others would, until it says that it has all.
/// Meanwhile what it says is never more than it has. Without a writer, nothing is written, as
/// if the disk were too busy.
fn run(
    nodes: &mut [Node],
    ways: &[Way],
    backfill: &mut Backfiller,
    writer: Option<&Writer>,
    made: &[Made],
    rounds: usize,
) -> Seen {
    let (client, servers) = nodes.split_first_mut().unwrap();
    let orders = Queue::new();
    let all: Vec<u64> = (0..128).collect();
    let mut blames = HashMap::new();
    let mut lowest = u64::MAX;
    let mut asked = 0;
    let mut earliest = backfill.earliest(client);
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
                    assert!(matches!(fault, Fault::Wrong));
                    *blames.entry(peer).or_default() += 1;
                    continue;
                }
                _ => continue,
            };
            let reqresp::Request::ColumnsByRange(range) = &ask.request else {
                panic!("not columns");
            };
            lowest = lowest.min(range.start_slot);
            asked += 1;
            let server = &servers[ask.peer as usize - 1];
            let library = Library {
                node: server,
                columns: &all,
                earliest: 0,
                most: MOST_BYTES,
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
                if let Answer::Column(sidecar) = &mut answer
                    && sidecar.index == 33
                {
                    match ways[ask.peer as usize - 1] {
                        Way::Honest => {}
                        Way::BadProof => {
                            let mut proofs = sidecar.kzg_proofs.to_vec();
                            proofs[0] = sidecar.kzg_commitments.to_vec()[0];
                            sidecar.kzg_proofs = Seq::new(proofs);
                        }
                        Way::BadPath => {
                            let mut path = sidecar.kzg_commitments_inclusion_proof.to_vec();
                            path[0][0] ^= 1;
                            sidecar.kzg_commitments_inclusion_proof = Seq::new(path);
                        }
                    }
                }
                backfill.take_part(client, &SETUP, ask.number, answer);
            }
            backfill.end(client, &SETUP, ask.number, true, now);
        }
        client.store.time_ms += 1_000;
        // Others may check columns meanwhile.
        pause(1);
        let told = backfill.earliest(client);
        assert!(told <= earliest, "{told} after {earliest}");
        assert!(has_all_from(client, made, told), "{told}");
        earliest = told;
        if told == 0 {
            break;
        }
    }
    Seen {
        blames,
        lowest,
        asked,
    }
}

/// A client and servers from the same genesis, each in its own folder. The client kept
/// `BEFORE`, and the servers all columns.
fn with_nodes(name: &str, count: usize, look: impl FnOnce(&mut [Node], &[Made], &str)) {
    let spec = spec();
    let state = genesis(&spec);
    let folder = std::env::temp_dir().join(format!("fill-{name}-{}", std::process::id()));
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
    let made = chain(&nodes[0]);
    let all: Vec<u64> = (0..128).collect();
    for server in nodes[1..].iter_mut() {
        save(server, &made, &all);
    }
    let client = &mut nodes[0];
    save(client, &made, &BEFORE);
    // Its newest block is final, and the clock is halfway through a later slot.
    let per_epoch = spec.slots_per_epoch;
    client.store.finalized = Checkpoint {
        epoch: LAST.div_ceil(per_epoch) + 1,
        root: made.last().unwrap().root,
    };
    let ms = spec.slot_duration_ms;
    client.store.time_ms = client.store.genesis_time_ms + (LAST + 20) * ms + ms / 2;
    let beginning = format!("{}/beginning.txt", paths[0]);
    let mut text = format!("{} {} {CHANGE}", state.genesis_time, to_hex(&[0; 32]));
    for column in NOW {
        text += &format!(" {column}");
    }
    std::fs::write(&beginning, text + "\n").unwrap();
    look(&mut nodes, &made, &beginning);
    drop(nodes);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The columns of a block on the disk, as the others have them.
fn check(client: &Node, made: &[Made]) {
    let s = client.settings.spec.at(Fork::Fulu);
    for one in made {
        for sidecar in &one.columns {
            let column = client.database.column(&one.root, sidecar.index).unwrap();
            if NOW.contains(&sidecar.index) {
                assert_eq!(
                    column,
                    Some(encode(&s, sidecar)),
                    "{}",
                    one.signed.message.slot
                );
            } else {
                assert_eq!(column, None);
            }
        }
    }
}

#[test]
fn new_columns_of_older_blocks_come_from_others() {
    for ways in [
        vec![Way::Honest],
        vec![Way::BadProof, Way::Honest],
        vec![Way::BadPath, Way::Honest],
    ] {
        with_nodes("columns", ways.len() + 1, |nodes, made, beginning| {
            let mut backfill = Backfiller::new(&nodes[0], BEFORE.to_vec(), 0);
            let writer = backfill.take_writer().unwrap();
            for peer in 1..=ways.len() as u64 {
                backfill.update(peer, status(), (0..128).collect());
            }
            assert_eq!(backfill.earliest(&nodes[0]), 0);
            backfill.keep_columns(NOW.to_vec(), CHANGE);
            assert_eq!(backfill.earliest(&nodes[0]), CHANGE);
            // Until they are here, older columns aren't packed.
            assert_eq!(backfill.columns_settled_from(&nodes[0]), CHANGE);
            let blames = run(nodes, &ways, &mut backfill, Some(&writer), made, 300).blames;
            assert_eq!(backfill.earliest(&nodes[0]), 0);
            assert_eq!(backfill.columns_settled_from(&nodes[0]), 0);
            check(&nodes[0], made);
            // As a restart would read it.
            let text = std::fs::read_to_string(beginning).unwrap();
            let words: Vec<&str> = text.split_whitespace().collect();
            assert_eq!(words[2..], ["0", "10", "33", "70", "101"]);
            if ways.len() == 1 {
                assert!(blames.is_empty());
            } else {
                assert!(blames.get(&1).is_some_and(|count| *count > 0), "{blames:?}");
                assert!(!blames.contains_key(&2));
            }
        });
    }
}

#[test]
fn nothing_is_fetched_before_the_blocks_are_final() {
    with_nodes("final", 2, |nodes, made, _| {
        let mut backfill = Backfiller::new(&nodes[0], BEFORE.to_vec(), 0);
        let writer = backfill.take_writer().unwrap();
        backfill.update(1, status(), (0..128).collect());
        backfill.keep_columns(NOW.to_vec(), CHANGE);
        let finalized = nodes[0].store.finalized;
        nodes[0].store.finalized.epoch = 1;
        let orders = Queue::new();
        let now = nodes[0].store.time_ms;
        backfill.run(&mut nodes[0], &orders, now, true);
        write(&mut backfill, &writer, &mut nodes[0]);
        assert!(orders.take().is_empty());
        assert_eq!(backfill.earliest(&nodes[0]), CHANGE);
        // Once they are, a restart that kept the change goes on from it.
        nodes[0].store.finalized = finalized;
        let mut again = Backfiller::new(&nodes[0], NOW.to_vec(), CHANGE);
        let writer = again.take_writer().unwrap();
        again.update(1, status(), (0..128).collect());
        run(nodes, &[Way::Honest], &mut again, Some(&writer), made, 300);
        assert_eq!(again.earliest(&nodes[0]), 0);
        check(&nodes[0], made);
    });
}

#[test]
fn columns_are_told_only_once_they_are_written() {
    with_nodes("slow", 2, |nodes, made, beginning| {
        let mut backfill = Backfiller::new(&nodes[0], BEFORE.to_vec(), 0);
        let writer = backfill.take_writer().unwrap();
        backfill.update(1, status(), (0..128).collect());
        backfill.keep_columns(NOW.to_vec(), CHANGE);
        write(&mut backfill, &writer, &mut nodes[0]);
        // Then the writer writes nothing, as if the disk were too busy. What came waits,
        // and what the node tells stays where it was. Once some wait, it asks for no more.
        backfill.most_waiting = 1;
        let lowest = run(nodes, &[Way::Honest], &mut backfill, None, made, 50).lowest;
        assert!(lowest > LAST / 4, "it asked down to slot {lowest}");
        backfill.most_waiting = usize::MAX;
        assert_eq!(backfill.earliest(&nodes[0]), CHANGE);
        assert!(!has_all_from(&nodes[0], made, 0));
        // Once the writer has written a job, the node hears of it, and tells it.
        assert!(writer.work());
        assert_eq!(backfill.earliest(&nodes[0]), CHANGE);
        write(&mut backfill, &writer, &mut nodes[0]);
        let told = backfill.earliest(&nodes[0]);
        assert!(told < CHANGE, "{told}");
        assert!(has_all_from(&nodes[0], made, told));
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            made,
            300,
        );
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check(&nodes[0], made);
        let text = std::fs::read_to_string(beginning).unwrap();
        let words: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(words[2..], ["0", "10", "33", "70", "101"]);
    });
}

/// Another thread checks the columns, and an answer ends for the plan only after that.
#[test]
fn columns_are_checked_beside_the_chain() {
    with_nodes("beside", 3, |nodes, made, _| {
        let ways = [Way::BadProof, Way::Honest];
        let mut backfill = Backfiller::new(&nodes[0], BEFORE.to_vec(), 0);
        let writer = backfill.take_writer().unwrap();
        let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
        backfill.set_proving(Some(proving));
        // Those of one answer are checked in several parts, and it ends after the last.
        backfill.most_gathered = 3;
        for peer in 1..=2 {
            backfill.update(peer, status(), (0..128).collect());
        }
        backfill.keep_columns(NOW.to_vec(), CHANGE);
        // As long as nobody checks them, each node has one request, and none is asked twice.
        let seen = run(nodes, &ways, &mut backfill, Some(&writer), made, 40);
        assert_eq!(seen.asked, 2);
        assert!(seen.blames.is_empty());
        assert_eq!(backfill.earliest(&nodes[0]), CHANGE);

        let thread = std::thread::spawn(move || prover.run());
        let seen = run(nodes, &ways, &mut backfill, Some(&writer), made, 20_000);
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check(&nodes[0], made);
        assert!(seen.blames.get(&1).is_some_and(|count| *count > 0));
        assert!(!seen.blames.contains_key(&2));
        // The thread ends with the chain.
        drop(backfill);
        thread.join().unwrap();
    });
}

/// What was asked before the walk began again, or of a node that is gone, is of no use to
/// anyone, and nobody else is blamed for it.
#[test]
fn late_columns_belong_to_nobody() {
    for is_gone in [false, true] {
        with_nodes("nobody", 3, |nodes, made, _| {
            let mut backfill = Backfiller::new(&nodes[0], BEFORE.to_vec(), 0);
            let writer = backfill.take_writer().unwrap();
            let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
            backfill.set_proving(Some(proving));
            backfill.update(1, status(), (0..128).collect());
            backfill.keep_columns(NOW.to_vec(), CHANGE);
            let lies = [Way::BadProof, Way::BadProof];
            assert_eq!(
                run(nodes, &lies, &mut backfill, Some(&writer), made, 10).asked,
                1
            );
            if is_gone {
                backfill.remove(1, nodes[0].store.time_ms);
            } else {
                backfill.keep_columns(NOW.to_vec(), CHANGE);
            }
            backfill.update(2, status(), (0..128).collect());
            let honest = [Way::Honest, Way::Honest];
            // Its first requests are out before the late columns are checked.
            let seen = run(nodes, &honest, &mut backfill, Some(&writer), made, 10);
            assert!(seen.asked > 0);
            let thread = std::thread::spawn(move || prover.run());
            let seen = run(nodes, &honest, &mut backfill, Some(&writer), made, 20_000);
            assert!(seen.blames.is_empty(), "{:?}", seen.blames);
            assert_eq!(backfill.earliest(&nodes[0]), 0);
            check(&nodes[0], made);
            drop(backfill);
            thread.join().unwrap();
        });
    }
}
