// Blocks of Fulu that a node fetches backwards, with their columns. Those of 64 slots go straight
// into one pack, and blocks wait until all others of the same pack are here.

use super::backfill::{SETUP, Way, histories, key, restart, run, with_nodes_from, write};
use super::gloas::genesis;
use super::packing::note_anchor;
use crate::backfill::Backfiller;
use crate::node::Node;
use crate::packing::Packer;
use crate::prover::Prover;
use crate::writer::Writer;
use kzg::CellProver;
use produce::column_sidecars;
use reqresp::StatusV2;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use store::{Kind, Name, Place, Record};
use transition::constants::DOMAIN_BEACON_PROPOSER;
use transition::signing;
use types::network::DataColumnSidecar;
use types::{FAR_FUTURE, FORKS, Fork, Root, SignedBeaconBlock, Spec, Ssz, encode};

/// The columns that the node keeps.
const KEPT: [u64; 3] = [10, 33, 70];

/// The slot of the block that the node starts from, in the fifth pack.
const LAST: u64 = 290;

struct Made {
    signed: SignedBeaconBlock,
    root: Root,
    columns: Vec<DataColumnSidecar>,
}

impl Made {
    fn slot(&self) -> u64 {
        self.signed.message.slot
    }
}

fn spec() -> Spec {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    spec
}

/// Signed blocks after the genesis, with a blob in every fourth one. Some slots have none.
fn chain(node: &Node) -> Vec<Made> {
    let s = node.settings.spec.at(Fork::Fulu);
    let genesis_root = node.store.genesis_validators_root;
    let version = s.version_of(Fork::Fulu);
    let domain = signing::domain(&s, DOMAIN_BEACON_PROPOSER, version, genesis_root);
    let prover = CellProver::new(&SETUP);
    let blobs: Vec<_> = (0..3)
        .map(|i| {
            let mut blob = vec![0; 131_072];
            for place in 0..2_000 {
                blob[place * 32 + 7] = (place * (i + 3)) as u8;
            }
            let commitment = SETUP.blob_to_kzg_commitment(&blob).unwrap();
            let (cells, proofs) = prover.compute_cells_and_kzg_proofs(&SETUP, &blob).unwrap();
            (commitment, cells, proofs)
        })
        .collect();
    let mut parent = node.anchor.root;
    let mut made = Vec::new();
    for slot in 1..=LAST {
        if slot % 7 == 3 && slot != LAST {
            continue;
        }
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message.slot = slot;
        signed.message.proposer_index = slot % 16;
        signed.message.parent_root = parent;
        signed.message.state_root = signing::signing_root_of(&[slot as u8; 32], &parent);
        let blob = (slot % 4 == 0).then(|| &blobs[slot as usize % 3]);
        if let Some((commitment, _, _)) = blob {
            signed.message.body.blob_kzg_commitments.push(*commitment);
        }
        let message = signing::signing_root(&s, &signed.message, &domain);
        signed.signature = key(slot % 16).sign(&message).to_bytes();
        let columns = match blob {
            Some((_, cells, proofs)) => {
                column_sidecars(&s, &signed, std::slice::from_ref(cells), proofs).unwrap()
            }
            None => Vec::new(),
        };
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

/// A node that starts from the newest block, and others that have all.
fn with_nodes(name: &str, count: usize, look: impl FnOnce(&mut [Node], &[Made])) {
    let spec = spec();
    let name = format!("columns-{name}");
    with_nodes_from(&spec, &genesis(&spec), &name, count, |nodes| {
        let made = chain(&nodes[0]);
        let s = spec.at(Fork::Fulu);
        for server in nodes[1..].iter_mut() {
            for one in &made {
                let mut records = vec![Record::block(one.root, encode(&s, &one.signed)).unwrap()];
                let columns: Vec<_> = one
                    .columns
                    .iter()
                    .map(|sidecar| (sidecar.index, encode(&s, sidecar)))
                    .collect();
                records.extend(Record::columns(one.slot(), one.root, columns));
                server.database.save(&records).unwrap();
            }
        }
        let last = made.last().unwrap();
        let node = &mut nodes[0];
        let record = Record::block(last.root, encode(&s, &last.signed)).unwrap();
        node.database.save(&[record]).unwrap();
        node.anchor = Place {
            slot: LAST,
            root: last.root,
        };
        node.first_block = None;
        let ms = spec.slot_duration_ms;
        node.store.time_ms = node.store.genesis_time_ms + (LAST + 40) * ms + ms / 2;
        look(nodes, &made);
    });
}

/// Begins to fetch from what is on the node's disk.
fn begin(nodes: &[Node]) -> (Backfiller, Writer) {
    let mut backfill = Backfiller::new(&nodes[0], KEPT.to_vec(), 0);
    let writer = backfill.take_writer().unwrap();
    for peer in 1..nodes.len() as u64 {
        meet(&mut backfill, peer);
    }
    (backfill, writer)
}

/// Another node, which has all blocks and columns, connects.
fn meet(backfill: &mut Backfiller, peer: u64) {
    let status = StatusV2 {
        fork_digest: [0; 4],
        finalized_root: [0; 32],
        finalized_epoch: 0,
        head_root: [0; 32],
        head_slot: LAST + 40,
        earliest_available_slot: 0,
    };
    backfill.update(peer, status, (0..128).collect());
}

/// The files of a kind in the node's folder.
fn files(node: &Node, kind: Kind) -> Vec<PathBuf> {
    let folder = format!("{}/{}", node.settings.folder, kind.folder());
    let mut files: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

fn path_of(node: &Node, name: Name) -> PathBuf {
    PathBuf::from(node.settings.folder).join(name.path())
}

fn pack(number: u64) -> Name {
    Name::numbered(Kind::ColumnPack, number)
}

/// The numbers of the packs of columns.
fn packs(node: &Node) -> Vec<u64> {
    let mut numbers = Vec::new();
    for number in 0..10 {
        if path_of(node, pack(number)).exists() {
            numbers.push(number);
        }
    }
    numbers
}

/// The slots before the anchor's pack whose columns have a file of their own.
fn alone(node: &Node, made: &[Made]) -> Vec<u64> {
    let mask = KEPT.iter().fold(0, |mask, column| mask | 1 << column);
    made.iter()
        .filter(|one| path_of(node, Name::of_columns(one.slot(), one.root, mask)).exists())
        .map(Made::slot)
        .filter(|slot| *slot < 256)
        .collect()
}

/// Has another thread pack all that no restart needs, once the node has noted where it starts.
fn pack_the_rest(node: &mut Node, made: &[Made]) {
    for one in &made[made.len() - 2..] {
        note_anchor(node, one.slot(), one.root);
    }
    let (packer, mut packing) = Packer::new(node.database.files());
    let thread = std::thread::spawn(move || packer.run());
    let mut now = 0;
    for round in 0..20_000 {
        // On a busy machine, the thread takes longer.
        if round >= 200 && alone(node, made).is_empty() {
            break;
        }
        packing.run_at(now, node, 0);
        now += 100_000;
        crate::clock::pause(1);
    }
    drop(packing);
    thread.join().unwrap();
}

/// All blocks from a slot on are there, byte for byte, with the columns that the node keeps.
fn check_from(node: &Node, made: &[Made], from: u64) {
    let s = node.settings.spec.at(Fork::Fulu);
    for one in made.iter().filter(|one| one.slot() >= from) {
        let slot = one.slot();
        let ssz = node.database.block(&one.root).unwrap();
        assert_eq!(ssz, Some(encode(&s, &one.signed)), "slot {slot}");
        for sidecar in &one.columns {
            let column = node.database.column(&one.root, sidecar.index).unwrap();
            let wanted = KEPT.contains(&sidecar.index).then(|| encode(&s, sidecar));
            assert_eq!(column, wanted, "slot {slot}, column {}", sidecar.index);
        }
    }
}

#[test]
fn whole_packs_are_written_at_once() {
    with_nodes("packs", 2, |nodes, made| {
        let (mut backfill, writer) = begin(nodes);
        let mut blames = HashMap::new();
        let mut told = Vec::new();
        for _ in 0..500 {
            run(
                nodes,
                &[Way::Honest],
                &mut backfill,
                Some(&writer),
                1,
                &mut blames,
            );
            let earliest = backfill.earliest(&nodes[0]);
            if told.last() != Some(&earliest) {
                told.push(earliest);
            }
            if earliest <= LAST {
                check_from(&nodes[0], made, earliest);
            }
        }
        assert!(blames.is_empty() && !backfill.is_fetching());
        // It tells of blocks only once all of their pack are here. The anchor's own columns, which
        // it began without, come first. Slot 192 has no block.
        assert_eq!(told, [LAST, 256, 193, 128, 64, 0]);
        // Files of their own have only the columns beside the anchor's.
        assert_eq!(packs(&nodes[0]), [0, 1, 2, 3]);
        let alone = made
            .iter()
            .filter(|one| one.slot() >= 256 && !one.columns.is_empty());
        assert_eq!(files(&nodes[0], Kind::Columns).len(), alone.count());
        assert!(
            nodes[0]
                .database
                .index()
                .columns_packable(0, 100)
                .is_empty()
        );
        restart(&mut nodes[0]);
        check_from(&nodes[0], made, 0);
        assert_eq!(nodes[0].database.index().history().unwrap().oldest.slot, 0);
    });
}

/// Blocks with much data don't wait for the others of their pack. The columns get files, which
/// are packed later.
#[test]
fn large_blocks_wait_for_no_others() {
    with_nodes("large", 2, |nodes, made| {
        let (mut backfill, writer) = begin(nodes);
        backfill.most_held = 10_000;
        let mut blames = HashMap::new();
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            500,
            &mut blames,
        );
        assert!(blames.is_empty());
        check_from(&nodes[0], made, 0);
        assert!(files(&nodes[0], Kind::Columns).len() > 40);
        // No pack was written before all of it were here.
        let split = alone(&nodes[0], made);
        assert!(split.len() > 30, "{split:?}");
        let packs = packs(&nodes[0]);
        assert!(split.iter().all(|slot| !packs.contains(&(slot / 64))));
        pack_the_rest(&mut nodes[0], made);
        assert_eq!(alone(&nodes[0], made), []);
        check_from(&nodes[0], made, 0);
    });
}

/// A crash comes after the pack, but before the history that names its blocks, and maybe before
/// these. Nothing is lost, and the pack is as it was.
#[test]
fn a_crash_after_the_pack_loses_nothing() {
    for has_blocks in [true, false] {
        with_nodes("crash", 2, |nodes, made| {
            let (mut backfill, writer) = begin(nodes);
            let mut blames = HashMap::new();
            while backfill.earliest(&nodes[0]) > 256 {
                run(
                    nodes,
                    &[Way::Honest],
                    &mut backfill,
                    Some(&writer),
                    1,
                    &mut blames,
                );
            }
            let noted = nodes[0].database.index().history().unwrap();
            assert_eq!((noted.oldest.slot, packs(&nodes[0])), (256, vec![]));
            // The next job is written, but the chain's thread doesn't hear of it.
            let before = files(&nodes[0], Kind::Block);
            for _ in 0..100 {
                run(nodes, &[Way::Honest], &mut backfill, None, 1, &mut blames);
                if writer.work() {
                    break;
                }
            }
            assert_eq!(packs(&nodes[0]), [3]);
            let path = path_of(&nodes[0], pack(3));
            let bytes = std::fs::read(&path).unwrap();
            drop(backfill);
            std::fs::remove_file(histories(&nodes[0]).pop().unwrap()).unwrap();
            if !has_blocks {
                for file in files(&nodes[0], Kind::Block) {
                    if !before.contains(&file) {
                        std::fs::remove_file(file).unwrap();
                    }
                }
            }
            restart(&mut nodes[0]);
            assert_eq!(nodes[0].database.index().history(), Some(noted));
            check_from(&nodes[0], made, 256);
            let (mut backfill, writer) = begin(nodes);
            run(
                nodes,
                &[Way::Honest],
                &mut backfill,
                Some(&writer),
                500,
                &mut blames,
            );
            assert_eq!(backfill.earliest(&nodes[0]), 0);
            assert!(blames.is_empty());
            check_from(&nodes[0], made, 0);
            assert_eq!(packs(&nodes[0]), [0, 1, 2, 3]);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        });
    }
}

/// Where a pack is that can't be read, nothing takes its place, and columns get files.
#[test]
fn a_broken_pack_stays_and_costs_nothing() {
    with_nodes("broken", 2, |nodes, made| {
        let path = path_of(&nodes[0], pack(2));
        std::fs::write(&path, b"broken").unwrap();
        let (mut backfill, writer) = begin(nodes);
        let mut blames = HashMap::new();
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            500,
            &mut blames,
        );
        assert!(blames.is_empty());
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check_from(&nodes[0], made, 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"broken");
        let alone = |one: &&Made| {
            let slot = one.slot();
            !one.columns.is_empty() && (slot >= 256 || (128..192).contains(&slot))
        };
        let count = made.iter().filter(alone).count();
        assert_eq!(files(&nodes[0], Kind::Columns).len(), count);
    });
}

/// A block comes with a wrong signature while others below it wait for their pack. Those after it
/// are saved. It and all below it come again from another node, and each only once.
#[test]
fn a_bad_block_splits_its_pack() {
    for is_beside in [false, true] {
        with_nodes("bad", 3, |nodes, made| {
            // It knows the other node only once the first one's block was refused.
            let (mut backfill, writer) = begin(&nodes[..2]);
            let mut thread = None;
            if is_beside {
                let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
                backfill.set_proving(Some(proving));
                thread = Some(std::thread::spawn(move || prover.run()));
            }
            let mut blames = HashMap::new();
            let ways = [Way::BadBlock(151), Way::Honest];
            let mut told = Vec::new();
            for _ in 0..10_000 {
                run(nodes, &ways, &mut backfill, Some(&writer), 1, &mut blames);
                let earliest = backfill.earliest(&nodes[0]);
                if told.last() != Some(&earliest) {
                    told.push(earliest);
                    if earliest == 152 {
                        meet(&mut backfill, 2);
                    }
                }
                if !backfill.is_fetching() {
                    break;
                }
            }
            assert!(told.is_sorted_by(|a, b| a > b), "{told:?}");
            assert!(told.contains(&152) && told.last() == Some(&0), "{told:?}");
            assert!(blames.contains_key(&1) && !blames.contains_key(&2));
            check_from(&nodes[0], made, 0);
            assert_eq!(packs(&nodes[0]), [0, 1, 2, 3]);
            let split: Vec<u64> = (128..152).step_by(4).filter(|slot| slot % 7 != 3).collect();
            assert_eq!(alone(&nodes[0], made), split);
            drop(backfill);
            if let Some(thread) = thread {
                thread.join().unwrap();
            }
            // They join the others of their pack later.
            pack_the_rest(&mut nodes[0], made);
            assert_eq!(alone(&nodes[0], made), []);
            restart(&mut nodes[0]);
            check_from(&nodes[0], made, 0);
        });
    }
}

/// If the disk refuses a pack, none of its blocks count, and they are fetched again.
#[test]
fn blocks_wait_for_their_pack() {
    with_nodes("refused", 2, |nodes, made| {
        // Nothing can be written where a folder is.
        let in_the_way = path_of(&nodes[0], pack(3)).with_extension("columnpack.part");
        std::fs::create_dir(&in_the_way).unwrap();
        let (mut backfill, writer) = begin(nodes);
        let mut blames = HashMap::new();
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            60,
            &mut blames,
        );
        assert_eq!(backfill.earliest(&nodes[0]), 256);
        assert_eq!(
            nodes[0].database.index().history().unwrap().oldest.slot,
            256
        );
        check_from(&nodes[0], made, 256);
        std::fs::remove_dir(&in_the_way).unwrap();
        run(
            nodes,
            &[Way::Honest],
            &mut backfill,
            Some(&writer),
            500,
            &mut blames,
        );
        assert_eq!(backfill.earliest(&nodes[0]), 0);
        check_from(&nodes[0], made, 0);
        let mut backfill = Some(backfill);
        write(backfill.as_mut().unwrap(), &writer, &mut nodes[0]);
        assert_eq!(packs(&nodes[0]), [0, 1, 2, 3]);
    });
}
