use super::*;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use store::{Checkpoint, History, Keep, Kind, Name, Place, Pointers, Record, Root};

const NETWORK: Root = [9; 32];

/// A folder that is gone when the test is over.
struct Scratch(String);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("store-{}-{name}", std::process::id()));
        Scratch(path.to_str().unwrap().to_string())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn state(slot: u64) -> Vec<u8> {
    let mut ssz = vec![3; 8];
    ssz.extend_from_slice(&NETWORK);
    ssz.extend_from_slice(&slot.to_le_bytes());
    ssz.resize(5000, slot as u8);
    ssz
}

fn block(slot: u8) -> Vec<u8> {
    let mut ssz = vec![100, 0, 0, 0];
    ssz.resize(100, 1);
    ssz.extend_from_slice(&(slot as u64).to_le_bytes());
    ssz.extend_from_slice(&[2; 8]);
    ssz.extend_from_slice(&[slot - 1; 32]);
    ssz.resize(500, slot);
    ssz
}

/// Block `n` has the root `n n n ..`.
fn at(slot: u8) -> Place {
    Place {
        slot: slot as u64,
        root: [slot; 32],
    }
}

fn pointers(anchor: u8, head: u8) -> Pointers {
    let checkpoint = Checkpoint {
        epoch: anchor as u64 / 4,
        root: [anchor; 32],
    };
    Pointers {
        network: NETWORK,
        anchor: at(anchor),
        head: at(head),
        justified: checkpoint,
        finalized: checkpoint,
    }
}

/// Each block has the columns 3 and 5, in one file, or alone as older versions saved them.
fn columns(slot: u8) -> Record {
    let (at, root) = (slot as u64, [slot; 32]);
    if slot % 2 == 0 {
        Record::column(at, root, 3, vec![slot; 80])
    } else {
        let columns = vec![(5, vec![slot; 90]), (3, vec![slot; 80])];
        Record::columns(at, root, columns).unwrap()
    }
}

fn fill(database: &mut Database) {
    let genesis = Record::state([0; 32], state(0)).unwrap();
    database.save(&[genesis]).unwrap();
    for slot in 1..=20 {
        database
            .save(&[
                Record::block([slot; 32], block(slot)).unwrap(),
                Record::envelope(slot as u64, [slot; 32], vec![slot; 70]),
                columns(slot),
            ])
            .unwrap();
        database.point(pointers(0, slot)).unwrap();
    }
}

#[test]
fn a_restart_finds_what_was_saved() {
    let scratch = Scratch::new("restart");
    let new = Database::open(&scratch.0, NETWORK).unwrap();
    assert!(new.found.is_none() && new.blocks.is_empty());
    let mut database = new.database;
    fill(&mut database);
    drop(database);

    let again = Database::open(&scratch.0, NETWORK).unwrap();
    let found = again.found.unwrap();
    assert!(found.is_whole && again.broken.is_empty());
    assert_eq!((found.pointers, found.state), (pointers(0, 20), state(0)));
    assert_eq!(again.blocks, (1..=20).map(at).collect::<Vec<_>>());
    let mut database = again.database;
    for slot in 1..=20 {
        let root = [slot; 32];
        assert_eq!(database.block(&root).unwrap(), Some(block(slot)));
        assert_eq!(database.envelope(&root).unwrap(), Some(vec![slot; 70]));
        assert_eq!(database.column(&root, 3).unwrap(), Some(vec![slot; 80]));
        assert_eq!(database.column(&root, 4).unwrap(), None);
        let fifth = (slot % 2 == 1).then(|| vec![slot; 90]);
        assert_eq!(database.column(&root, 5).unwrap(), fifth);
    }

    // Finality moves the anchor twice, and then the first one's blocks go.
    let keep = Keep {
        blocks_from: u64::MAX,
        columns_from: u64::MAX,
        periods_from: u64::MAX,
    };
    for anchor in [8, 16] {
        let record = Record::state([anchor; 32], state(anchor as u64)).unwrap();
        database.save(&[record]).unwrap();
        database.point(pointers(anchor, 20)).unwrap();
        database.prune(&keep).unwrap();
    }
    assert_eq!(database.block(&[7; 32]).unwrap(), None);
    assert_eq!(database.block(&[8; 32]).unwrap(), Some(block(8)));
    let count = |folder: &str| {
        fs::read_dir(format!("{}/{folder}", scratch.0))
            .unwrap()
            .count()
    };
    assert_eq!((count("states"), count("blocks")), (2, 13));
}

#[test]
fn only_one_program_uses_a_folder() {
    let scratch = Scratch::new("lock");
    let first = Database::open(&scratch.0, NETWORK).unwrap();
    let second = Database::open(&scratch.0, NETWORK);
    assert!(second.is_err_and(|error| error.contains("in use")));
    drop(first);
    assert!(Database::open(&scratch.0, NETWORK).is_ok());
}

/// The threads that write go on for a while after the database is gone, as a node stops.
#[test]
fn the_lock_lasts_while_another_thread_writes() {
    let scratch = Scratch::new("lock-files");
    let first = Database::open(&scratch.0, NETWORK).unwrap().database;
    let (files, lock) = (first.files(), first.lock());
    drop(first);
    let second = Database::open(&scratch.0, NETWORK);
    assert!(second.is_err_and(|error| error.contains("in use")));
    let record = Record::block(at(3).root, block(3)).unwrap();
    let name = record.name;
    files.write(&[record]).unwrap();
    drop(lock);
    let restart = Database::open(&scratch.0, NETWORK).unwrap().database;
    assert!(restart.files().read(&name).unwrap().is_some());
}

#[test]
fn another_network_is_refused() {
    let scratch = Scratch::new("network");
    fill(&mut Database::open(&scratch.0, NETWORK).unwrap().database);
    let other = Database::open(&scratch.0, [8; 32]);
    assert!(other.is_err_and(|error| error.contains("another network")));
    assert!(Database::open(&scratch.0, NETWORK).unwrap().found.is_some());
}

#[test]
fn half_written_files_go_and_strangers_stay() {
    let scratch = Scratch::new("part");
    fill(&mut Database::open(&scratch.0, NETWORK).unwrap().database);
    let part = format!("{}/blocks/x.block.part", scratch.0);
    let stranger = format!("{}/blocks/notes.txt", scratch.0);
    fs::write(&part, "half").unwrap();
    fs::write(&stranger, "mine").unwrap();
    assert!(Database::open(&scratch.0, NETWORK).unwrap().found.is_some());
    assert!(!Path::new(&part).exists() && Path::new(&stranger).exists());
}

#[test]
fn keys_come_back_and_their_files_are_joined() {
    let scratch = Scratch::new("keys");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    let mut all = Vec::new();
    for i in 0..40u8 {
        let pair = ([i; 48], [i + 1; 96]);
        database.save_keys(&[pair]).unwrap();
        all.push(pair);
    }
    assert_eq!(database.keys().unwrap(), all);
    assert_eq!(database.index().keys().len(), 1);
    drop(database);
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    assert_eq!(database.keys().unwrap(), all);

    // A bad file costs its keys, and nothing else.
    database.save_keys(&[([50; 48], [51; 96])]).unwrap();
    let first = format!("{}/{}", scratch.0, database.index().keys()[0].path());
    fs::write(first, "nothing").unwrap();
    assert_eq!(database.keys().unwrap(), [([50; 48], [51; 96])]);
}

#[test]
fn a_damaged_column_counts_as_missing() {
    let scratch = Scratch::new("columns");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    let record = columns(1);
    let path = format!("{}/{}", scratch.0, record.name.path());
    database.save(&[record]).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &changed).unwrap();
    assert_eq!(database.column(&[1; 32], 3).unwrap(), Some(vec![1; 80]));
    assert_eq!(database.column(&[1; 32], 5).unwrap(), None);
    for size in [bytes.len() - 1, 200, 10, 0] {
        std::fs::write(&path, &bytes[..size]).unwrap();
        assert_eq!(database.column(&[1; 32], 5).unwrap(), None);
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(database.column(&[1; 32], 3).unwrap(), None);
}

#[test]
fn a_failed_write_isnt_in_the_index() {
    let scratch = Scratch::new("fail");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    fill(&mut database);
    fs::remove_dir_all(format!("{}/blocks", scratch.0)).unwrap();
    let record = Record::block([21; 32], block(21)).unwrap();
    assert!(database.save(&[record]).is_err());
    assert!(database.point(pointers(0, 21)).is_err());
}

/// Blocks from before the anchor, saved the newest first, as they are fetched.
#[test]
fn a_history_of_older_blocks_comes_back() {
    let scratch = Scratch::new("history");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    database
        .save(&[
            Record::state([12; 32], state(12)).unwrap(),
            Record::block([12; 32], block(12)).unwrap(),
        ])
        .unwrap();
    for head in 13..=20 {
        database
            .save(&[Record::block([head; 32], block(head)).unwrap()])
            .unwrap();
        database.point(pointers(12, head)).unwrap();
    }
    let history = |slot: u8| History {
        oldest: at(slot),
        parent: [slot - 1; 32],
    };
    assert!(database.index().history().is_none());
    // The block has to be there first.
    assert!(database.save_history(&history(11)).is_err());
    for slot in (5..12).rev() {
        database
            .save(&[
                Record::blob(slot as u64, [slot; 32], 0, vec![slot; 90]),
                Record::block([slot; 32], block(slot)).unwrap(),
            ])
            .unwrap();
        database.save_history(&history(slot)).unwrap();
    }
    assert_eq!(database.index().history(), Some(history(5)));
    drop(database);

    let again = Database::open(&scratch.0, NETWORK).unwrap();
    assert!(again.found.unwrap().is_whole && again.broken.is_empty());
    let mut database = again.database;
    assert_eq!(database.index().history(), Some(history(5)));
    assert_eq!(database.blob(&[7; 32], 0).unwrap(), Some(vec![7; 90]));
    assert_eq!(database.blob(&[7; 32], 1).unwrap(), None);
    assert_eq!(database.block(&[5; 32]).unwrap(), Some(block(5)));

    // Older blobs go when columns would, and two histories stay.
    let keep = Keep {
        blocks_from: 0,
        columns_from: 8,
        periods_from: 0,
    };
    database.prune(&keep).unwrap();
    assert_eq!(database.blob(&[7; 32], 0).unwrap(), None);
    assert_eq!(database.blob(&[8; 32], 0).unwrap(), Some(vec![8; 90]));
    assert_eq!(database.block(&[5; 32]).unwrap(), Some(block(5)));
    let count = |folder: &str| {
        fs::read_dir(format!("{}/{folder}", scratch.0))
            .unwrap()
            .count()
    };
    assert_eq!((count("history"), count("blobs")), (2, 4));

    // If the newest history can't be read, the one before it counts.
    let mut newest: Vec<_> = fs::read_dir(format!("{}/history", scratch.0))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    newest.sort();
    fs::write(newest.last().unwrap(), b"broken").unwrap();
    drop(database);
    let again = Database::open(&scratch.0, NETWORK).unwrap();
    assert_eq!(again.database.index().history(), Some(history(6)));
}

/// Records that are on their way to the disk can be read, but don't count as written yet.
#[test]
fn what_is_still_written_can_be_read() {
    let scratch = Scratch::new("coming");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    fill(&mut database);
    let files = database.files();
    let mut all = Vec::new();
    for slot in [22u8, 21] {
        all.push(Arc::new(vec![
            Record::block([slot; 32], block(slot)).unwrap(),
            Record::envelope(slot as u64, [slot; 32], vec![slot; 70]),
            columns(slot),
        ]));
    }
    for (records, slot) in all.iter().zip([22u8, 21]) {
        let root = [slot; 32];
        assert_eq!(database.slot_of_block(&root), None);
        assert_eq!(database.slot_of_envelope(&root), None);
        assert_eq!(database.slot_of_column(&root, 3), None);
        assert_eq!(database.block(&root).unwrap(), None);
        database.expect(records);
    }
    let look = |database: &Database| {
        for slot in [20u8, 21, 22] {
            let (at, root) = (Some(slot as u64), [slot; 32]);
            assert_eq!(database.slot_of_block(&root), at);
            assert_eq!(database.slot_of_envelope(&root), at);
            assert_eq!(database.slot_of_column(&root, 3), at);
            assert_eq!(database.slot_of_column(&root, 4), None);
            assert_eq!(database.block(&root).unwrap(), Some(block(slot)));
            assert_eq!(database.envelope(&root).unwrap(), Some(vec![slot; 70]));
            assert_eq!(database.column(&root, 3).unwrap(), Some(vec![slot; 80]));
            let other = (slot % 2 == 1).then(|| vec![slot; 90]);
            assert_eq!(database.column(&root, 5).unwrap(), other);
            assert_eq!(database.column(&root, 4).unwrap(), None);
        }
        let places = [at(19), at(20), at(21), at(22)];
        assert_eq!(database.blocks_between(19, 30), places);
        assert_eq!(database.blocks_between(20, 21), places[1..3]);
    };
    look(&database);
    assert_eq!(database.index().block(&[21; 32]), None);
    assert!(database.point(pointers(0, 21)).is_err());

    // One counts while the other is on its way, but it has no use for pointers without the
    // block before it.
    files.write(&all[0]).unwrap();
    database.learn_records(&all[0]);
    look(&database);
    assert!(database.point(pointers(0, 22)).is_err());
    files.write(&all[1]).unwrap();
    database.learn_records(&all[1]);
    look(&database);
    database.point(pointers(0, 22)).unwrap();
    // From now on they are read from the disk.
    files.remove(&[all[0][0].name]).unwrap();
    assert_eq!(database.block(&[22; 32]).unwrap(), None);
}

/// Another thread writes and removes records, and the database hears of them afterwards. A
/// payload that turned out invalid goes, and stays gone after a restart.
#[test]
fn another_thread_writes_and_removes() {
    let scratch = Scratch::new("thread");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    fill(&mut database);
    let files = database.files();
    let records = [
        Record::block([21; 32], block(21)).unwrap(),
        Record::envelope(21, [21; 32], vec![21; 70]),
    ];
    files.write(&records).unwrap();
    // Until it hears of the block, pointers to it can't be written.
    assert!(database.point(pointers(0, 21)).is_err());
    database.learn_records(&records);
    database.point(pointers(0, 21)).unwrap();
    assert_eq!(database.envelope(&[21; 32]).unwrap(), Some(vec![21; 70]));
    let names = [
        records[1].name,
        Name::of_block(Kind::Envelope, 22, [22; 32]),
    ];
    files.remove(&names).unwrap();
    database.forget(&names);
    assert_eq!(database.envelope(&[21; 32]).unwrap(), None);
    database.remove_envelope(&[20; 32]).unwrap();
    database.remove_envelope(&[20; 32]).unwrap();
    assert_eq!(database.envelope(&[20; 32]).unwrap(), None);
    drop((database, files));

    let again = Database::open(&scratch.0, NETWORK).unwrap();
    assert_eq!(again.found.unwrap().pointers, pointers(0, 21));
    let database = again.database;
    assert_eq!(database.block(&[21; 32]).unwrap(), Some(block(21)));
    assert_eq!(database.envelope(&[21; 32]).unwrap(), None);
    assert_eq!(database.envelope(&[20; 32]).unwrap(), None);
    assert_eq!(database.envelope(&[19; 32]).unwrap(), Some(vec![19; 70]));
}

fn blinded(slot: u8) -> Record {
    Record::blinded(slot as u64, [slot; 32], &[slot; 70], &[slot; 40])
}

/// A database with blocks up to slot 200 and blinded payloads up to 149. The anchor's slot is
/// 150, so the first two packs can be made.
fn with_old_blocks(path: &str) -> Database {
    let mut database = Database::open(path, NETWORK).unwrap().database;
    let mut records = Vec::new();
    for slot in 1..=200 {
        records.push(Record::block([slot; 32], block(slot)).unwrap());
        if slot < 150 {
            records.push(blinded(slot));
        }
    }
    records.push(Record::state([150; 32], state(150)).unwrap());
    database.save(&records).unwrap();
    database.point(pointers(150, 200)).unwrap();
    database
}

/// Makes the packs that can be made, as the node's thread does, and gives their numbers.
fn pack(database: &mut Database) -> Vec<u64> {
    let mut numbers = Vec::new();
    for (pack, names) in database.index().packable(0, 100) {
        let names = database.files().pack(&pack, &names, &mut Whole).unwrap();
        database.learn_packed(&pack, &names, &[]);
        numbers.push(pack.number);
    }
    assert!(database.index().packable(0, 100).is_empty());
    numbers
}

fn check_all(database: &Database, slots: std::ops::RangeInclusive<u8>) {
    for slot in slots {
        let root = [slot; 32];
        assert_eq!(database.block(&root).unwrap(), Some(block(slot)), "{slot}");
        assert_eq!(database.slot_of_block(&root), Some(slot as u64));
        let payload = (slot < 150).then(|| blinded(slot).content);
        assert_eq!(database.blinded(&root).unwrap(), payload, "{slot}");
        // The threads of the node read without the database.
        let name = Name::of_block(Kind::Block, slot as u64, root);
        let record = database.files().read(&name).unwrap().unwrap();
        assert_eq!(Some(record), Record::block(root, block(slot)));
    }
}

fn count(path: &str, folder: &str) -> usize {
    fs::read_dir(Path::new(path).join(folder)).unwrap().count()
}

#[test]
fn old_blocks_move_into_packs() {
    let scratch = Scratch::new("packs");
    let mut database = with_old_blocks(&scratch.0);
    let single = scratch.0.clone() + "/" + &blinded(77).name.path();
    let bytes = fs::read(&single).unwrap();
    assert_eq!(pack(&mut database), [0, 1]);
    check_all(&database, 1..=200);
    let counts = |of| count(&scratch.0, of);
    assert_eq!(counts("packs"), 2);
    assert_eq!((counts("blocks"), counts("blinded_envelopes")), (73, 22));
    drop(database);

    // A restart knows what is in them. A file that a crash left goes, and the pack stays.
    fs::write(&single, &bytes).unwrap();
    let packs = [0, 1].map(|n| scratch.0.clone() + "/" + &Name::numbered(Kind::Pack, n).path());
    let before = fs::read(&packs[1]).unwrap();
    let again = Database::open(&scratch.0, NETWORK).unwrap();
    assert!(again.broken.is_empty());
    assert_eq!(again.blocks.len(), 51);
    let mut database = again.database;
    check_all(&database, 1..=200);
    assert_eq!(pack(&mut database), [1]);
    assert_eq!(counts("blinded_envelopes"), 22);
    assert_eq!(fs::read(&packs[1]).unwrap(), before);
    check_all(&database, 1..=200);

    // A record that comes later goes into the pack that is there.
    let late = Record::block([250; 32], block(90)).unwrap();
    database.save(std::slice::from_ref(&late)).unwrap();
    assert_eq!(pack(&mut database), [1]);
    assert_ne!(fs::read(&packs[1]).unwrap(), before);
    assert_eq!(counts("blocks"), 73);
    assert_eq!(database.block(&[250; 32]).unwrap(), Some(block(90)));
    check_all(&database, 1..=200);

    // A pack goes once all of it is old.
    let keep = |blocks_from| Keep {
        blocks_from,
        columns_from: 0,
        periods_from: 0,
    };
    database.prune(&keep(127)).unwrap();
    assert_eq!(counts("packs"), 1);
    check_all(&database, 64..=200);
    assert_eq!(database.block(&[63; 32]).unwrap(), None);
    database.prune(&keep(128)).unwrap();
    assert_eq!(counts("packs"), 0);
    check_all(&database, 128..=200);
    assert_eq!(database.blocks_between(0, 127), []);
    drop(database);
    let database = Database::open(&scratch.0, NETWORK).unwrap().database;
    check_all(&database, 128..=200);
    assert_eq!(database.block(&[127; 32]).unwrap(), None);
}

#[test]
fn large_records_are_packed_and_broken_ones_stay_alone() {
    let scratch = Scratch::new("alone");
    let mut database = with_old_blocks(&scratch.0);
    let mut ssz = block(9);
    ssz.resize(70_000, 5);
    let large = Record::block([251; 32], ssz.clone()).unwrap();
    database.save(&[large]).unwrap();
    let path = |name: Name| Path::new(&scratch.0).join(name.path());
    let broken = path(blinded(20).name);
    fs::write(&broken, b"broken").unwrap();
    assert_eq!(pack(&mut database), [0, 1]);
    assert_eq!(database.block(&[251; 32]).unwrap(), Some(ssz));
    assert_eq!(count(&scratch.0, "blocks"), 73);
    assert_eq!(fs::read(&broken).unwrap(), b"broken");
    assert_eq!(database.blinded(&[20; 32]).unwrap(), None);
    check_all(&database, 21..=200);
    check_all(&database, 1..=19);
}

/// A block's root says nothing of its signature, so another block may have the same name.
#[test]
fn another_record_of_the_same_name_isnt_lost() {
    let scratch = Scratch::new("another");
    let mut database = with_old_blocks(&scratch.0);
    assert_eq!(pack(&mut database), [0, 1]);
    let mut ssz = block(40);
    ssz[10] = 77;
    let other = Record::block([40; 32], ssz.clone()).unwrap();
    database.save(&[other]).unwrap();
    let path = scratch.0.clone() + "/" + &Name::numbered(Kind::Pack, 0).path();
    let before = fs::read(&path).unwrap();
    assert_eq!(pack(&mut database), [0]);
    // The one in the pack stays there, and the other one stays alone and is found first.
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(count(&scratch.0, "blocks"), 74);
    assert_eq!(database.block(&[40; 32]).unwrap(), Some(ssz));
    check_all(&database, 41..=200);
}

#[test]
fn a_damaged_pack_gives_nothing_wrong() {
    let scratch = Scratch::new("damaged");
    let mut database = with_old_blocks(&scratch.0);
    pack(&mut database);
    drop(database);
    let name = Name::numbered(Kind::Pack, 1);
    let path = Path::new(&scratch.0).join(name.path());
    let good = fs::read(&path).unwrap();
    let change = |place: usize| {
        let mut bytes = good.clone();
        bytes[place] ^= 1;
        fs::write(&path, bytes).unwrap();
        Database::open(&scratch.0, NETWORK).unwrap()
    };
    // The last group has payloads, and all else can still be read.
    let restart = change(good.len() - 1);
    assert!(restart.broken.is_empty());
    let database = restart.database;
    assert_eq!(database.blinded(&[100; 32]).unwrap(), None);
    assert_eq!(database.block(&[100; 32]).unwrap(), Some(block(100)));
    drop(database);
    // Without the table, nothing is known of what is in it.
    let restart = change(150);
    assert_eq!(restart.broken, [name]);
    let mut database = restart.database;
    assert_eq!(database.slot_of_block(&[100; 32]), None);
    check_all(&database, 128..=200);
    check_all(&database, 1..=63);
    // Nothing takes its place, and what would go into it stays where it is.
    let record = Record::block([100; 32], block(100)).unwrap();
    database.save(&[record]).unwrap();
    let bytes = fs::read(&path).unwrap();
    pack(&mut database);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(database.block(&[100; 32]).unwrap(), Some(block(100)));
    // It goes when it is old, like the others.
    let keep = Keep {
        blocks_from: 128,
        columns_from: 0,
        periods_from: 0,
    };
    database.prune(&keep).unwrap();
    assert_eq!(count(&scratch.0, "packs"), 0);
}

/// What stands for a block without its transactions here.
fn blinded_block(slot: u8) -> Record {
    let whole = block(slot);
    Record::blinded_block([slot; 32], &whole, &whole[..150]).unwrap()
}

/// Blinds the blocks of some slots, and notes how many it got at once.
struct Given<F: Fn(u64) -> bool> {
    is_given: F,
    batches: Vec<usize>,
}

fn some<F: Fn(u64) -> bool>(is_given: F) -> Given<F> {
    Given {
        is_given,
        batches: Vec::new(),
    }
}

impl<F: Fn(u64) -> bool> Blind for Given<F> {
    fn blind(&mut self, blocks: &[Record]) -> Vec<Option<Record>> {
        self.batches.push(blocks.len());
        let blinded = |block: &Record| {
            let ssz = &block.content[..150];
            let is_given = (self.is_given)(block.name.slot);
            is_given.then(|| Record::blinded_block(block.name.root, &block.content, ssz).unwrap())
        };
        blocks.iter().map(blinded).collect()
    }
}

#[test]
fn old_blocks_are_blinded_in_their_packs() {
    let scratch = Scratch::new("blinded-blocks");
    let mut database = with_old_blocks(&scratch.0);
    let single = scratch.0.clone() + "/" + &Name::of_block(Kind::Block, 70, [70; 32]).path();
    let bytes = fs::read(&single).unwrap();
    // The last ones of the first pack have no transactions that can be had again.
    let mut half = some(|slot| slot % 2 == 0 && slot < 100);
    for (pack, names) in database.index().packable(0, 100) {
        let names = database.files().pack(&pack, &names, &mut half).unwrap();
        // Until the database knows it, it finds nothing by the name of the whole block, but it
        // does by the other one.
        let slot = pack.number as u8 * 64 + 10;
        assert_eq!(database.block(&[slot; 32]).unwrap(), None);
        let there = database.blinded_block(&[slot; 32]).unwrap();
        assert_eq!(there, Some(blinded_block(slot).content));
        database.learn_packed(&pack, &names, &[]);
    }
    assert_eq!(half.batches, [32, 31, 32, 32]);
    let check = |database: &Database, is_blinded: &dyn Fn(u8) -> bool| {
        let places = database.blocks_between(0, 300);
        assert_eq!(places.len(), 200);
        for slot in 1..=200 {
            let root = [slot; 32];
            let whole = (!is_blinded(slot)).then(|| block(slot));
            let blinded = is_blinded(slot).then(|| blinded_block(slot).content);
            assert_eq!(database.block(&root).unwrap(), whole, "{slot}");
            assert_eq!(database.blinded_block(&root).unwrap(), blinded, "{slot}");
            let either = database.block_or_blinded(&root).unwrap().unwrap();
            assert_eq!(either, whole.unwrap_or_else(|| block(slot)[..150].to_vec()));
            assert_eq!(database.slot_of_block(&root), Some(slot as u64));
            assert_eq!(places[slot as usize - 1].root, root);
        }
        assert_eq!(database.block_or_blinded(&[222; 32]).unwrap(), None);
    };
    check(&database, &|slot| slot % 2 == 0 && slot < 100);
    drop(database);

    // After a crash, the whole one may be there again. It goes, and the pack stays.
    fs::write(&single, &bytes).unwrap();
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    let path = scratch.0.clone() + "/" + &Name::numbered(Kind::Pack, 1).path();
    let before = fs::read(&path).unwrap();
    assert_eq!(pack(&mut database), [1]);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!Path::new(&single).exists());
    check(&database, &|slot| slot % 2 == 0 && slot < 100);

    // Nothing is written if none can be blinded, and else the rest is.
    let packs = database.index().packs_with_wholes(u64::MAX);
    assert_eq!(
        packs,
        [1, 0].map(|number| Name::numbered(Kind::Pack, number))
    );
    let mut none = some(|_| false);
    let files = database.files();
    let names = files.pack(&packs[0], &[], &mut none).unwrap();
    assert_eq!((names.len(), &none.batches[..]), (128, &[32, 14][..]));
    assert_eq!(fs::read(&path).unwrap(), before);
    for pack in &packs {
        let names = files.pack(pack, &[], &mut some(|slot| slot != 99)).unwrap();
        database.learn_packed(pack, &names, &[]);
    }
    assert_eq!(database.index().packs_with_wholes(u64::MAX), packs[..1]);
    check(&database, &|slot| slot != 99 && slot < 128);
    drop(database);
    let database = Database::open(&scratch.0, NETWORK).unwrap().database;
    check(&database, &|slot| slot != 99 && slot < 128);
}

/// Whatever it says that a block's blinded one is, only the right one takes its place.
#[test]
fn a_wrong_answer_leaves_blocks_whole() {
    struct Wrong(usize);
    impl Blind for Wrong {
        fn blind(&mut self, blocks: &[Record]) -> Vec<Option<Record>> {
            let mut all = some(|_| true).blind(blocks);
            match self.0 {
                0 => all.rotate_left(1),
                1 => all.truncate(3),
                2 => all.extend(all.clone()),
                3 => {
                    for blinded in all.iter_mut().flatten() {
                        // The SHA-256 of the whole block comes first.
                        blinded.content[0] ^= 1;
                    }
                }
                _ => {
                    for (blinded, block) in all.iter_mut().zip(blocks) {
                        *blinded = Some(block.clone());
                    }
                }
            }
            all
        }
    }
    for wrong in 0..5 {
        let scratch = Scratch::new(&format!("wrong-{wrong}"));
        let mut database = with_old_blocks(&scratch.0);
        for (pack, names) in database.index().packable(0, 100) {
            let names = database
                .files()
                .pack(&pack, &names, &mut Wrong(wrong))
                .unwrap();
            assert_eq!(names.len(), if pack.number == 0 { 126 } else { 128 });
            database.learn_packed(&pack, &names, &[]);
        }
        let mut blinded = 0;
        for slot in 1..=200 {
            let whole = match database.block(&[slot; 32]).unwrap() {
                Some(whole) => whole,
                None => {
                    let there = database.blinded_block(&[slot; 32]).unwrap();
                    assert_eq!(there, Some(blinded_block(slot).content));
                    blinded += 1;
                    block(slot)
                }
            };
            assert_eq!(whole, block(slot));
        }
        assert_eq!(blinded, [0, 12, 127, 0, 0][wrong], "{wrong}");
    }
}

/// Whole payloads without an execution client, and what happens if one comes later.
#[test]
fn whole_payloads_move_into_packs() {
    let scratch = Scratch::new("whole-payloads");
    let mut database = with_old_blocks(&scratch.0);
    let wholes: Vec<Record> = (1..=140u8)
        .map(|slot| Record::envelope(slot as u64, [slot; 32], vec![slot; 70]))
        .collect();
    let names: Vec<Name> = wholes.iter().map(|record| record.name).collect();
    let blinded: Vec<Name> = (1..150).map(|slot| self::blinded(slot).name).collect();
    database.save(&wholes).unwrap();
    // As if there had never been one.
    database.files().remove(&blinded).unwrap();
    database.forget(&blinded);
    assert_eq!(pack(&mut database), []);
    for (pack, names) in database.index().packable(u64::MAX, 100) {
        let names = database.files().pack(&pack, &names, &mut Whole).unwrap();
        database.learn_packed(&pack, &names, &[]);
    }
    assert!(database.index().packable(u64::MAX, 100).is_empty());
    assert_eq!(count(&scratch.0, "envelopes"), 13);
    let check = |database: &Database, whole: std::ops::RangeInclusive<u8>| {
        for slot in 1..=140 {
            let root = [slot; 32];
            let is_whole = whole.contains(&slot);
            let there = database.envelope(&root).unwrap();
            assert_eq!(there, is_whole.then(|| vec![slot; 70]), "{slot}");
            let there = database.blinded(&root).unwrap();
            assert_eq!(there, (!is_whole).then(|| self::blinded(slot).content));
            assert_eq!(database.slot_of_envelope(&root), Some(slot as u64));
            assert_eq!(database.block(&root).unwrap(), Some(block(slot)));
        }
    };
    check(&database, 1..=140);
    drop(database);
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    check(&database, 1..=140);

    // The thread that blinds them writes files of their own, which then go into the packs.
    let before = count(&scratch.0, "packs");
    let some: Vec<Record> = (1..=80).map(self::blinded).collect();
    database.files().write(&some).unwrap();
    database.learn_records(&some);
    database.forget(&names[..80]);
    database.files().remove(&names[..80]).unwrap();
    check(&database, 81..=140);
    let jobs = database.index().packable(u64::MAX, 100);
    assert_eq!(jobs.len(), 2);
    for (pack, names) in jobs {
        let names = database.files().pack(&pack, &names, &mut Whole).unwrap();
        database.learn_packed(&pack, &names, &[]);
    }
    assert_eq!(count(&scratch.0, "blinded_envelopes"), 0);
    assert_eq!(count(&scratch.0, "packs"), before);
    check(&database, 81..=140);
    drop(database);
    let database = Database::open(&scratch.0, NETWORK).unwrap().database;
    check(&database, 81..=140);
}

/// Threads read while another one packs, and always find what they look for.
#[test]
fn readers_find_everything_while_it_moves() {
    let scratch = Scratch::new("moving");
    let database = with_old_blocks(&scratch.0);
    let files = database.files();
    let jobs = database.index().packable(0, 100);
    let is_over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for start in 0..4 {
            let (files, is_over) = (database.files(), &is_over);
            scope.spawn(move || {
                let mut rounds = 0;
                while !is_over.load(std::sync::atomic::Ordering::SeqCst) || rounds < 3 {
                    for i in 0..149 {
                        let slot = (i * 7 + start * 31) % 149 + 1;
                        let record = files.read(&blinded(slot as u8).name).unwrap();
                        assert_eq!(record, Some(blinded(slot as u8)), "slot {slot}");
                        // A block may be blinded at any time, but not come back.
                        let name = |kind| Name::of_block(kind, slot, [slot as u8; 32]);
                        match files.read(&name(Kind::Block)).unwrap() {
                            Some(whole) => assert_eq!(whole.content, block(slot as u8)),
                            None => {
                                let there = files.read(&name(Kind::BlindedBlock)).unwrap();
                                assert_eq!(there, Some(blinded_block(slot as u8)));
                            }
                        }
                    }
                    rounds += 1;
                }
            });
        }
        // Again and again, with records that come one after the other.
        for (pack, names) in &jobs {
            for count in 1..=names.len() {
                let given = count as u64;
                let mut blind = some(move |slot| slot * 3 % 67 < given);
                files.pack(pack, &names[..count], &mut blind).unwrap();
            }
        }
        is_over.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    assert_eq!(count(&scratch.0, "blinded_envelopes"), 22);
}

/// Makes the packs of columns that can be made, and gives their numbers.
fn pack_columns(database: &mut Database) -> Vec<u64> {
    let mut numbers = Vec::new();
    for (pack, names) in database.index().columns_packable(0, 100) {
        let (packed, gone) = database.files().pack_columns(&pack, &names).unwrap();
        database.learn_packed(&pack, &packed, &gone);
        numbers.push(pack.number);
    }
    assert!(database.index().columns_packable(0, 100).is_empty());
    numbers
}

/// Columns 3 and 5 are there, as `columns` has them.
fn check_columns(database: &Database, slots: std::ops::RangeInclusive<u8>) {
    for slot in slots {
        let root = [slot; 32];
        assert_eq!(database.column(&root, 3).unwrap(), Some(vec![slot; 80]));
        let other = (slot % 2 == 1).then(|| vec![slot; 90]);
        assert_eq!(database.column(&root, 5).unwrap(), other, "{slot}");
        assert_eq!(database.slot_of_column(&root, 3), Some(slot as u64));
        assert_eq!(database.column(&root, 4).unwrap(), None);
    }
}

#[test]
fn old_columns_move_into_packs() {
    let scratch = Scratch::new("column-packs");
    let mut database = with_old_blocks(&scratch.0);
    database
        .save(&(1..=200).map(columns).collect::<Vec<_>>())
        .unwrap();
    let path = |name: Name| scratch.0.clone() + "/" + &name.path();
    let left = fs::read(path(columns(77).name)).unwrap();
    let jobs = database.index().columns_packable(0, 100);
    assert_eq!(pack_columns(&mut database), [0, 1]);
    check_columns(&database, 1..=200);
    let counts = |of| count(&scratch.0, of);
    assert_eq!(counts("column_packs"), 2);
    // Those from slot 128 on are too young.
    assert_eq!((counts("columns"), counts("column_sets")), (37, 36));
    drop(database);

    // A file that a crash left goes, and the pack stays.
    fs::write(path(columns(77).name), &left).unwrap();
    let pack = Name::numbered(Kind::ColumnPack, 1);
    let before = fs::read(path(pack)).unwrap();
    let again = Database::open(&scratch.0, NETWORK).unwrap();
    assert!(again.broken.is_empty());
    let mut database = again.database;
    check_columns(&database, 1..=200);
    assert_eq!(pack_columns(&mut database), [1]);
    assert_eq!(counts("column_sets"), 36);
    assert_eq!(fs::read(path(pack)).unwrap(), before);

    // Between the pack and the news of it, the index still names the files.
    for (_, names) in &jobs {
        database.learn(names);
    }
    check_columns(&database, 1..=200);
    for (_, names) in &jobs {
        database.forget(names);
    }
    assert_eq!(pack_columns(&mut database), [0, 1]);
    check_columns(&database, 1..=200);

    // A column that comes later goes to the others of its block, but not if it is another one
    // than the pack has.
    let late = Record::column(90, [90; 32], 100, vec![7; 60]);
    let wrong = Record::columns(91, [91; 32], vec![(3, vec![1; 80]), (4, vec![1; 80])]).unwrap();
    database.save(&[late, wrong.clone()]).unwrap();
    assert_eq!(pack_columns(&mut database), [1]);
    assert_ne!(fs::read(path(pack)).unwrap(), before);
    assert_eq!((counts("columns"), counts("column_sets")), (37, 37));
    assert_eq!(database.column(&[90; 32], 100).unwrap(), Some(vec![7; 60]));
    assert_eq!(database.column(&[91; 32], 5).unwrap(), Some(vec![91; 90]));
    assert!(fs::exists(path(wrong.name)).unwrap());
    check_columns(&database, 1..=90);
    check_columns(&database, 92..=200);

    // A pack goes once all of it is old, and the blocks stay.
    let keep = |columns_from| Keep {
        blocks_from: 0,
        columns_from,
        periods_from: 0,
    };
    database.prune(&keep(127)).unwrap();
    assert_eq!(counts("column_packs"), 1);
    check_columns(&database, 92..=200);
    assert_eq!(database.column(&[63; 32], 3).unwrap(), None);
    database.prune(&keep(128)).unwrap();
    assert_eq!((counts("column_packs"), counts("column_sets")), (0, 36));
    assert_eq!(database.slot_of_column(&[127; 32], 3), None);
    check_columns(&database, 128..=200);
    check_all(&database, 1..=200);
}

/// If the disk doesn't take a pack, all stays in its own files.
#[test]
fn records_wait_for_their_pack() {
    let scratch = Scratch::new("no-pack");
    let mut database = with_old_blocks(&scratch.0);
    database
        .save(&(1..=200).map(columns).collect::<Vec<_>>())
        .unwrap();
    let folders = ["blocks", "blinded_envelopes", "columns", "column_sets"];
    let counts = || folders.map(|folder| count(&scratch.0, folder));
    let before = counts();
    let files = database.files();
    let blocks = database.index().packable(0, 100);
    let columns = database.index().columns_packable(0, 100);
    let try_all = || {
        let mut done = Vec::new();
        for (pack, names) in &blocks {
            done.push(files.pack(pack, names, &mut Whole).is_ok());
        }
        for (pack, names) in &columns {
            done.push(files.pack_columns(pack, names).is_ok());
        }
        done
    };
    // Nothing can be written where a folder is.
    let mut in_the_way = Vec::new();
    for (pack, _) in blocks.iter().chain(&columns) {
        in_the_way.push(Path::new(&scratch.0).join(pack.path() + ".part"));
    }
    for path in &in_the_way {
        fs::create_dir(path).unwrap();
    }
    assert_eq!(try_all(), [false; 4]);
    assert_eq!(counts(), before);
    check_all(&database, 1..=200);
    check_columns(&database, 1..=200);
    for path in &in_the_way {
        fs::remove_dir(path).unwrap();
    }
    assert_eq!(try_all(), [true; 4]);
    assert!(counts().iter().zip(&before).all(|(now, old)| now < old));
}

#[test]
fn a_damaged_pack_of_columns_gives_nothing_wrong() {
    let scratch = Scratch::new("damaged-columns");
    let mut database = with_old_blocks(&scratch.0);
    database
        .save(&(1..=200).map(columns).collect::<Vec<_>>())
        .unwrap();
    // A file that can't be read stays where it is.
    let broken = Path::new(&scratch.0).join(columns(20).name.path());
    fs::write(&broken, b"broken").unwrap();
    pack_columns(&mut database);
    assert_eq!(fs::read(&broken).unwrap(), b"broken");
    assert_eq!(database.column(&[20; 32], 3).unwrap(), None);
    check_columns(&database, 21..=200);
    drop(database);
    let name = Name::numbered(Kind::ColumnPack, 1);
    let path = Path::new(&scratch.0).join(name.path());
    let good = fs::read(&path).unwrap();
    let change = |place: usize| {
        let mut bytes = good.clone();
        bytes[place] ^= 1;
        fs::write(&path, bytes).unwrap();
        Database::open(&scratch.0, NETWORK).unwrap()
    };
    // The last byte is of a column of slot 127, and all else can still be read.
    let restart = change(good.len() - 1);
    assert!(restart.broken.is_empty());
    let database = restart.database;
    assert_eq!(database.column(&[127; 32], 5).unwrap(), None);
    assert_eq!(database.column(&[127; 32], 3).unwrap(), Some(vec![127; 80]));
    check_columns(&database, 21..=126);
    drop(database);
    // Without the table, nothing is known of what is in it, and nothing takes its place.
    let restart = change(150);
    assert_eq!(restart.broken, [name]);
    let mut database = restart.database;
    assert_eq!(database.slot_of_column(&[100; 32], 3), None);
    check_columns(&database, 128..=200);
    database.save(&[columns(100)]).unwrap();
    let bytes = fs::read(&path).unwrap();
    pack_columns(&mut database);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    check_columns(&database, 100..=100);
}

thread_local! {
    static SYNCED: std::cell::RefCell<Vec<std::path::PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Notes which file or folder has been synced.
pub fn note(file: &fs::File) {
    use std::os::fd::AsRawFd;
    if let Ok(path) = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
        SYNCED.with_borrow_mut(|synced| synced.push(path));
    }
}

/// A new folder is still there after a power failure, however many of those above it are new.
#[test]
fn new_folders_above_are_synced_too() {
    let top = std::env::temp_dir().join(format!("database-above-{}", std::process::id()));
    let _ = fs::remove_dir_all(&top);
    fs::create_dir_all(&top).unwrap();
    let real = fs::canonicalize(&top).unwrap();
    let path = format!("{}/./a//b/c", top.display());
    SYNCED.with_borrow_mut(Vec::clear);
    let database = Folder::open(&path).unwrap();
    let synced = SYNCED.with_borrow_mut(std::mem::take);
    for folder in [
        real.join("a/b/c"),
        real.join("a/b"),
        real.join("a"),
        real.clone(),
    ] {
        assert!(
            synced.contains(&folder),
            "{folder:?} isn't among {synced:?}"
        );
    }
    assert!(synced.contains(&"/".into()));
    drop(database);
    // The names that a path needs have to be there.
    assert!(sync_above(&format!("{path}/none/none")).is_err());
    fs::remove_dir_all(&top).unwrap();
}

#[test]
fn a_pending_genesis_replay_keeps_whole_packs_until_it_finishes() {
    let scratch = Scratch::new("genesis-window");
    let mut database = with_old_blocks(&scratch.0);
    database
        .save(&[
            Record::state(at(0).root, state(0)).unwrap(),
            Record::state(at(32).root, state(32)).unwrap(),
            columns(32),
        ])
        .unwrap();
    assert_eq!(pack(&mut database), [0, 1]);
    let keep = Keep {
        blocks_from: 150,
        columns_from: 150,
        periods_from: 0,
    };
    // The block at slot 64 can supply the parent missing from slot 63.
    database.prune_around_genesis(&keep, 64).unwrap();
    assert!(database.index().has_state(&at(0)));
    assert!(!database.index().has_state(&at(32)));
    assert_eq!(database.column(&at(32).root, 3).unwrap(), None);
    assert!(database.block(&at(128).root).unwrap().is_none());
    check_all(&database, 1..=127);
    drop(database);

    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    check_all(&database, 1..=127);
    database.prune(&keep).unwrap();
    assert!(!database.index().has_state(&at(0)));
    assert!(database.blocks_between(0, 127).is_empty());
    assert!(database.index().packs().is_empty());
    check_all(&database, 150..=200);
}
