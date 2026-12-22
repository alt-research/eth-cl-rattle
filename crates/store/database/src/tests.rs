use super::*;
use std::fs;
use std::path::Path;
use store::{Checkpoint, Keep, Place, Pointers, Record, Root};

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
    let mut ssz = vec![1; 100];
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

fn fill(database: &mut Database) {
    let genesis = Record::state([0; 32], state(0)).unwrap();
    database.save(&[genesis]).unwrap();
    for slot in 1..=20 {
        database
            .save(&[
                Record::block([slot; 32], block(slot)).unwrap(),
                Record::envelope(slot as u64, [slot; 32], vec![slot; 70]),
                Record::column(slot as u64, [slot; 32], 3, vec![slot; 80]),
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
fn a_failed_write_isnt_in_the_index() {
    let scratch = Scratch::new("fail");
    let mut database = Database::open(&scratch.0, NETWORK).unwrap().database;
    fill(&mut database);
    fs::remove_dir_all(format!("{}/blocks", scratch.0)).unwrap();
    let record = Record::block([21; 32], block(21)).unwrap();
    assert!(database.save(&[record]).is_err());
    assert!(database.point(pointers(0, 21)).is_err());
}
