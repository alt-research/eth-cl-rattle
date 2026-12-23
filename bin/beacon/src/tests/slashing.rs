use crate::commands::seconds_in_ms;
use crate::slashing::{Back, Link, Options, start};
use gossip::Signed;
use slasher::{Config, Finding, Way};
use std::time::{Duration, Instant};
use types::{AttestationData, Checkpoint, IndexedAttestation, Seq};

fn vote(indices: Vec<u64>, block: u8, source: u64, target: u64) -> IndexedAttestation {
    IndexedAttestation {
        attesting_indices: Seq::new(indices),
        data: AttestationData {
            slot: target * 8,
            index: 0,
            beacon_block_root: [block; 32],
            source: Checkpoint {
                epoch: source,
                root: [1; 32],
            },
            target: Checkpoint {
                epoch: target,
                root: [2; 32],
            },
        },
        signature: [block; 96],
        pq_signatures: types::Seq::new(Vec::new()),
    }
}

fn options(folder: &str, history: u64) -> Options {
    let mut config = Config::new(8);
    config.history = history;
    Options {
        folder: folder.to_string(),
        config,
        update_ms: 5,
        offset_ms: 0,
        broadcast: false,
    }
}

/// Waits until the thread found something.
fn findings(link: &Link, most: usize) -> Vec<Finding> {
    let mut found = Vec::new();
    let until = Instant::now() + Duration::from_secs(20);
    while found.len() < most && Instant::now() < until {
        for back in link.back.take() {
            if let Back::Found(finding) = back {
                found.push(finding);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    found
}

#[test]
fn the_thread_finds_what_came_and_keeps_it_over_a_restart() {
    let folder = std::env::temp_dir().join(format!("slashing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let folder = folder.to_str().unwrap();
    // The chain began 20 epochs ago, with slots of a second.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let genesis = now - 20 * 8;

    let (worker, link) = start(options(folder, 64), genesis, 1000).unwrap();
    let thread = std::thread::spawn(move || worker.run());
    link.inputs.put(Signed::Vote(vote(vec![3, 5], 7, 10, 12)));
    link.inputs.put(Signed::Vote(vote(vec![5, 9], 8, 10, 12)));
    let found = findings(&link, 1);
    assert_eq!(found.len(), 1);
    let Finding::Attester(Way::Double, slashing) = &found[0] else {
        panic!("not a double vote");
    };
    assert_eq!(slashing.attestation_1.data.target.epoch, 12);
    drop(link);
    thread.join().unwrap();

    // After a restart, the votes of before are compared with a new one that surrounds them.
    let (worker, link) = start(options(folder, 64), genesis, 1000).unwrap();
    let thread = std::thread::spawn(move || worker.run());
    link.inputs.put(Signed::Vote(vote(vec![9], 9, 9, 13)));
    let found = findings(&link, 1);
    assert_eq!(found.len(), 1);
    assert!(matches!(found[0], Finding::Attester(Way::Surrounding, _)));
    drop(link);
    thread.join().unwrap();

    // Another history can't read the folder.
    assert!(start(options(folder, 128), genesis, 1000).is_err());
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn seconds_are_read_with_their_decimals() {
    assert_eq!(seconds_in_ms("x", "12"), Ok(12_000));
    assert_eq!(seconds_in_ms("x", "10.5"), Ok(10_500));
    assert_eq!(seconds_in_ms("x", "0.125"), Ok(125));
    for wrong in ["", ".5", "1.2345", "1.x", "-1", "1e3"] {
        assert!(seconds_in_ms("x", wrong).is_err(), "{wrong}");
    }
}
