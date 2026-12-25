// A node that starts again goes on with its chain, also if the epoch of the state that it
// saved began with an empty slot.

use super::explorer::{extend, genesis, spec};
use super::light::with_real_keys;
use crate::node::{Origin, Settings, Start, anchor_epochs, open};
use follow::Genesis;
use store::Record;
use types::{FAR_FUTURE, Fork, encode};

/// Grows a chain with one empty slot until a newer final state is saved. That is of the last
/// block before slot 256, where epoch 32 of minimal's eight slots begins. Then it starts
/// again, and the chain has to grow further. `next_fork` is the epoch of Bellatrix. With
/// `points_later`, the pointers to the head and the final state come to the disk one block
/// later, as from the thread that writes them.
fn starts_again_after_an_empty_slot(empty: u64, next_fork: u64, points_later: bool) {
    let mut s = spec(Fork::Altair);
    s.epochs[Fork::Bellatrix.index()] = next_fork;
    let slots = 285;
    let folder = std::env::temp_dir().join(format!(
        "restart-{empty}-{next_fork}-{points_later}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let state = with_real_keys(&s, genesis(&s, slots));
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&s, &state)).unwrap();
    let data = folder.join("data");
    let rules = s.at(Fork::Phase0);
    let settings = Settings {
        spec: &rules,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads: 1,
        light: true,
        ignores_age: true,
        trusted: None,
    };
    let network = || Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let (head, anchor, final_epoch) = {
        let mut node = open(&settings, network(), Origin::File(file.to_str().unwrap())).unwrap();
        node.tick();
        node.points_later = points_later;
        let mut coming: Option<Record> = None;
        let mut next: Option<Start> = None;
        let mut starts = vec![node.anchor.slot];
        for slot in 1..=slots - 5 {
            if slot != empty {
                extend(&mut node, slot);
            }
            if let Some(record) = coming.take() {
                node.database.save(&[record]).unwrap();
            }
            if let Some(start) = next.take() {
                let before = node.anchor;
                assert_ne!(before, start.place);
                node.database.save(&[start.record().unwrap()]).unwrap();
                node.start_saved(start.place);
            }
            if let Some(start) = node.next_start.take() {
                assert!(points_later);
                next = Some(start);
            }
            if let Some(pointers) = node.pointers.take() {
                coming = Some(node.database.index().point(pointers).unwrap());
            }
            if starts.last() != Some(&node.anchor.slot) {
                starts.push(node.anchor.slot);
            }
        }
        // With so few validators, one comes every eight epochs.
        assert_eq!(starts[..4], [0, 64, 128, 192]);
        assert_eq!(starts.len(), 5);
        if let Some(record) = coming {
            node.database.save(&[record]).unwrap();
        }
        (node.head, node.anchor, node.store.finalized.epoch)
    };
    assert_eq!(final_epoch, 33);
    let expected = match (empty, next_fork) {
        // The fork choice can't start from a block and a state of two forks.
        (256, 32) => 264,
        (256, _) => 255,
        _ => 256,
    };
    assert_eq!(anchor.slot, expected);

    let mut node = open(&settings, network(), Origin::Folder).unwrap();
    node.tick();
    assert_eq!(node.anchor, anchor);
    assert_eq!(node.head, head);
    let before = node.store.finalized;
    for slot in slots - 4..=slots {
        let root = extend(&mut node, slot);
        assert_eq!(node.head, root);
    }
    assert!(node.store.finalized.epoch >= before.epoch);
    drop(node);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn a_large_state_is_saved_less_often() {
    assert_eq!(anchor_epochs(4000), 8);
    assert_eq!(anchor_epochs(100_000), 8);
    assert_eq!(anchor_epochs(100_001), 32);
    assert_eq!(anchor_epochs(1_000_000), 32);
}

#[test]
fn starts_again_if_an_epoch_began_with_a_block() {
    starts_again_after_an_empty_slot(259, FAR_FUTURE, false);
}

#[test]
fn starts_again_if_an_epoch_began_with_an_empty_slot() {
    starts_again_after_an_empty_slot(256, FAR_FUTURE, false);
}

#[test]
fn starts_again_if_a_fork_began_with_an_empty_slot() {
    starts_again_after_an_empty_slot(256, 32, false);
}

#[test]
fn starts_again_if_another_thread_writes_the_pointers() {
    starts_again_after_an_empty_slot(259, FAR_FUTURE, true);
}

#[test]
fn saved_blocks_are_let_go_once_a_later_one_is_final() {
    let s = spec(Fork::Altair);
    let slots = 100;
    let folder = std::env::temp_dir().join(format!("restart-lean-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let state = with_real_keys(&s, genesis(&s, slots));
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&s, &state)).unwrap();
    let rules = s.at(Fork::Phase0);
    let folders = ["first", "second"].map(|name| folder.join(name));
    let settings = folders.each_ref().map(|data| Settings {
        spec: &rules,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads: 1,
        light: true,
        ignores_age: true,
        trusted: None,
    });
    let mut nodes = settings.each_ref().map(|settings| {
        let network = Genesis {
            time: state.genesis_time,
            validators_root: state.genesis_validators_root,
        };
        let mut node = open(settings, network, Origin::File(file.to_str().unwrap())).unwrap();
        node.tick();
        node
    });
    let [first, second] = &mut nodes;
    let mut most = 0;
    for slot in 1..=slots {
        let root = extend(first, slot);
        let ssz = first.database.block(&root).unwrap().unwrap();
        second
            .database
            .save(&[Record::block(root, ssz).unwrap()])
            .unwrap();
        assert_eq!(second.add_saved(&store::Place { slot, root }), Ok(true));
        most = most.max(second.store.entries.len());
    }
    // Those of up to four epochs, of eight slots each, aren't final yet.
    assert!(most <= 32, "{most} blocks were kept");
    second.settle().unwrap();
    assert_eq!(second.head, first.head);
    assert_eq!(second.store.finalized, first.store.finalized);
    assert_eq!(second.store.entries.len(), first.store.entries.len());
    drop(nodes);
    std::fs::remove_dir_all(&folder).unwrap();
}
