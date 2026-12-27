// Starts from states of any age, and with a block that the user trusts.

use super::desk::with_gloas;
use super::gloas::genesis;
use crate::clock::milliseconds;
use crate::node::{Origin, Settings, open};
use crate::trusted::{check_age, check_network, check_root, read_checkpoint};
use follow::Genesis;
use transition::edit::Edit;
use types::{Checkpoint, FAR_FUTURE, FORKS, Fork, Spec, encode};

#[test]
fn checkpoints_are_read() {
    let root = "0x8584188b86a9296932785cc2827b925f9deebacce6d72ad8d53171fa046b43d9";
    let read = read_checkpoint(&format!("{root}:9544")).unwrap();
    assert_eq!(
        (read.epoch, read.root[0], read.root[31]),
        (9544, 0x85, 0xd9)
    );
    for wrong in ["", root, "0x12:4", ":4"] {
        assert!(read_checkpoint(wrong).is_none());
    }
    for epoch in ["", "-1", "0x4", "4:4", "99999999999999999999"] {
        assert!(read_checkpoint(&format!("{root}:{epoch}")).is_none());
    }
}

#[test]
fn old_states_are_refused() {
    with_gloas("age", None, FAR_FUTURE, |node| {
        let store = &mut node.store;
        let epoch_ms = store.s.slots_per_epoch * store.s.slot_duration_ms;
        let safe_for = store
            .at_block(0, |step| step.weak_subjectivity_period())
            .unwrap();
        assert!(safe_for >= 256);
        assert!(check_age(store, 0).is_ok());
        // Half an epoch more, so that the test's own time doesn't matter.
        let now = milliseconds();
        store.genesis_time_ms = now - safe_for * epoch_ms - epoch_ms / 2;
        assert!(check_age(store, 0).is_ok());
        store.genesis_time_ms -= epoch_ms;
        let reason = check_age(store, 0).unwrap_err();
        assert!(reason.contains("--ignore-ws-check"), "{reason}");
        // A later block that the node knew makes it younger.
        let slot = store.s.slots_per_epoch;
        assert!(check_age(store, slot - 1).is_err());
        assert!(check_age(store, slot).is_ok());
    });
}

#[test]
fn the_trusted_block_has_to_be_in_the_chain() {
    with_gloas("trusted", None, FAR_FUTURE, |node| {
        let (first, root) = (node.store.s.slots_per_epoch, node.store.finalized.root);
        let trust = |epoch, root| Checkpoint { epoch, root };
        assert_eq!(check_root(&node.store, &trust(0, root)), Ok(true));
        assert!(check_root(&node.store, &trust(0, [9; 32])).is_err());
        // It isn't known before its epoch is final.
        assert_eq!(check_root(&node.store, &trust(4, [9; 32])), Ok(false));
        node.store.finalized.epoch = 4;
        // The last block is the one of the genesis, since no slot after it has one.
        assert_eq!(check_root(&node.store, &trust(4, root)), Ok(true));
        assert!(check_root(&node.store, &trust(4, [9; 32])).is_err());
        // Blocks before the state's are in its list, for as long as that goes back.
        let place = node.store.find(&root).unwrap();
        let kept = node.store.s.slots_per_historical_root;
        for (slot, holds) in [
            (2 * first + 1, Ok(true)),
            (2 * first + kept, Ok(true)),
            (2 * first + kept + 1, Err(())),
        ] {
            node.store.finalized.epoch = slot / first;
            node.store
                .at_block(place, |step| {
                    step.state.slot = slot;
                    let place = (2 * first % kept) as usize;
                    step.state.block_roots.set(place, [7; 32]).unwrap();
                })
                .unwrap();
            let found = check_root(&node.store, &trust(2, [7; 32]));
            assert_eq!(found.map_err(|_| ()), holds);
            assert!(check_root(&node.store, &trust(2, root)).is_err());
        }
    });
}

/// A chain whose genesis was long ago only starts if the user wants that.
#[test]
fn an_old_genesis_needs_the_option() {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    let mut state = genesis(&spec);
    state.genesis_time = 1_000_000;
    let folder = std::env::temp_dir().join(format!("beacon-old-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    let (data, file) = (path("data"), path("genesis.ssz"));
    std::fs::write(&file, encode(&spec, &state)).unwrap();
    let times = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    for ignores_age in [false, true, false] {
        let settings = Settings {
            spec: &spec,
            folder: &data,
            start: "",
            engine: None,
            threads: 1,
            light: false,
            ignores_age,
            trusted: None,
        };
        let opened = open(&settings, times, Origin::File(&file));
        assert_eq!(opened.is_ok(), ignores_age);
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A state of another network, from a source, a file or the folder, doesn't start a node: its
/// fork version isn't the configuration's, or a fork began here that it didn't go into.
#[test]
fn states_of_another_network_are_refused() {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    let mut state = genesis(&spec);
    assert_eq!(check_network(&spec, &state), Ok(()));
    let mut other = spec.clone();
    other.versions[Fork::Fulu.index()] = [9, 9, 9, 9];
    let reason = check_network(&other, &state).unwrap_err();
    assert!(reason.contains("another network"), "{reason}");
    // Here Gloas began at epoch 2, and the state is still in Fulu.
    let mut later = spec.clone();
    later.epochs[Fork::Gloas.index()] = 2;
    state.slot = 2 * spec.slots_per_epoch - 1;
    assert_eq!(check_network(&later, &state), Ok(()));
    state.slot += 1;
    let reason = check_network(&later, &state).unwrap_err();
    assert!(reason.contains("gloas"), "{reason}");
    state.slot = 0;

    let folder = std::env::temp_dir().join(format!("beacon-network-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    let (data, file) = (path("data"), path("genesis.ssz"));
    std::fs::write(&file, encode(&spec, &state)).unwrap();
    let times = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let settings = |spec| Settings {
        spec,
        folder: &data,
        start: "",
        engine: None,
        threads: 1,
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let (right, wrong) = (settings(&spec), settings(&other));
    // Neither a new folder nor one that has the state already.
    let opened = open(&wrong, times, Origin::File(&file));
    assert!(opened.err().unwrap().contains("another network"));
    drop(open(&right, times, Origin::File(&file)).unwrap());
    let opened = open(&wrong, times, Origin::Folder);
    assert!(opened.err().unwrap().contains("another network"));
    assert!(open(&right, times, Origin::Folder).is_ok());
    std::fs::remove_dir_all(&folder).unwrap();
}
