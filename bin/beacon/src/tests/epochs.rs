// The state of the next epoch is made before its first block comes, on one thread or on several.

use super::explorer::{extend, genesis, spec};
use super::light::with_real_keys;
use crate::chain::release_due;
use crate::node::{Origin, Settings, open};
use follow::Genesis;
use types::{BeaconState, Fork, Ssz, encode};

/// The last slot of an epoch, of eight slots each.
const LAST: u64 = 23;

/// Grows a chain up to `LAST`, prepares the next epoch, and gives the state for its block.
fn prepared(threads: usize, state: &BeaconState) -> BeaconState {
    let s = spec(Fork::Altair);
    let name = format!("epochs-{threads}-{}", std::process::id());
    let folder = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&s, state)).unwrap();
    let data = folder.join("data");
    let rules = s.at(Fork::Phase0);
    let settings = Settings {
        spec: &rules,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads,
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let network = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let mut node = open(&settings, network, Origin::File(file.to_str().unwrap())).unwrap();
    node.tick();
    for slot in 1..LAST {
        extend(&mut node, slot);
    }
    let time = |slot: u64| state.genesis_time * 1000 + slot * s.slot_duration_ms + 1;
    // Far behind the clock, there is no epoch to prepare.
    node.store.time_ms = time(LAST + 8 * s.slots_per_epoch);
    assert_eq!(node.prepare_epoch(), Ok(false));
    node.store.time_ms = time(LAST);
    let ahead = node.store.epoch_after_head().unwrap();
    assert_eq!(
        (ahead.checkpoint.root, ahead.state.slot),
        (node.head, LAST - 1)
    );
    assert_eq!(node.prepare_epoch(), Ok(true));
    assert!(node.store.epoch_after_head().is_none());
    assert_eq!(node.prepare_epoch(), Ok(false));
    let place = node.store.find(&node.head).unwrap();
    let (fork, ready, _) = node.store.state_before(place, LAST + 1).unwrap();
    assert_eq!((fork, ready.slot), (Fork::Altair, LAST + 1));
    // The epoch's first block goes on from it.
    let root = extend(&mut node, LAST + 1);
    assert_eq!(node.head, root);
    drop(node);
    std::fs::remove_dir_all(&folder).unwrap();
    ready
}

#[test]
fn the_next_epoch_is_the_same_on_several_threads() {
    let s = spec(Fork::Altair);
    let state = with_real_keys(&s, genesis(&s, LAST + 1));
    let one = prepared(1, &state);
    for threads in [2, 4] {
        let several = prepared(threads, &state);
        assert!(several == one, "{threads}");
        assert_eq!(several.root(&s), one.root(&s));
    }
}

/// Once in each epoch, but not in its first slot, whose block is still to come.
#[test]
fn memory_is_given_back_once_an_epoch() {
    let mut last = None;
    let mut slots = Vec::new();
    // The node starts in the middle of an epoch, and is too busy in slots 9 and 10.
    for slot in [3, 4, 7, 8, 11, 12, 15, 16, 17, 24, 25] {
        if let Some(epoch) = release_due(slot, 8, last) {
            assert_eq!(epoch, slot / 8);
            last = Some(epoch);
            slots.push(slot);
        }
    }
    assert_eq!(slots, [3, 11, 17, 25]);
    assert_eq!(release_due(5, 0, None), None);
}
