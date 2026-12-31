// A node that starts again goes on with its chain, also if the epoch of the state that it
// saved began with an empty slot.

use super::explorer::{Rest, extend, genesis, spec};
use super::light::with_real_keys;
use crate::node::{Origin, Settings, Start, anchor_epochs, open, open_with};
use beacon_api::{Id, Node as _, Stored};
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
                node.database.save(&start.records().unwrap()).unwrap();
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

    let root = follow::last_block(&s, &state);
    if empty == 1 {
        // Simulate an old folder, with neither the new pin nor the genesis block.
        let name = store::Name::of_block(store::Kind::Block, 0, root);
        let block = data.join(name.path());
        let pin = data.join("genesis.pin");
        let _ = std::fs::remove_file(&pin);
        let _ = std::fs::remove_file(data.join("genesis.proof"));
        std::fs::remove_file(&block).unwrap();
        let old = open(&settings, network(), Origin::Folder).unwrap();
        assert!(old.database.blocks_between(0, 0).is_empty());
        assert!(crate::backfill::genesis_root(&old).is_none());
        let first = old.database.blocks_between(2, 2)[0];
        let child = data.join(store::Name::of_block(store::Kind::Block, 2, first.root).path());
        drop(old);

        // A gap gives no evidence. A later retry with the missing child must still work.
        let hidden = folder.join("child");
        std::fs::rename(&child, &hidden).unwrap();
        let mut partial = open(&settings, network(), Origin::File(file.to_str().unwrap())).unwrap();
        assert!(
            Rest::new()
                .api(&mut partial)
                .find_block(&Id::Genesis)
                .is_none()
        );
        assert!(!block.exists() && !pin.exists());
        // The backfill completion hook must also recover it without a restart.
        std::fs::rename(hidden, child).unwrap();
        let restored = store::Name::of_block(store::Kind::Block, 2, first.root);
        partial.database.learn(&[restored]);
        partial.retry_genesis(2);
        assert_eq!(partial.first_block.as_ref().unwrap().root, root);
        drop(partial);
        std::fs::remove_file(&block).unwrap();
        std::fs::remove_file(&pin).unwrap();
        let _ = std::fs::remove_file(data.join("genesis.proof"));
        let mut times = network();
        times.time += 120;
        let wrong_clock = open(&settings, times, Origin::File(file.to_str().unwrap()));
        assert!(wrong_clock.err().unwrap().contains("genesis time"));
        assert!(!block.exists() && !pin.exists());
        let corrected = open(&settings, times, Origin::Folder).unwrap();
        assert_eq!(corrected.genesis.time, state.genesis_time);
        drop(corrected);

        // A loose block from another chain appears earlier than the real child.
        let wrong = folder.join("wrong.ssz");
        let mut other = state.clone();
        other.eth1_data.block_hash[0] ^= 1;
        let foreign_root = follow::last_block(&s, &other);
        std::fs::write(&wrong, encode(&s, &other)).unwrap();
        let alt = folder.join("other");
        let other_settings = Settings {
            folder: alt.to_str().unwrap(),
            ..settings
        };
        let mut branch = open(
            &other_settings,
            network(),
            Origin::File(wrong.to_str().unwrap()),
        )
        .unwrap();
        branch.tick();
        let orphan = extend(&mut branch, 1);
        let name = store::Name::of_block(store::Kind::Block, 1, orphan);
        std::fs::copy(alt.join(name.path()), data.join(name.path())).unwrap();
        drop(branch);
        let mut old = open(&settings, network(), Origin::File(wrong.to_str().unwrap())).unwrap();
        assert!(Rest::new().api(&mut old).find_block(&Id::Genesis).is_none());
        assert!(old.database.blocks_between(0, 0).is_empty());
        drop(old);

        // No beginning.txt yet. The saved anchor rather than the file is the origin.
        let mut old = open(&settings, network(), Origin::File(file.to_str().unwrap())).unwrap();
        assert_eq!(old.head, head);
        assert_eq!(
            Rest::new()
                .api(&mut old)
                .find_block(&Id::Genesis)
                .unwrap()
                .root,
            root
        );
        let good = std::fs::read(&block).unwrap();
        let right_pin = std::fs::read(&pin).unwrap();
        drop(old);

        // A file name is insufficient. Hide a conflicting record and repair the torn one.
        std::fs::write(&block, &good[..good.len() / 2]).unwrap();
        std::fs::write(&pin, &right_pin[..10]).unwrap();
        let foreign = follow::genesis_block(&s, &other).unwrap();
        let record = Record::block(foreign_root, encode(&s, &foreign)).unwrap();
        std::fs::write(data.join(record.name.path()), record.to_bytes()).unwrap();
        let mut bad = open(&settings, network(), Origin::Folder).unwrap();
        assert!(Rest::new().api(&mut bad).find_block(&Id::Genesis).is_none());
        drop(bad);
        let mut fixed = open(&settings, network(), Origin::File(file.to_str().unwrap())).unwrap();
        assert_eq!(std::fs::read(&block).unwrap(), good);
        assert!(
            Rest::new()
                .api(&mut fixed)
                .find_block(&Id::Root(foreign_root))
                .is_none()
        );
        assert_eq!(fixed.head, head);
    }
    std::fs::remove_file(&file).unwrap();
    let mut node = open(&settings, network(), Origin::Folder).unwrap();
    let mut rest = Rest::new();
    let api = rest.api(&mut node);
    for id in [Id::Genesis, Id::Slot(0), Id::Root(root)] {
        let place = api.find_block(&id).unwrap();
        assert_eq!((place.slot, place.root), (0, root));
        assert!(place.is_canonical && place.is_finalized && !place.is_optimistic);
    }
    assert_eq!(api.find_blocks(Some(0), None).len(), 1);
    let bytes = match api.block(&root).unwrap() {
        Stored::Value(block) => encode(&s, block),
        Stored::Made(block) => encode(&s, block.as_ref()),
        Stored::Encoded(bytes) => bytes,
    };
    assert_eq!(
        bytes,
        encode(&s, &follow::genesis_block(&s, &state).unwrap())
    );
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

/// Run with the clock past the minimal preset's 272-epoch block retention window.
fn after_retention(archive: Option<u64>) {
    let s = spec(Fork::Altair);
    let folder = std::env::temp_dir().join(format!("retention-{archive:?}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let state = with_real_keys(&s, genesis(&s, 276 * 8 + 1));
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
    let root = follow::last_block(&s, &state);
    let zero = store::Place { slot: 0, root };
    let block = data.join(store::Name::of_block(store::Kind::Block, 0, root).path());
    let mut node = open_with(
        &settings,
        network(),
        Origin::File(file.to_str().unwrap()),
        archive,
        None,
    )
    .unwrap();
    node.tick();
    for slot in 1..=280 {
        extend(&mut node, slot);
    }
    let head = node.head;
    assert_eq!(node.database.index().has_state(&zero), archive.is_some());
    assert_eq!(
        node.database.block(&root).unwrap().is_some(),
        archive.is_some()
    );
    drop(node);
    std::fs::remove_file(file).unwrap();
    if archive.is_some() {
        // An old archive retains the SSZ state but neither form of the block.
        let _ = std::fs::remove_file(data.join("genesis.pin"));
        let _ = std::fs::remove_file(data.join("genesis.proof"));
        std::fs::remove_file(block).unwrap();
    } else {
        // Check before replay has a chance to prune a mistakenly restored file.
        let mut restart =
            database::Database::open(settings.folder, state.genesis_validators_root).unwrap();
        let saved = restart.found.unwrap();
        let (_, anchor) = crate::files::parse_state(&rules, &saved.state, "anchor", 1).unwrap();
        let first =
            crate::genesis::restore(&settings, &mut restart.database, &anchor, None).unwrap();
        assert_eq!(first.root, root);
        assert!(!block.exists());
        assert!(restart.database.block(&root).unwrap().is_none());
    }
    for _ in 0..2 {
        let mut node = open_with(&settings, network(), Origin::Folder, archive, None).unwrap();
        assert_eq!(node.head, head);
        assert_eq!(node.database.index().has_state(&zero), archive.is_some());
        assert_eq!(
            node.database.block(&root).unwrap().is_some(),
            archive.is_some()
        );
        let mut rest = Rest::new();
        let api = rest.api(&mut node);
        assert_eq!(api.find_block(&Id::Genesis).unwrap().root, root);
        assert_eq!(api.find_blocks(Some(0), None).len(), 1);
        assert!(api.block(&root).is_some());
    }
    if archive.is_none() {
        // A complete, checksummed pin from a different history cannot stand
        // in for the pruned chain, even with a well-formed genesis block.
        let signed = follow::genesis_block(&s, &state).unwrap();
        let other = Record::block([7; 32], encode(&s, &signed)).unwrap();
        std::fs::write(data.join("genesis.pin"), other.to_bytes()).unwrap();
        let mut node = open(&settings, network(), Origin::Folder).unwrap();
        assert_eq!(node.head, head);
        assert!(
            Rest::new()
                .api(&mut node)
                .find_block(&Id::Genesis)
                .is_none()
        );
    }
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn genesis_outlives_the_block_retention_window() {
    after_retention(None);
}

#[test]
fn genesis_is_rebuilt_from_an_old_archive_without_a_network_file() {
    after_retention(Some(64));
}

#[test]
fn a_large_state_is_saved_less_often() {
    assert_eq!(anchor_epochs(4000), 8);
    assert_eq!(anchor_epochs(100_000), 8);
    assert_eq!(anchor_epochs(100_001), 32);
    assert_eq!(anchor_epochs(1_000_000), 32);
}

#[test]
fn restores_genesis_in_an_old_folder_after_an_empty_first_slot() {
    starts_again_after_an_empty_slot(1, FAR_FUTURE, false);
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

#[test]
fn a_bad_pin_is_repaired_before_pruning() {
    protect_genesis("torn");
}

#[test]
fn a_failed_pin_write_keeps_the_archived_source() {
    protect_genesis("failed");
}

#[test]
fn the_previous_anchor_can_read_a_new_pin() {
    protect_genesis("interrupted");
}

#[test]
fn a_valid_checksum_does_not_prove_a_genesis_root() {
    protect_genesis("foreign");
}

#[test]
fn a_legacy_pin_must_match_the_proved_root() {
    protect_genesis("legacy");
}

#[test]
fn a_missing_first_window_block_keeps_the_replay_source() {
    protect_genesis("early");
}

#[test]
fn a_later_gap_does_not_prevent_first_window_replay() {
    protect_genesis("late");
}

#[test]
fn a_record_name_cannot_authenticate_a_parent_link() {
    protect_genesis("parent");
}

#[test]
fn the_next_window_can_supply_the_last_missing_root() {
    protect_genesis("boundary");
}

fn protect_genesis(case: &str) {
    use std::fs;
    use types::Ssz;
    let mut s = spec(if case == "boundary" {
        Fork::Capella
    } else {
        Fork::Altair
    });
    if case == "interrupted" {
        s.slots_per_historical_root = 256;
    }
    let folder = std::env::temp_dir().join(format!("pin-{case}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let state = with_real_keys(&s, genesis(&s, 276 * 8 + 1));
    let file = folder.join("genesis.ssz");
    fs::write(&file, encode(&s, &state)).unwrap();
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
    let root = follow::last_block(&s, &state);
    let zero = store::Place { slot: 0, root };
    let pin = data.join("genesis.pin");
    let proof = data.join("genesis.proof");
    let mut node = open_with(
        &settings,
        network(),
        Origin::File(file.to_str().unwrap()),
        matches!(
            case,
            "failed" | "early" | "late" | "legacy" | "parent" | "boundary"
        )
        .then_some(64),
        None,
    )
    .unwrap();
    node.tick();
    let mut roots = vec![root];
    for slot in 1..=280 {
        if case == "interrupted" && slot == 251 {
            assert_eq!(node.anchor.slot, 192);
            assert!(!node.database.index().has_state(&zero));
            node.points_later = true;
        }
        roots.push(extend(&mut node, slot));
        if case == "torn" && slot == 100 {
            assert!(node.database.index().has_state(&zero));
            fs::write(&pin, [0; 10]).unwrap();
            fs::write(&proof, [0; 10]).unwrap();
        }
        if let Some(start) = node.next_start.take() {
            assert_eq!(start.place.slot, 256);
            // Stop after the pin is durable but before saving the state or pointers.
            let _ = start.records().unwrap();
            break;
        }
    }
    let head = node.head;
    let at = node.store.find(&head).unwrap();
    let end = node.store.state(at).unwrap();
    let key = end
        .historical_roots
        .get(0)
        .copied()
        .unwrap_or_else(|| end.historical_summaries.get(0).unwrap().block_summary_root);
    let block = |slot: u64| {
        data.join(store::Name::of_block(store::Kind::Block, slot, roots[slot as usize]).path())
    };
    let one = block(1);
    drop(node);
    fs::remove_file(file).unwrap();
    let plain = block(0);
    let initial = data.join(store::Name::of_block(store::Kind::State, 0, root).path());
    if matches!(case, "early" | "late" | "boundary") {
        // Keep only the initial state for pre-Capella replay. The summary
        // case instead uses the first block of the following window.
        let missing = block(match case {
            "early" => 20,
            "boundary" => s.slots_per_historical_root - 1,
            _ => 100,
        });
        let expected = fs::read(&proof).unwrap();
        fs::remove_file(&proof).unwrap();
        if case != "boundary" {
            fs::remove_file(&pin).unwrap();
            fs::remove_file(&plain).unwrap();
        }
        let hidden = folder.join("gap");
        fs::rename(&missing, &hidden).unwrap();
        let n = open(&settings, network(), Origin::Folder).unwrap();
        assert_eq!(n.head, head);
        if case == "early" {
            assert!(n.first_block.is_none());
            assert!(initial.exists() && one.exists());
            assert!(!pin.exists() && !proof.exists());
            assert!(!n.database.index().has_state(&store::Place {
                slot: 64,
                root: roots[64]
            }));
        } else {
            assert_eq!(n.first_block.as_ref().unwrap().root, root);
            assert_eq!(fs::read(&proof).unwrap(), expected);
            assert!(!initial.exists() && !one.exists());
        }
        drop(n);
        fs::rename(hidden, &missing).unwrap();
    }
    if matches!(case, "legacy" | "parent") {
        fs::remove_file(&initial).unwrap();
        fs::remove_file(&plain).unwrap();
        let mut other = state.clone();
        other.eth1_data.block_hash[0] ^= 1;
        let foreign = follow::genesis_block(&s, &other).unwrap();
        let wrong = foreign.message.root(&s);
        if case == "parent" {
            fs::remove_file(&proof).unwrap();
            let name = store::Name::of_block(store::Kind::Block, 1, roots[1]);
            let bytes = Record::read(&name, fs::read(&one).unwrap())
                .unwrap()
                .content;
            let mut child = types::SignedBeaconBlock::read(&s, &bytes).unwrap();
            child.message.parent_root = wrong;
            assert_ne!(child.message.root(&s), roots[1]);
            fs::write(
                &one,
                Record::block(roots[1], encode(&s, &child))
                    .unwrap()
                    .to_bytes(),
            )
            .unwrap();
            fs::write(
                &pin,
                Record::block(wrong, encode(&s, &foreign))
                    .unwrap()
                    .to_bytes(),
            )
            .unwrap();
            let n = open(&settings, network(), Origin::Folder).unwrap();
            assert_eq!(n.head, head);
            assert!(n.first_block.is_none());
            drop(n);
            fs::remove_dir_all(folder).unwrap();
            return;
        }
        let signed = follow::genesis_block(&s, &state).unwrap();
        fs::write(
            &pin,
            Record::block(key, encode(&s, &foreign)).unwrap().to_bytes(),
        )
        .unwrap();
        assert!(
            open(&settings, network(), Origin::Folder)
                .unwrap()
                .first_block
                .is_none()
        );
        fs::write(
            &pin,
            Record::block(key, encode(&s, &signed)).unwrap().to_bytes(),
        )
        .unwrap();
        let n = open(&settings, network(), Origin::Folder).unwrap();
        assert_eq!(n.first_block.unwrap().root, root);
        assert_eq!(
            fs::read(&pin).unwrap(),
            Record::block(root, encode(&s, &signed)).unwrap().to_bytes()
        );
    }
    if case == "failed" {
        fs::remove_file(&pin).unwrap();
        let _ = fs::remove_file(&proof);
        fs::remove_file(&plain).unwrap();
        let tmp = data.join("genesis.pin.part");
        fs::create_dir(&tmp).unwrap();
        let n = open(&settings, network(), Origin::Folder).unwrap();
        assert_eq!(n.head, head);
        assert!(n.database.index().has_state(&zero));
        drop(n);
        fs::remove_dir(tmp).unwrap();
    }
    if case == "foreign" {
        let mut other = state.clone();
        other.eth1_data.block_hash[0] ^= 1;
        let signed = follow::genesis_block(&s, &other).unwrap();
        let foreign = signed.message.root(&s);
        assert_ne!(root, foreign);
        let mut forged = fs::read(&proof).unwrap();
        for (name, change_proof) in [
            (key, false),
            (foreign, false),
            (root, false),
            (foreign, true),
        ] {
            if change_proof {
                forged[..32].copy_from_slice(&foreign);
                fs::write(&proof, &forged).unwrap();
            }
            fs::write(
                &pin,
                Record::block(name, encode(&s, &signed)).unwrap().to_bytes(),
            )
            .unwrap();
            let mut n = open(&settings, network(), Origin::Folder).unwrap();
            assert_eq!(n.head, head);
            assert!(Rest::new().api(&mut n).find_block(&Id::Genesis).is_none());
        }
    } else {
        for _ in 0..2 {
            let mut n = open(&settings, network(), Origin::Folder).unwrap();
            assert_eq!(n.head, head);
            assert!(!n.database.index().has_state(&zero));
            assert!(n.database.block(&root).unwrap().is_none());
            assert_eq!(
                Rest::new()
                    .api(&mut n)
                    .find_block(&Id::Genesis)
                    .unwrap()
                    .root,
                root
            );
        }
    }
    fs::remove_dir_all(folder).unwrap();
}
