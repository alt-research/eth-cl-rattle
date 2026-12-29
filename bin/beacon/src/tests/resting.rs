// A chain that nothing becomes final in: the states of most of its blocks leave the memory, and
// come back for what builds on them.

use super::explorer::{extend, genesis, save, spec};
use super::late::make;
use super::light::with_real_keys;
use crate::chain::Chain;
use crate::network::{Event, Share};
use crate::node::{Node, Origin, Settings, open};
use crate::queue::Queue;
use crate::reviving::{Need, Reviver, distance};
use crate::saver::Saver;
use follow::Genesis;
use fork_choice::Wanted;
use gossip::Topic;
use kzg::Setup;
use std::path::PathBuf;
use std::sync::Arc;
use types::{BeaconState, Fork, Root, SignedBeaconBlock, Spec, Ssz, encode};

/// Epochs have eight slots here, and the states of the last four stay.
const AWAKE: usize = 4 * 8;

/// All blocks of a chain, with the states after them, whether the node has these or not.
struct Grown {
    s: Spec,
    all: Vec<(Root, u64, BeaconState)>,
}

impl Grown {
    fn state(&self, root: &Root) -> &BeaconState {
        &self
            .all
            .iter()
            .find(|(known, _, _)| known == root)
            .unwrap()
            .2
    }

    /// Makes a block without votes, and notes the state after it.
    fn make(&mut self, parent: &Root, slot: u64, mark: u8) -> (Root, SignedBeaconBlock) {
        let state = self.state(parent).clone();
        let s = self.s.at(self.s.fork_at(slot / self.s.slots_per_epoch));
        let (root, signed, after) = make(&s, state, parent, slot, mark);
        self.all.push((root, slot, after));
        (root, signed)
    }

    /// Adds one to a node, which saves it.
    fn add(&mut self, node: &mut Node, parent: &Root, slot: u64, mark: u8) -> Root {
        let (root, signed) = self.make(parent, slot, mark);
        node.add(&signed).unwrap();
        let s = node.spec_at(slot);
        save(node, &s, root, signed, Vec::new());
        root
    }

    /// Checks that the state after a block that the node has is right.
    fn check(&self, node: &Node, root: &Root) {
        let place = node.store.find(root).unwrap();
        let state = node.store.state(place).unwrap();
        assert!(state == self.state(root));
        let s = node.spec_at(node.store.entries[place].slot);
        assert_eq!(state.root(&s), self.state(root).root(&s));
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let folder = std::env::temp_dir().join(format!("resting-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        Folder(folder)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn settings<'a>(s: &'a Spec, data: &'a str) -> Settings<'a> {
    Settings {
        spec: s,
        folder: data,
        start: "",
        engine: None,
        threads: 1,
        light: false,
        ignores_age: true,
        trusted: None,
    }
}

/// Opens a node on a chain without votes that has a block in most slots up to `slots`, some
/// slots ago, and hands it over with the roots of the chain's blocks.
fn with_chain(
    name: &str,
    slots: u64,
    ago: u64,
    look: impl FnOnce(Node, &mut Grown, &[Root], &Settings, &Genesis),
) {
    with_chain_of(&spec(Fork::Fulu), name, slots, ago, look);
}

fn with_chain_of(
    s: &Spec,
    name: &str,
    slots: u64,
    ago: u64,
    look: impl FnOnce(Node, &mut Grown, &[Root], &Settings, &Genesis),
) {
    let folder = Folder::new(name);
    // The sync committees change on the way.
    let state = with_real_keys(s, genesis(s, slots + ago));
    let file = folder.0.join("genesis.ssz");
    std::fs::write(&file, encode(s, &state)).unwrap();
    let data = folder.0.join("data").to_str().unwrap().to_string();
    let settings = settings(s, &data);
    let network = || Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let mut node = open(&settings, network(), Origin::File(file.to_str().unwrap())).unwrap();
    node.tick();
    let mut grown = Grown {
        s: s.clone(),
        all: vec![(node.head, 0, state.clone())],
    };
    let mut chain = vec![node.head];
    let mut most = 0;
    for slot in 1..=slots {
        // Now and then a slot is empty, also at the start of an epoch.
        if slot % 5 == 3 {
            continue;
        }
        let parent = *chain.last().unwrap();
        chain.push(grown.add(&mut node, &parent, slot, 0));
        node.settle().unwrap();
        assert_eq!(node.head, *chain.last().unwrap());
        most = most.max(awake(&node));
    }
    assert_eq!(node.store.finalized.epoch, 0);
    // The first one, the parent of the oldest one, and one for each eight epochs.
    let windows = (slots / 64) as usize;
    assert!(most <= AWAKE + 2 + windows, "{most} of {}", chain.len());
    look(node, &mut grown, &chain, &settings, &network());
}

/// How many blocks have their states.
fn awake(node: &Node) -> usize {
    let entries = &node.store.entries;
    entries
        .iter()
        .filter(|entry| entry.state().is_some())
        .count()
}

fn has_state(node: &Node, root: &Root) -> bool {
    let place = node.store.find(root).unwrap();
    node.store.entries[place].state().is_some()
}

#[test]
fn old_states_leave_and_come_back() {
    with_chain("back", 400, 3, |mut node, grown, chain, _, _| {
        assert!(chain.len() > 300);
        let mut made = 0;
        for root in chain.iter().step_by(23) {
            made += usize::from(!has_state(&node, root));
            assert_eq!(node.has_state(root), Ok(true));
            grown.check(&node, root);
        }
        assert!(made > 8, "{made}");
        // They go again with the next block, but for the last few.
        let before = awake(&node);
        let head = node.head;
        grown.add(&mut node, &head, 401, 0);
        assert!(awake(&node) + 3 < before, "{before} {}", awake(&node));
        assert!(awake(&node) <= AWAKE + 2 + 6 + 6);
    });
}

/// The same if a fork starts among the blocks, and then among empty slots.
#[test]
fn old_states_come_back_across_forks() {
    let mut s = spec(Fork::Deneb);
    s.epochs[Fork::Electra.index()] = 10;
    s.epochs[Fork::Fulu.index()] = 30;
    let genesis = s.at(Fork::Deneb);
    with_chain_of(&genesis, "forks", 330, 4, |mut node, grown, chain, _, _| {
        // Slots 80 and 240 begin the forks.
        // First with the fork and more blocks on the way, and then from one of those states.
        for slot in [100, 241, 79, 80, 81, 239, 240] {
            let Some(place) = grown.all.iter().position(|(_, of, _)| *of == slot) else {
                continue;
            };
            let root = chain[place];
            assert_eq!(node.has_state(&root), Ok(true));
            grown.check(&node, &root);
        }
        let place = grown
            .all
            .iter()
            .rposition(|(_, slot, _)| *slot < 78)
            .unwrap();
        assert!(!has_state(&node, &chain[place]));
        let root = grown.add(&mut node, &chain[place], 332, 3);
        assert_eq!(node.spec_at(332).fork, Fork::Fulu);
        grown.check(&node, &root);
    });
}

/// Blocks on old ones, also on one another, and with many empty epochs in between.
#[test]
fn a_block_on_an_old_one_is_added() {
    with_chain("old", 330, 6, |mut node, grown, chain, _, _| {
        for (place, slots) in [(7, 1), (100, 2), (180, 300), (40, 70)] {
            let parent = chain[place];
            assert!(!has_state(&node, &parent));
            let slot = grown.all[place].1;
            // A branch of a few blocks.
            let mut last = parent;
            for next in 0..3 {
                let slot = (slot + slots + 3 * next).min(332 + next);
                last = grown.add(&mut node, &last, slot, 9);
                grown.check(&node, &last);
            }
        }
        node.settle().unwrap();
        // Nobody has voted for them.
        assert!(awake(&node) < 3 * AWAKE);
    });
}

/// The same with a thread that makes the states, whose turns come here one by one.
#[test]
fn a_block_waits_for_the_state_before_it() {
    with_chain("waits", 400, 4, |mut node, grown, chain, _, _| {
        let (reviver, mut reviving) = Reviver::new(&grown.s, node.database.files());
        node.revives_later = true;
        let (far, near) = (chain[5], chain[230]);
        assert!(!has_state(&node, &far) && !has_state(&node, &near));
        let (far_root, far_block) = grown.make(&far, 402, 1);
        let (near_root, near_block) = grown.make(&near, 403, 1);
        assert_eq!(node.try_to_add(&far_block), Ok(false));
        reviving.note(&mut node.store, Need::Block);
        assert_eq!(node.try_to_add(&near_block), Ok(false));
        reviving.note(&mut node.store, Need::Block);
        // What votes need comes last, also if it isn't far.
        let place = node.store.find(&chain[250]).unwrap();
        assert!(!node.store.has_or_wants(place));
        reviving.note(&mut node.store, Need::Vote);
        // The nearer one is made first, though it came later.
        let mut added = Vec::new();
        let mut after = Vec::new();
        let mut turns = 0;
        while added.len() < 2 {
            if reviving.run(&mut node.store) {
                for (root, block) in [(far_root, &far_block), (near_root, &near_block)] {
                    if !added.contains(&root) && node.try_to_add(block).unwrap() {
                        added.push(root);
                        after.push(turns);
                    }
                }
            }
            reviver.work();
            turns += 1;
            assert!(turns < 40);
        }
        assert_eq!(added, [near_root, far_root]);
        // One piece has at most eight epochs, and they were 28 and 49 epochs behind.
        assert!(turns > 9, "{turns}");
        // The far one had no turn before the near one was done.
        assert!(after[0] * 2 < after[1], "{after:?}");
        grown.check(&node, &far_root);
        grown.check(&node, &near_root);
        for _ in 0..3 {
            reviving.run(&mut node.store);
            reviver.work();
        }
        assert!(has_state(&node, &chain[250]));
        grown.check(&node, &chain[250]);
    });
}

/// A state that is many blocks after an older one is made in pieces, so that others get their
/// turn.
#[test]
fn long_ways_go_in_pieces() {
    with_chain("pieces", 700, 4, |mut node, grown, chain, _, _| {
        let (reviver, mut reviving) = Reviver::new(&grown.s, node.database.files());
        node.revives_later = true;
        let way = |node: &Node, root: &Root| {
            let place = node.store.find(root).unwrap();
            node.store.way_to(place).unwrap().1
        };
        let longest = chain.iter().max_by_key(|root| way(&node, root).len());
        let wanted = *longest.unwrap();
        let blocks = way(&node, &wanted);
        assert!(blocks.len() > 70, "{}", blocks.len());
        let middle = node.store.entries[blocks[63]].root;
        assert_eq!(node.has_state(&wanted), Ok(false));
        assert!(!reviving.run(&mut node.store));
        reviver.work();
        assert!(!reviving.run(&mut node.store));
        assert!(has_state(&node, &middle) && !has_state(&node, &wanted));
        grown.check(&node, &middle);
        reviver.work();
        assert!(reviving.run(&mut node.store));
        grown.check(&node, &wanted);
    });
}

/// However many blocks wait for states, that of the node's own head is made first.
#[test]
fn the_node_s_own_needs_come_first() {
    with_chain("own", 400, 4, |mut node, grown, chain, _, _| {
        let (reviver, mut reviving) = Reviver::new(&grown.s, node.database.files());
        node.revives_later = true;
        for (number, place) in (120..130).enumerate() {
            let need = if number < 2 { Need::Vote } else { Need::Block };
            assert_eq!(node.has_state(&chain[place]), Ok(false));
            reviving.note(&mut node.store, need);
        }
        // As if the votes had moved the head.
        node.head = chain[20];
        assert!(!has_state(&node, &chain[20]));
        node.want_own_states();
        reviving.note(&mut node.store, Need::Own);
        assert!(!reviving.run(&mut node.store));
        reviver.work();
        assert!(reviving.run(&mut node.store));
        assert!(has_state(&node, &chain[20]));
        grown.check(&node, &chain[20]);
        assert!((120..130).all(|place| !has_state(&node, &chain[place])));
        // Then the blocks', but not all, since there is only room for eight.
        for _ in 0..20 {
            reviver.work();
            reviving.run(&mut node.store);
        }
        assert!(!has_state(&node, &chain[120]) && !has_state(&node, &chain[121]));
        assert!(has_state(&node, &chain[128]));
    });
}

/// A state whose blocks can't be read is given up, and others are still made.
#[test]
fn a_block_that_cannot_be_read_holds_up_nothing() {
    with_chain("unread", 330, 4, |mut node, grown, chain, settings, _| {
        let (reviver, mut reviving) = Reviver::new(&grown.s, node.database.files());
        node.revives_later = true;
        let (lost, other) = (chain[10], chain[200]);
        let name = store::Name::of_block(store::Kind::Block, grown.all[9].1, chain[9]);
        std::fs::remove_file(format!("{}/{}", settings.folder, name.path())).unwrap();
        for root in [lost, other] {
            assert_eq!(node.has_state(&root), Ok(false));
        }
        for _ in 0..6 {
            reviving.run(&mut node.store);
            reviver.work();
        }
        assert!(!has_state(&node, &lost) && has_state(&node, &other));
        // It is asked for again, and given up again.
        assert_eq!(node.has_state(&lost), Ok(false));
        assert!(node.store.take_wanted().contains(&Wanted {
            root: lost,
            epoch: grown.all[10].1 / 8,
        }));
    });
}

/// After a restart, all blocks since the last final one are added again.
#[test]
fn a_restart_does_not_bring_all_states_back() {
    with_chain("restart", 330, 3, |node, grown, chain, settings, times| {
        let head = node.head;
        drop(node);
        let times = Genesis {
            time: times.time,
            validators_root: times.validators_root,
        };
        let mut node = open(settings, times, Origin::Folder).unwrap();
        node.tick();
        assert_eq!(node.head, head);
        assert_eq!(node.store.entries.len(), chain.len());
        assert!(awake(&node) <= AWAKE + 2 + 6, "{}", awake(&node));
        grown.check(&node, &head);
        assert!(!has_state(&node, &chain[50]));
        assert_eq!(node.has_state(&chain[50]), Ok(true));
        grown.check(&node, &chain[50]);
    });
}

/// Once the validators vote again, the chain becomes final, and the old blocks go.
#[test]
fn a_chain_becomes_final_again() {
    // `extend` only makes votes from before Electra.
    with_chain_of(
        &spec(Fork::Deneb),
        "final",
        250,
        90,
        |mut node, _, chain, _, _| {
            for slot in 251..=330 {
                extend(&mut node, slot);
            }
            assert!(
                node.store.finalized.epoch > 32,
                "{:?}",
                node.store.finalized
            );
            assert!(node.store.entries.len() < 60);
            assert!(node.store.find(&chain[200]).is_none());
            assert_eq!(awake(&node), node.store.entries.len());
        },
    );
}

/// A block on an old one comes by gossip. The chain's thread holds it, and adds it once the other
/// thread has made the state.
#[test]
fn gossip_waits_for_an_old_state() {
    with_chain("gossip", 400, 30, |node, grown, chain, settings, times| {
        let parent = chain[60];
        assert!(!has_state(&node, &parent));
        let (first, block) = grown.make(&parent, 402, 7);
        let (second, next) = grown.make(&first, 403, 7);
        let blocks = [encode(&grown.s, &block), encode(&grown.s, &next)];
        let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
        let setup = Arc::new(Setup::from_json_text(text, true).unwrap());
        let (saver, saving) = Saver::new(node.database.files());
        let (reviver, reviving) = Reviver::new(&grown.s, node.database.files());
        let (events, orders) = (Queue::new(), Queue::new());
        let files = node.database.files();
        let share = Share {
            checked: Vec::new(),
            kept: Vec::new(),
        };
        let (heard, given) = (events.other_end(), orders.other_end());
        let mut chain = Chain::new(node, None, setup, share, 0, heard, given);
        chain.set_saving(Some(saving));
        chain.set_reviving(Some(reviving));
        std::thread::scope(|scope| {
            scope.spawn(move || saver.run());
            scope.spawn(move || reviver.run());
            scope.spawn(move || {
                for (number, data) in blocks.into_iter().enumerate() {
                    events.put(Event::Message {
                        id: [number as u8; 20],
                        topic: Topic::Block,
                        fork: Fork::Fulu,
                        from: 1,
                        data,
                    });
                }
                // Until both are on the disk.
                let name = store::Name::of_block(store::Kind::Block, 403, second);
                for _ in 0..6000 {
                    if files.read(&name).unwrap().is_some() {
                        break;
                    }
                    crate::clock::pause(5);
                }
                drop(events);
            });
            assert_eq!(chain.run(), Err("the network has stopped".to_string()));
            drop(orders);
        });
        let times = Genesis {
            time: times.time,
            validators_root: times.validators_root,
        };
        let mut node = open(settings, times, Origin::Folder).unwrap();
        node.tick();
        for root in [first, second] {
            assert_eq!(node.has_state(&root), Ok(true));
            grown.check(&node, &root);
        }
    });
}

/// Blocks on many old ones that are far away can't keep out one on a state that is near.
#[test]
fn a_near_state_finds_room_among_far_ones() {
    with_chain("room", 400, 4, |mut node, grown, chain, _, _| {
        let (reviver, mut reviving) = Reviver::new(&grown.s, node.database.files());
        node.revives_later = true;
        let mut asleep = Vec::new();
        for root in chain {
            let place = node.store.find(root).unwrap();
            if !node.store.has_or_wants(place) {
                let wanted = node.store.take_wanted();
                asleep.push((distance(&node.store, &wanted[0]).unwrap(), *root));
            }
        }
        asleep.sort();
        let near = asleep[0];
        let far = &asleep[asleep.len() - 12..];
        assert!(near.0 < 4 && far[0].0 > 30, "{near:?} {far:?}");
        for (_, root) in far.iter().chain([&near]) {
            let place = node.store.find(root).unwrap();
            assert!(!node.store.has_or_wants(place));
            reviving.note(&mut node.store, Need::Block);
        }
        reviving.run(&mut node.store);
        reviver.work();
        reviving.run(&mut node.store);
        assert!(has_state(&node, &near.1));
        assert!(!far.iter().any(|(_, root)| has_state(&node, root)));
        // What the node itself needs comes before it all, however far it is.
        let place = node.store.find(&far[11].1).unwrap();
        for (_, root) in &asleep[1..9] {
            let place = node.store.find(root).unwrap();
            node.store.has_or_wants(place);
            reviving.note(&mut node.store, Need::Block);
        }
        node.store.has_or_wants(place);
        reviving.note(&mut node.store, Need::Own);
        for _ in 0..4 {
            reviving.run(&mut node.store);
            reviver.work();
        }
        assert!(has_state(&node, &far[11].1));
    });
}
