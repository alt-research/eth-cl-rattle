// What light clients get from a node: kept while the chain grows, found again after a
// restart, and good enough for a light client to start and follow from.

use super::explorer::{Rest, extend, genesis, spec};
use crate::light::Light;
use crate::node::{Node, Origin, Settings, open};
use crate::queue::Bell;
use crate::telling::Teller;
use beacon_api::{Exploring, Refusal, Topic as Subject, Topics};
use bls::SecretKey;
use follow::Genesis;
use gossip::Topic;
use light::Client;
use transition::{Shared, Step};
use types::light::{LightClientFinalityUpdate, LightClientUpdate};
use types::{BeaconState, Fork, Memo, Root, Spec, Ssz, encode};

/// Builds a chain of some slots in a new folder, and looks at it, and again after a
/// restart. Every slot has a block.
fn with_restart<T>(
    name: &str,
    spec: &Spec,
    slots: u64,
    before: impl FnOnce(&mut Node, &[Root]) -> T,
    after: impl FnOnce(&mut Node, &[Root], T),
) {
    let folder = std::env::temp_dir().join(format!("light-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let state = with_real_keys(spec, genesis(spec, slots));
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(spec, &state)).unwrap();
    let data = folder.join("data");
    let rules = as_from_a_file(spec);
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
    let mut roots = Vec::new();
    let seen = {
        let mut node = open(&settings, network(), Origin::File(file.to_str().unwrap())).unwrap();
        node.tick();
        roots.push(node.head);
        for slot in 1..=slots {
            roots.push(extend(&mut node, slot));
        }
        before(&mut node, &roots)
    };
    let mut node = open(&settings, network(), Origin::Folder).unwrap();
    node.tick();
    after(&mut node, &roots, seen);
    drop(node);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The rules of a network as they come from its `config.yaml`: those of Phase 0, with the
/// epochs of the later forks.
fn as_from_a_file(spec: &Spec) -> Spec {
    spec.at(Fork::Phase0)
}

/// The sync committees change after a period, which needs keys that are points.
pub(super) fn with_real_keys(s: &Spec, mut state: BeaconState) -> BeaconState {
    for index in 0..state.validators.len() {
        let mut secret = [0; 32];
        secret[24..].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        let validator = state.validators.get_mut(index).unwrap();
        validator.pubkey = SecretKey::from_bytes(&secret)
            .unwrap()
            .public_key()
            .to_bytes();
    }
    state.genesis_validators_root = state.validators.root(s);
    let mut shared = Shared::new();
    let step = &mut Step::new(s, &mut state, &mut shared);
    let committee = step.next_sync_committee().unwrap();
    step.state.current_sync_committee = Memo::new(committee.clone());
    step.state.next_sync_committee = Memo::new(committee);
    state
}

/// An update with what a finality update has, and no committee.
fn as_update(s: &Spec, finality: &LightClientFinalityUpdate) -> LightClientUpdate {
    let mut update = LightClientUpdate::zero(s);
    update.attested_header = finality.attested_header.clone();
    update.finalized_header = finality.finalized_header.clone();
    update.finality_branch = finality.finality_branch.clone();
    update.sync_aggregate = finality.sync_aggregate.clone();
    update.signature_slot = finality.signature_slot;
    update
}

/// What a light client is told, as a node had it before a restart.
struct Seen {
    finalized: Root,
    updates: Vec<(Fork, LightClientUpdate)>,
    finality: (Fork, LightClientFinalityUpdate),
}

#[test]
fn light_clients_start_follow_and_come_again() {
    let s = spec(Fork::Altair);
    // Into the second period of minimal's 64 slots, which the last final block is in too.
    let slots = 80;
    let per_epoch = s.slots_per_epoch;
    with_restart(
        "follow",
        &s,
        slots,
        |node, roots| {
            let validators_root = node.genesis.validators_root;
            let finalized = node.store.finalized;
            assert_eq!(finalized.epoch, 8);
            assert_eq!(finalized.root, roots[64]);
            // The last block's own state was before the end of epoch 9.
            let attested = node.store.find(&roots[79]).unwrap();
            let checkpoint = node.store.state(attested).unwrap().finalized_checkpoint;
            assert_eq!(checkpoint.epoch, 7);
            let mut rest = Rest::new();
            let mut api = rest.api(node);

            // A light client can start at each epoch's first block that is final.
            for epoch in 0..=finalized.epoch {
                let root = roots[(epoch * per_epoch) as usize];
                let (fork, bootstrap) = api.light_bootstrap(&root).unwrap();
                assert_eq!(fork, Fork::Altair);
                Client::new(&s, validators_root, &root, bootstrap).unwrap();
            }
            for root in [roots[1], roots[70], roots[80], [7; 32]] {
                let answer = api.light_bootstrap(&root);
                assert!(matches!(answer, Err(Refusal::Unknown(_))));
            }

            // It follows with the best update of each period, and the latest ones.
            let root = checkpoint.root;
            let bootstrap = api.light_bootstrap(&roots[0]).unwrap().1;
            let mut client = Client::new(&s, validators_root, &roots[0], bootstrap).unwrap();
            let updates = api.light_updates(0, 10).unwrap();
            assert_eq!(updates.len(), 2);
            assert_eq!(api.light_updates(1, 10).unwrap().len(), 1);
            assert!(api.light_updates(2, 10).unwrap().is_empty());
            let first = &updates[0].update;
            assert_eq!(first.attested_header.beacon.slot / 64, 0);
            assert!(
                first
                    .next_sync_committee
                    .pubkeys
                    .iter()
                    .any(|key| *key != [0; 48])
            );
            client.on_update(first, slots).unwrap();
            let (fork, finality) = api.light_finality_update().unwrap();
            assert_eq!(fork, Fork::Altair);
            assert_eq!(finality.attested_header.beacon.slot, slots - 1);
            assert_eq!(finality.signature_slot, slots);
            assert_eq!(finality.finalized_header.beacon.root(&s), root);
            // A client of the period of its signatures can check it.
            let start = finalized.root;
            let bootstrap = api.light_bootstrap(&start).unwrap().1;
            let mut client = Client::new(&s, validators_root, &start, bootstrap).unwrap();
            client.on_update(&as_update(&s, &finality), slots).unwrap();
            let optimistic = api.light_optimistic_update().unwrap().1;
            assert!(optimistic.attested_header == finality.attested_header);

            // Others hear of them once, on the API and on gossip.
            let light = node.light.as_mut().unwrap();
            let (teller, audience) = Teller::new(&Bell::new());
            let mut wanted = Topics::default();
            wanted.add(Subject::LightClientFinalityUpdate);
            wanted.add(Subject::LightClientOptimisticUpdate);
            audience.want(wanted);
            light.tell(&teller);
            assert_eq!(audience.take().0.len(), 2);
            light.tell(&teller);
            assert!(audience.take().0.is_empty());
            let messages = light.messages(u64::MAX, slots, |_| 0);
            let topics: Vec<Topic> = messages.iter().map(|message| message.topic).collect();
            assert_eq!(topics, [Topic::LightFinality, Topic::LightOptimistic]);
            assert!(messages[0].data == encode(&s, &finality));
            assert_eq!(messages[0].epoch, (slots - 1) / per_epoch);
            assert!(light.messages(u64::MAX, slots, |_| 0).is_empty());
            // Not before their time, and not when they are old.
            light.sent = Default::default();
            assert!(light.messages(1000, slots, |_| 1001).is_empty());
            assert!(light.messages(u64::MAX, slots + 2, |_| 0).is_empty());
            let updates = updates
                .into_iter()
                .map(|update| (update.fork, update.update));
            Seen {
                finalized: root,
                updates: updates.collect(),
                finality: (fork, finality),
            }
        },
        |node, roots, seen| {
            let validators_root = node.genesis.validators_root;
            let mut rest = Rest::new();
            let mut api = rest.api(node);
            let updates = api.light_updates(0, 10).unwrap();
            let updates: Vec<_> = updates.into_iter().map(|u| (u.fork, u.update)).collect();
            assert!(updates == seen.updates);
            assert!(api.light_finality_update().unwrap() == seen.finality);

            // The disk alone has what became final.
            let light = Light::open(&as_from_a_file(&s), &node.database);
            for epoch in 0..=8 {
                let root = roots[(epoch * per_epoch) as usize];
                let (_, bootstrap) = light.bootstrap(&root, &node.database).unwrap().unwrap();
                Client::new(&s, validators_root, &root, bootstrap).unwrap();
            }
            assert!(
                light
                    .bootstrap(&roots[9], &node.database)
                    .unwrap()
                    .is_none()
            );
            assert!(light.best(0) == Some(seen.updates[0].clone()));
            // The final block is the first of its period.
            assert!(light.best(1).is_none());
            assert!(light.finality().is_none());
            let _ = seen.finalized;
        },
    );
}

#[test]
fn without_the_server_nothing_is_kept() {
    let s = spec(Fork::Altair);
    let folder = std::env::temp_dir().join(format!("light-off-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let state = genesis(&s, 20);
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&s, &state)).unwrap();
    let data = folder.join("data");
    let settings = Settings {
        spec: &s,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads: 1,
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
    let first = node.head;
    for slot in 1..=20 {
        extend(&mut node, slot);
    }
    assert!(node.light.is_none());
    assert!(node.database.index().periods().is_empty());
    let mut rest = Rest::new();
    let mut api = rest.api(&mut node);
    assert!(matches!(
        api.light_bootstrap(&first),
        Err(Refusal::Unknown(_))
    ));
    assert!(matches!(
        api.light_finality_update(),
        Err(Refusal::Unknown(_))
    ));
    drop(node);
    std::fs::remove_dir_all(&folder).unwrap();
}
