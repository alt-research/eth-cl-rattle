// The desk's small tests, apart from the code as in the crates.

use super::explorer::{Rest, genesis, spec, with_client};
use crate::clock::milliseconds;
use crate::desk::Desk;
use crate::node::{Node, Origin, Settings, open};
use crate::validating::justified_at;
use beacon_api::{SyncWish, Validating};
use follow::Genesis;
use gossip::{Gate, Seen};
use types::{Aside, BeaconState, Checkpoint, FORKS, Fork, Spec, Ssz, Validator, encode};

#[test]
fn subnets_are_joined_in_time_and_left_after_their_slot() {
    let mut desk = Desk::new();
    desk.open();
    assert_eq!(desk.new_subnets(10, 1), None);
    desk.need_votes(12, 0);
    desk.need_votes(12, 63);
    desk.need_votes(13, 5);
    // The one of slot 13 can wait.
    assert_eq!(desk.new_subnets(10, 1), Some((1 | 1 << 63, 0)));
    // What was said once isn't said again.
    assert_eq!(desk.new_subnets(10, 1), None);
    assert_eq!(desk.new_subnets(11, 1), Some((1 | 1 << 63 | 1 << 5, 0)));
    // They are still needed in the slot itself, and not after it.
    assert_eq!(desk.new_subnets(12, 1), None);
    assert_eq!(desk.new_subnets(13, 1), Some((1 << 5, 0)));
    assert_eq!(desk.new_subnets(14, 1), Some((0, 0)));
}

#[test]
fn wishes_have_a_limit() {
    let mut desk = Desk::new();
    for slot in 0..10_000 {
        desk.need_votes(slot, 1);
        desk.need_votes(slot, 1);
    }
    // The first 4096 were kept, and no more.
    assert_eq!(desk.new_subnets(4095, 0), Some((2, 0)));
    assert_eq!(desk.new_subnets(4096, 0), Some((0, 0)));
}

#[test]
fn a_subnet_of_the_sync_committee_is_kept_until_its_epoch() {
    for (s, size) in [
        (Spec::minimal(Fork::Fulu), 8),
        (Spec::mainnet(Fork::Fulu), 128),
    ] {
        let mut desk = Desk::new();
        let wish = |positions: &[u64], until_epoch| SyncWish {
            validator_index: 7,
            positions: positions.to_vec(),
            until_epoch,
        };
        desk.need_sync(&s, &wish(&[size - 1, 3 * size], 5));
        desk.need_sync(&s, &wish(&[0], 3));
        // Nobody is at that position.
        desk.need_sync(&s, &wish(&[4 * size], 9));
        assert_eq!(desk.new_subnets(0, 2), Some((0, 0b1001)));
        assert_eq!(desk.new_subnets(0, 4), None);
        assert_eq!(desk.new_subnets(0, 5), Some((0, 0)));
    }
}

/// A node that starts from a genesis, whose block says nothing of the payload before it.
fn with_new_chain(name: &str, look: impl FnOnce(&mut Node)) {
    with_engine(name, None, look);
}

/// The same with an execution client.
pub fn with_engine(name: &str, engine: Option<(&str, &str)>, look: impl FnOnce(&mut Node)) {
    with_gloas(name, engine, types::FAR_FUTURE, look);
}

/// The same, with Fulu and Gloas from an epoch on.
pub fn with_gloas(
    name: &str,
    engine: Option<(&str, &str)>,
    epoch: u64,
    look: impl FnOnce(&mut Node),
) {
    with_schedule(name, engine, epoch, types::FAR_FUTURE, look);
}

pub(super) fn with_schedule(
    name: &str,
    engine: Option<(&str, &str)>,
    epoch: u64,
    proof_epoch: u64,
    look: impl FnOnce(&mut Node),
) {
    let mut spec = Spec::minimal(Fork::Electra);
    spec.proof_epoch = proof_epoch;
    for fork in FORKS {
        spec.epochs[fork.index()] = match fork {
            Fork::Fulu | Fork::Gloas => epoch,
            Fork::Heze if proof_epoch != types::FAR_FUTURE => epoch,
            _ if fork < Fork::Fulu => 0,
            _ => types::FAR_FUTURE,
        };
    }
    let mut state = BeaconState::zero(&spec);
    state.genesis_time = milliseconds() / 1000;
    state.fork.current_version = spec.version_of(Fork::Electra);
    state.fork.previous_version = state.fork.current_version;
    state.latest_execution_payload_header.block_hash = [0xee; 32];
    state.latest_block_header.body_root = types::BeaconBlockBody::zero(&spec).root(&spec);
    for index in 0..64 {
        state.validators.push(Validator {
            pubkey: [index; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: types::FAR_FUTURE,
            withdrawable_epoch: types::FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    state.genesis_validators_root = state.validators.root(&spec);
    let folder = std::env::temp_dir().join(format!("beacon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&spec, &state)).unwrap();
    let data = folder.join("data");
    let settings = Settings {
        spec: &spec,
        folder: data.to_str().unwrap(),
        start: "",
        engine,
        threads: 1,
        light: true,
        ignores_age: true,
        trusted: None,
    };
    let genesis = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let origin = Origin::File(file.to_str().unwrap());
    look(&mut open(&settings, genesis, origin).unwrap());
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn the_first_payload_builds_on_that_of_the_genesis() {
    with_new_chain("payload", |node| {
        let mut desk = Desk::new();
        for validator in 0..64 {
            desk.pay(validator, [7; 20], 0);
        }
        // Also if the first block is missing.
        for slot in [1, 2, 9] {
            desk.make_ready(node, slot).unwrap();
            let ready = desk.ready.as_ref().unwrap();
            let errand = ready.errand.as_ref().unwrap();
            assert_eq!(errand.parent_hash, [0xee; 32]);
        }
    });
}

#[test]
fn the_first_votes_name_no_justified_block() {
    with_new_chain("votes", |node| {
        let none = Checkpoint {
            epoch: 0,
            root: [0; 32],
        };
        // The fork choice has the genesis there.
        assert_ne!(node.store.justified, none);
        let mut seen = Seen::new();
        let mut gate = Gate::new(&mut node.store, &mut seen, milliseconds());
        // In the first epoch, and in the next one if it has no block.
        for start in [0, 8] {
            assert!(justified_at(&mut gate, 0, start) == Ok(none));
        }
    });
}

#[test]
fn validators_count_for_custody_for_three_epochs() {
    let mut desk = Desk::new();
    desk.attach(5, 10);
    desk.attach(6, 11);
    assert_eq!(desk.custody.validators(12), [5, 6]);
    assert_eq!(desk.custody.validators(13), [6]);
    // Who says it again counts for longer.
    desk.attach(6, 12);
    assert_eq!(desk.custody.validators(14), [6]);
    assert!(desk.custody.validators(15).is_empty());
}

#[test]
fn only_validators_of_the_chain_get_fees() {
    let s = spec(Fork::Fulu);
    let state = genesis(&s, 1);
    let count = state.validators.len() as u64;
    with_client("fees", &s, &state, None, |node| {
        let mut rest = Rest::new();
        // As many as a body of 8 MiB names, over and over. Anybody could send them.
        let named: Vec<(u64, [u8; 20])> = (0..90_000).map(|index| (index, [7; 20])).collect();
        let began = milliseconds();
        for _ in 0..3 {
            assert_eq!(rest.api(node).prepare(&named), Ok(()));
        }
        let took = milliseconds().saturating_sub(began);
        assert!(took < 500, "it took {took} ms");
        assert!(rest.desk().is_own(count - 1));
        assert!(!rest.desk().is_own(count));
        assert!(!rest.desk().is_own(89_999));
    });
}

#[test]
fn fee_recipients_that_are_not_told_again_are_forgotten() {
    let mut desk = Desk::new();
    desk.pay(1, [7; 20], 10);
    desk.pay(2, [7; 20], 11);
    desk.forget_recipients(13);
    assert!(desk.is_own(1) && desk.is_own(2));
    desk.forget_recipients(14);
    assert!(!desk.is_own(1) && desk.is_own(2));
    // Who tells it again is kept for longer.
    desk.pay(1, [8; 20], 14);
    desk.forget_recipients(15);
    assert!(desk.is_own(1) && !desk.is_own(2));
}
