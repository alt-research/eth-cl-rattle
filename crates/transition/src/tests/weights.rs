// The short list of effective balances has to count votes exactly as the registry does.

use crate::Shared;
use crate::attestations::Ordered;
use crate::step::Step;
use crate::weights::Weight;
use std::sync::Arc;
use types::{AttestationData, BeaconState, FAR_FUTURE, Fork, Root, Spec, Ssz, Validator};

const ETH: u64 = 1_000_000_000;
const COUNT: u64 = 200;

/// A state in its third epoch, whose validators differ in balance and in what they attested.
fn state(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.slot = 2 * s.slots_per_epoch + 3;
    for index in 0..COUNT {
        let mut validator = Validator {
            pubkey: [index as u8 + 1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: index * index % 2049 * ETH,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Default::default(),
        };
        if index % 7 == 0 {
            validator.set_slashed();
        }
        state.validators.push(validator);
        state.balances.push(3000 * ETH);
        state.previous_epoch_participation.push((index % 8) as u8);
        state
            .current_epoch_participation
            .push((index / 3 % 8) as u8);
        state.inactivity_scores.push(0);
    }
    // A payload whose builder pays if enough vote for its block.
    if s.has(Fork::Gloas) {
        for place in 0..2 * s.slots_per_epoch as usize {
            let payment = state.builder_pending_payments.get_mut(place).unwrap();
            payment.withdrawal.amount = 1;
        }
    }
    state
}

/// The state after some votes and slashings, and the sums of the votes for the right target.
/// Without `is_short`, the list has nobody, so that everyone is looked up in the registry.
fn count(s: &Spec, is_short: bool) -> (Root, String, usize) {
    let mut state = state(s);
    let mut shared = Shared::new();
    let mut step = Step::new(s, &mut state, &mut shared);
    step.proposer = Some(1);
    step.learn_totals().unwrap();
    let mut looks = 0;
    let everyone: Vec<u64> = (0..COUNT).collect();
    let some: Vec<u64> = (0..COUNT).filter(|index| index % 3 == 1).collect();
    for (round, flags) in [
        [false, false, true],
        [false, true, false],
        [true, true, true],
    ]
    .iter()
    .enumerate()
    {
        for (is_current, attesters) in [(true, &some), (false, &some), (true, &everyone)] {
            let mut data = AttestationData::zero(s);
            data.target.epoch = if is_current { 2 } else { 1 };
            data.slot = data.target.epoch * s.slots_per_epoch;
            if !is_short {
                let decision = step.block_root_at(2 * s.slots_per_epoch - 1).unwrap();
                let nobody = Arc::new(Vec::new());
                step.shared.weights.clear();
                step.shared.keep_weights(2, decision, s.fork, nobody);
            }
            looks += step.weights().is_some_and(|each| !each.is_empty()) as usize;
            step.count_attestation(&data, attesters, flags, is_current)
                .unwrap();
        }
        if round == 1 {
            // The list says of nobody that they were slashed in this epoch.
            step.slash(20).unwrap();
            step.slash(50).unwrap();
            assert!(step.weights().is_none());
        }
    }
    let targets = format!("{:?}", step.targets);
    (state.root(s), targets, looks)
}

#[test]
fn the_short_list_counts_as_the_registry_does() {
    for fork in [Fork::Altair, Fork::Electra, Fork::Gloas, Fork::Heze] {
        let s = Spec::mainnet(fork);
        let (root, targets, looks) = count(&s, true);
        // It is used until someone is slashed.
        assert_eq!(looks, 6);
        assert_eq!((root, targets, 0), count(&s, false), "{fork:?}");
    }
}

#[test]
fn a_list_is_for_one_epoch_and_one_chain() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut state = state(&s);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let first = step.weights().unwrap();
    assert_eq!(first.len(), COUNT as usize);
    let has = |weight: &Weight, index: u64| {
        weight.increments() == index * index % 2049 && weight.is_slashed() == (index % 7 == 0)
    };
    assert!(
        first
            .iter()
            .zip(0..)
            .all(|(weight, index)| has(weight, index))
    );
    // It is kept, although the registry has changed since: only the end of an epoch does that.
    step.state.validators.get_mut(3).unwrap().effective_balance = 5 * ETH;
    assert!(Arc::ptr_eq(&first, &step.weights().unwrap()));
    // Another block before the epoch, another epoch, or another fork.
    let last = (2 * s.slots_per_epoch - 1) as usize;
    *step.state.block_roots.get_mut(last).unwrap() = [1; 32];
    let other = step.weights().unwrap();
    assert_eq!((first[3].increments(), other[3].increments()), (9, 5));
    step.state.validators.get_mut(3).unwrap().effective_balance = 6 * ETH;
    step.state.slot += s.slots_per_epoch;
    *step
        .state
        .block_roots
        .get_mut(last + s.slots_per_epoch as usize)
        .unwrap() = [1; 32];
    assert_eq!(step.weights().unwrap()[3].increments(), 6);
    step.state.validators.get_mut(3).unwrap().effective_balance = 7 * ETH;
    step.s = Spec::mainnet(Fork::Heze);
    assert_eq!(step.weights().unwrap()[3].increments(), 7);
}

/// The end of an epoch leaves the list for the next one, since it goes through everyone anyway.
#[test]
fn the_end_of_an_epoch_leaves_the_next_list() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut state = state(&s);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.process_slots(3 * s.slots_per_epoch).unwrap();
    assert_eq!(step.shared.weights.len(), 1);
    let left = step.weights().unwrap();
    assert_eq!(step.shared.weights.len(), 1);
    let right = step.weigh().unwrap();
    let has_same = |(a, b): (&Weight, &Weight)| {
        (a.increments(), a.is_slashed()) == (b.increments(), b.is_slashed())
    };
    assert!(left.len() == COUNT as usize && left.iter().zip(&right[..]).all(has_same));
}

#[test]
fn numbers_come_out_in_order() {
    let mut numbers = vec![700, 0, 64, 63, 127, 128, 5, 699, 65];
    let mut ordered = Ordered::new(701);
    for number in &numbers {
        ordered.add(*number).unwrap();
    }
    numbers.sort();
    assert_eq!(ordered.list(), numbers);
    assert!(Ordered::new(64).add(1000).is_err());
}
