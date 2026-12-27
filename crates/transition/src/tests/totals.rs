// The sums that are kept until an epoch ends.

use crate::constants::TIMELY_TARGET;
use crate::shared::Shared;
use crate::step::Step;
use crate::totals::Targets;
use types::{AttestationData, BeaconState, FAR_FUTURE, Fork, Spec, Ssz, Validator};

const ETH: u64 = 1_000_000_000;

/// A state in its third epoch, whose validators differ in all that matters here.
fn state(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.slot = 2 * s.slots_per_epoch + 3;
    for index in 0..64u64 {
        let mut validator = Validator {
            pubkey: [index as u8 + 1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: (20 + index % 5) * ETH,
            activation_eligibility_epoch: 0,
            activation_epoch: [0, 0, 0, 2, 3][index as usize % 5],
            exit_epoch: [FAR_FUTURE, FAR_FUTURE, 2][index as usize % 3],
            withdrawable_epoch: FAR_FUTURE,
            aside: Default::default(),
        };
        if index % 7 == 0 {
            validator.set_slashed();
        }
        state.validators.push(validator);
        state.balances.push(32 * ETH);
        state.previous_epoch_participation.push((index % 8) as u8);
        state
            .current_epoch_participation
            .push((index / 3 % 8) as u8);
        state.inactivity_scores.push(0);
    }
    state
}

#[test]
fn sums_stay_right_when_validators_are_slashed() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut state = state(&s);
    let mut expected = Targets {
        previous: 0,
        current: 0,
    };
    for index in 0..64 {
        let validator = state.validators.get(index).unwrap();
        let attested = |flags: u64| flags >> TIMELY_TARGET & 1 == 1 && index % 7 != 0;
        if index % 5 < 3 && attested(index as u64 % 8) {
            expected.previous += validator.effective_balance;
        }
        let is_active = index % 5 < 4 && index % 3 < 2;
        if is_active && attested(index as u64 / 3 % 8) {
            expected.current += validator.effective_balance;
        }
    }
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.proposer = Some(1);
    step.learn_totals().unwrap();
    assert_eq!(step.targets, Some(expected));
    let mut changes = 0;
    for place in 0..64 {
        if place % 7 != 0 {
            let before = step.targets;
            step.slash(place).unwrap();
            changes += (step.targets != before) as usize;
            assert!(step.has_right_totals().unwrap(), "after {place}");
        }
    }
    assert!(changes > 20, "only {changes}");
    assert_eq!(step.targets.unwrap().previous, 0);
}

#[test]
fn sums_grow_with_the_votes() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut state = state(&s);
    let active = |from: usize, until: usize| -> Vec<u64> {
        let is_active = |place: &usize| place % 5 < from && place % 3 < until;
        (0..64)
            .filter(is_active)
            .map(|place| place as u64)
            .collect()
    };
    let votes = [
        (true, active(4, 2), [true, false, true]),
        (true, active(4, 2), [true, true, false]),
        (true, active(4, 2), [true, true, true]),
        (false, active(3, 3), [false, false, true]),
        (false, active(3, 3), [false, true, true]),
    ];
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.proposer = Some(1);
    step.learn_totals().unwrap();
    let mut changes = Vec::new();
    for (is_current, attesters, flags) in votes {
        let mut data = AttestationData::zero(&s);
        data.target.epoch = if is_current { 2 } else { 1 };
        data.slot = data.target.epoch * s.slots_per_epoch;
        let before = step.targets.unwrap();
        // One after the other, so that one mistake can't make up for another.
        for attester in attesters {
            step.count_attestation(&data, &[attester], &flags, is_current)
                .unwrap();
            assert!(step.has_right_totals().unwrap(), "after {attester}");
        }
        let after = step.targets.unwrap();
        changes.push((
            after.previous > before.previous,
            after.current > before.current,
        ));
    }
    // Only the first vote for the right target counts.
    let (none, previous, current) = ((false, false), (true, false), (false, true));
    assert_eq!(changes, [none, current, none, none, previous]);
}

/// Another step goes on with them, but not in another epoch.
#[test]
fn sums_are_for_one_epoch() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut state = state(&s);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.learn_totals().unwrap();
    let totals = step.totals();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.recall(&totals);
    assert!(step.active.is_some() && step.targets.is_some());
    step.process_slots(2 * s.slots_per_epoch + 5).unwrap();
    assert!(step.active.is_some() && step.targets.is_some());
    assert!(step.has_right_totals().unwrap());
    // What was summed up for one epoch is wrong in the next.
    step.process_slots(3 * s.slots_per_epoch).unwrap();
    assert!(step.active.is_none() && step.targets.is_none());
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.recall(&totals);
    assert!(step.active.is_none() && step.targets.is_none());
}

/// A state from before Altair has no flags, and from Izar on others count.
#[test]
fn some_forks_have_no_such_sums() {
    for (fork, has_targets) in [
        (Fork::Phase0, false),
        (Fork::Altair, true),
        (Fork::Heze, true),
        (Fork::Izar, false),
    ] {
        let s = Spec::mainnet(fork);
        let mut state = state(&s);
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        assert_eq!(step.targets().unwrap().is_some(), has_targets);
    }
}

/// Once the epoch's votes have moved on, what was known about them isn't given on, also not
/// between the two parts of the epoch's end.
#[test]
fn totals_are_right_between_the_parts_of_an_epoch_s_end() {
    let s = Spec::minimal(Fork::Electra);
    let mut state = state(&s);
    state.slot = 3 * s.slots_per_epoch - 1;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.learn_totals().unwrap();
    step.close_epoch().unwrap();
    let totals = step.totals();
    let mut copy = step.state.clone();
    let mut other = Step::new(&s, &mut copy, &mut shared);
    other.recall(&totals);
    assert_eq!(other.has_right_totals(), Ok(true));
}
