// The end of an epoch in two parts, with the next committees found beside the first.

use super::rewards::{spec, state};
use crate::constants::DOMAIN_SYNC_COMMITTEE;
use crate::edit::Edit;
use crate::{Shared, Step};
use types::{BeaconState, FAR_FUTURE, FORKS, Fork, Spec};

/// All who are in the committees of an epoch, in their order.
fn members(s: &Spec, step: &mut Step, epoch: u64) -> Vec<Vec<u64>> {
    let committees = step.committees(epoch).unwrap();
    let mut all = Vec::new();
    for slot in 0..s.slots_per_epoch {
        for index in 0..committees.per_slot {
            all.push(committees.members(s, epoch * s.slots_per_epoch + slot, index));
        }
    }
    all
}

/// The end of the third epoch, with someone in each state of coming and going. The epoch to draw
/// is the fifth.
fn busy_state(s: &Spec) -> BeaconState {
    let mut state = state(s);
    let mut change = |i: usize, active: u64, exit: Option<u64>| {
        let validator = state.validators.get_mut(i).unwrap();
        validator.activation_epoch = active;
        if let Some(exit) = exit {
            validator.exit_epoch = exit;
        }
    };
    change(30, 3, None);
    change(31, 4, None);
    change(32, 5, None);
    change(33, 0, Some(3));
    change(34, 0, Some(4));
    change(35, 0, Some(5));
    // One that is sent away for its balance, and one that may come in, as this epoch ends.
    change(37, FAR_FUTURE, None);
    state.validators.get_mut(36).unwrap().effective_balance = s.ejection_balance;
    for epoch in 0..3 {
        state
            .randao_mixes
            .set(epoch, [epoch as u8 + 1; 32])
            .unwrap();
    }
    state
}

/// The shared pass starts before finality and exits are known. Compare it with the
/// individual steps, which look at the registry only when they run.
#[test]
fn registry_and_slashings_use_the_updated_epochs() {
    for fork in FORKS {
        let s = spec(fork);
        let mut state = busy_state(&s);
        if s.has(Fork::Altair) {
            // Justification makes the validator at 37 eligible for activation.
            state.current_justified_checkpoint.epoch = 1;
            state.current_epoch_participation.replace(vec![7; 64]);
            let validator = state.validators.get_mut(37).unwrap();
            validator.activation_eligibility_epoch = 1;
        }
        let waiting = state.validators.get_mut(60).unwrap();
        waiting.activation_epoch = FAR_FUTURE;
        waiting.activation_eligibility_epoch = FAR_FUTURE;
        let target = 2 + s.epochs_per_slashings_vector / 2;
        for i in [61, 62] {
            let validator = state.validators.get_mut(i).unwrap();
            validator.set_slashed();
            validator.withdrawable_epoch = target;
        }
        // An ejection moves 61 away from the penalty epoch. Only 62 pays.
        state.validators.get_mut(61).unwrap().effective_balance = s.ejection_balance;
        state.slashings.set(0, 2_000_000_000_000).unwrap();

        let mut expected = state.clone();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut expected, &mut shared);
        step.process_justification_and_finalization().unwrap();
        if s.has(Fork::Altair) {
            step.process_inactivity_updates().unwrap();
        }
        step.process_rewards_and_penalties().unwrap();
        step.process_registry_updates().unwrap();
        let before = step.state.balances.to_vec();
        step.process_slashings().unwrap();
        step.process_effective_balance_updates().unwrap();

        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        step.settle_epoch().unwrap();
        assert!(state.balances == expected.balances, "{fork:?}");
        assert!(state.validators == expected.validators, "{fork:?}");
        let activated = state.validators.get(37).unwrap();
        let waiting = state.validators.get(60).unwrap();
        assert_ne!(activated.activation_epoch, FAR_FUTURE);
        assert_eq!(waiting.activation_eligibility_epoch, 3);
        assert_eq!(*state.balances.get(61).unwrap(), before[61]);
        assert!(*state.balances.get(62).unwrap() < before[62]);
    }
}

/// From Electra on, all candidates are shuffled at once instead of one try after the other.
#[test]
fn a_sync_committee_has_who_was_drawn_one_by_one() {
    for fork in [Fork::Altair, Fork::Deneb, Fork::Electra, Fork::Gloas] {
        let s = spec(fork);
        let mut state = busy_state(&s);
        // With other balances, others are drawn.
        for i in 0..20 {
            state.validators.get_mut(i).unwrap().effective_balance = (i as u64 + 1) * 1_000_000_000;
        }
        let mut shared = Shared::new();
        let step = Step::new(&s, &mut state, &mut shared);
        let epoch = step.current_epoch() + 1;
        let seed = step.seed(epoch, DOMAIN_SYNC_COMMITTEE).unwrap();
        let candidates = step.active_indices(epoch);
        let size = s.sync_committee_size;
        let members = step.select(&candidates, &seed, size, true, &[]).unwrap();
        assert_eq!(members.len() as u64, size);
        assert_eq!(step.next_sync_members().unwrap(), members, "{fork:?}");
    }
}

#[test]
fn the_next_committees_are_known_before_the_epoch_ends() {
    for fork in FORKS {
        let s = spec(fork);
        let old = if fork == Fork::Izar {
            state(&s)
        } else {
            busy_state(&s)
        };
        let start = old.slot + 1;
        let mut expected = old.clone();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut expected, &mut shared);
        step.process_slots(start).unwrap();
        let epoch = step.current_epoch() + 1;
        let all = members(&s, &mut step, epoch);

        let mut before = old.clone();
        let mut nothing = Shared::new();
        let found = Step::new(&s, &mut before, &mut nothing).next_committees();
        let found = found.unwrap();
        assert_eq!(found.is_some(), fork != Fork::Izar);
        let mut new = old.clone();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut new, &mut shared);
        step.close_epoch().unwrap();
        if let Some(committees) = found {
            step.keep_next_committees(committees);
        }
        let kept = step.shared.committees.len();
        assert_eq!(kept, (fork != Fork::Izar) as usize);
        step.open_epoch().unwrap();
        if fork != Fork::Izar {
            // Nobody shuffled them again.
            assert_eq!(step.shared.committees.len(), kept, "{fork:?}");
        }
        assert_eq!(members(&s, &mut step, epoch), all, "{fork:?}");
        assert!(new == expected, "{fork:?}");
    }
}

/// Without a block that decides them, and if they are there already, nothing is kept.
#[test]
fn committees_are_only_kept_once_and_for_a_block() {
    let s = spec(Fork::Gloas);
    let mut state = busy_state(&s);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let find = |step: &Step| step.next_committees().unwrap().unwrap();
    let committees = find(&step);
    step.keep_next_committees(committees);
    assert_eq!(step.shared.committees.len(), 0);
    let (one, two) = (find(&step), find(&step));
    step.close_epoch().unwrap();
    step.keep_next_committees(one);
    step.keep_next_committees(two);
    assert_eq!(step.shared.committees.len(), 1);
}

/// A copy for another thread has the same committees, and none of them is drawn again.
#[test]
fn committees_go_along_with_a_copy() {
    let s = spec(Fork::Gloas);
    let mut state = busy_state(&s);
    let mut other = state.clone();
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let epoch = step.current_epoch();
    let all = members(&s, &mut step, epoch);
    let mut copy = Shared::with_committees_of(&shared);
    assert_eq!(copy.committees.len(), 1);
    assert!(copy.committees[0].shares_with(&shared.committees[0]));
    let mut step = Step::new(&s, &mut other, &mut copy);
    assert_eq!(members(&s, &mut step, epoch), all);
    assert_eq!(copy.committees.len(), 1);
    // Those of a state that others decided aren't taken for it.
    let mut other = busy_state(&s);
    other.genesis_validators_root = [9; 32];
    for root in other.block_roots.to_vec().iter().enumerate() {
        *other.block_roots.get_mut(root.0).unwrap() = [root.0 as u8; 32];
    }
    let mut step = Step::new(&s, &mut other, &mut copy);
    members(&s, &mut step, epoch);
    assert_eq!(copy.committees.len(), 2);
}

/// The duties are the same if they are drawn in parts, and whoever brings too few is ignored.
#[test]
fn duties_can_be_drawn_in_parts() {
    for fork in [Fork::Fulu, Fork::Gloas, Fork::Heze] {
        let s = spec(fork);
        for has_odd_balance in [false, true] {
            let old = busy_state(&s);
            let change = |step: &mut Step| {
                if has_odd_balance {
                    // There is no such balance, but then the draws look at the registry itself.
                    let validator = step.state.validators.get_mut(40).unwrap();
                    validator.effective_balance = (1 << 15) * 1_000_000_000;
                }
            };
            let mut expected = old.clone();
            let mut shared = Shared::new();
            let mut step = Step::new(&s, &mut expected, &mut shared);
            step.close_epoch().unwrap();
            change(&mut step);
            step.open_epoch().unwrap();
            for is_whole in [true, false] {
                let mut new = old.clone();
                let mut shared = Shared::new();
                let mut step = Step::new(&s, &mut new, &mut shared);
                let committees = step.next_committees().unwrap().unwrap();
                step.close_epoch().unwrap();
                step.keep_next_committees(committees);
                change(&mut step);
                let draw = step.next_draw().unwrap();
                let mut duties = step.draw_duties(&draw, 0, 3).unwrap();
                duties.append(step.draw_duties(&draw, 3, 7).unwrap());
                if is_whole {
                    duties.append(step.draw_duties(&draw, 7, s.slots_per_epoch).unwrap());
                }
                step.keep_duties(draw, duties);
                step.open_epoch().unwrap();
                assert!(new == expected, "{fork:?} {has_odd_balance} {is_whole}");
            }
        }
    }
    for fork in [Fork::Electra, Fork::Izar] {
        let s = spec(fork);
        let mut state = state(&s);
        assert!(
            Step::new(&s, &mut state, &mut Shared::new())
                .next_draw()
                .is_none()
        );
    }
}
