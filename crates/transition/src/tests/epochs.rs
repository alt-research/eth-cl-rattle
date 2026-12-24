// The end of an epoch in two parts, with the next committees found beside the first.

use super::rewards::{spec, state};
use crate::edit::Edit;
use crate::{Shared, Step};
use types::{BeaconState, FORKS, Fork, Spec};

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
    change(37, types::FAR_FUTURE, None);
    state.validators.get_mut(36).unwrap().effective_balance = s.ejection_balance;
    for epoch in 0..3 {
        state
            .randao_mixes
            .set(epoch, [epoch as u8 + 1; 32])
            .unwrap();
    }
    state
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
