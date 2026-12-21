// A look at a state that comes from elsewhere.

use crate::math::{Outcome, divide, ensure};
use types::{BeaconState, Fork, Spec};

/// Whether a state is one that blocks could have led to, as far as that can be
/// seen quickly. The other functions here rely on this. It says nothing about
/// whether the state is the right one: for that, compare its root with a source
/// that you trust.
pub fn check_state(s: &Spec, state: &BeaconState) -> Outcome {
    let count = state.validators.len();
    let mut same = state.balances.len() == count;
    if s.has(Fork::Altair) {
        same = same
            && state.previous_epoch_participation.len() == count
            && state.current_epoch_participation.len() == count
            && state.inactivity_scores.len() == count;
    }
    ensure(same, "a state's lists don't have the same length")?;
    let most = if s.has(Fork::Electra) {
        s.max_effective_balance_electra
    } else {
        s.max_effective_balance
    };
    for page in state.validators.pages() {
        for validator in page.iter() {
            ensure(
                validator.effective_balance <= most,
                "a validator's effective balance is too large",
            )?;
        }
    }
    let epoch = divide(state.slot, s.slots_per_epoch);
    ensure(
        state.latest_block_header.slot <= state.slot
            && state.current_justified_checkpoint.epoch <= epoch
            && state.previous_justified_checkpoint.epoch <= epoch
            && state.finalized_checkpoint.epoch <= epoch,
        "a state knows something from later than its slot",
    )
}
