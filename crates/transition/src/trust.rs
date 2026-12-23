// A look at a state that comes from elsewhere.

use crate::math::{Outcome, divide, ensure};
use crate::step::Step;
use crate::validators::largest_balance;
use types::{BeaconState, Fork, Spec};

/// How much less than a third of the stake may have to misbehave before a start from an old
/// state goes wrong, in percent.
const SAFETY_DECAY: u64 = 10;

const GWEI: u64 = 1_000_000_000;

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
    let most = largest_balance(s);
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

impl<'a> Step<'a> {
    /// For how many epochs it is safe to start from this state. After that, enough
    /// validators can have left that they could make up another chain from it without losing
    /// anything, and nothing in the chain tells the two apart.
    pub fn weak_subjectivity_period(&mut self) -> u64 {
        let least = self.s.min_validator_withdrawability_delay;
        if !self.s.has(Fork::Electra) {
            return least.saturating_add(self.epochs_of_churn());
        }
        let churn = if self.s.has(Fork::Gloas) {
            divide(self.exit_churn().saturating_mul(2), 3)
                .saturating_add(divide(self.activation_churn(), 3))
                .saturating_add(self.consolidation_churn())
        } else {
            self.activation_churn()
                .saturating_add(self.consolidation_churn())
        };
        let mut churn = churn;
        let mut balance = self.active().balance;
        if self.s.has(Fork::Izar) {
            // Only the core makes epochs final, and it changes slowly.
            churn = churn.saturating_add(divide(self.exit_churn(), 3));
            balance = match self.attesting_set(self.current_epoch()) {
                Ok(set) => self.balance_of_indices(&set.core).unwrap_or(0),
                Err(_) => 0,
            };
        }
        let balance = balance.saturating_mul(SAFETY_DECAY);
        least.saturating_add(divide(balance, churn.saturating_mul(200)))
    }

    /// The part that grows with the validators, before Electra.
    fn epochs_of_churn(&mut self) -> u64 {
        let count = self.active().count;
        let mean = divide(divide(self.active().balance, count), GWEI);
        let most = divide(self.s.max_effective_balance, GWEI);
        let churn = self.churn_limit();
        let deposits = self.s.max_deposits.saturating_mul(self.s.slots_per_epoch);
        // The names of the specification are N for the count, t for the mean, T for the
        // most, and D for the decay.
        let high = mean.saturating_mul(SAFETY_DECAY.saturating_mul(12).saturating_add(200));
        let low = SAFETY_DECAY.saturating_mul(3).saturating_add(200);
        if high > most.saturating_mul(low) {
            let extra = high.saturating_sub(most.saturating_mul(low));
            let balances = mean.saturating_mul(2).saturating_add(most);
            let leaving = divide(
                count.saturating_mul(extra),
                churn.saturating_mul(600).saturating_mul(balances),
            );
            let topping_up = divide(count.saturating_mul(low), deposits.saturating_mul(600));
            return leaving.max(topping_up);
        }
        let missing = most.saturating_sub(mean);
        let balances = count.saturating_mul(mean).saturating_mul(SAFETY_DECAY);
        divide(
            balances.saturating_mul(3),
            deposits.saturating_mul(200).saturating_mul(missing),
        )
    }
}
