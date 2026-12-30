// What changes for validators at the end of an epoch: who comes and goes, who
// is punished, and how much of a balance counts.

use crate::edit::Edit;
use crate::math::{Outcome, add, at, divide, multiply, rest, scale};
use crate::step::Step;
use crate::validators::{effective_balance, is_active};
use types::{FAR_FUTURE, Fork, Validator};

/// Collected in validator order, before justification can advance the final checkpoint.
#[derive(Default)]
pub(crate) struct Candidates {
    pub updates: Vec<usize>,
    pub slashed: Vec<usize>,
}

impl Candidates {
    pub fn note(&mut self, i: usize, validator: &Validator, ejection_balance: u64) {
        if may_change(validator, ejection_balance) {
            self.updates.push(i);
        }
        if validator.slashed() {
            self.slashed.push(i);
        }
    }
}

fn may_change(validator: &Validator, ejection_balance: u64) -> bool {
    validator.activation_eligibility_epoch == FAR_FUTURE
        || validator.activation_epoch == FAR_FUTURE
        || validator.effective_balance <= ejection_balance && validator.exit_epoch == FAR_FUTURE
}

impl<'a> Step<'a> {
    /// The places of the validators that something holds for, in order.
    fn places_of(&self, holds: impl Fn(&Validator) -> bool) -> Vec<usize> {
        let mut places = Vec::new();
        let mut i = 0usize;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if holds(validator) {
                    places.push(i);
                }
                i = i.saturating_add(1);
            }
        }
        places
    }

    pub fn process_registry_updates(&mut self) -> Outcome {
        let places = self.places_of(|v| may_change(v, self.s.ejection_balance));
        self.update_registry(places)
    }

    pub(crate) fn update_registry(&mut self, places: Vec<usize>) -> Outcome {
        let epoch = self.current_epoch();
        let is_electra = self.s.has(Fork::Electra);
        let finalized = self.state.finalized_checkpoint.epoch;
        let activation_epoch = self.effective_epoch(epoch)?;
        let ejection_balance = self.s.ejection_balance;
        let mut queue = Vec::new();
        for i in places {
            let validator = self.state.validators.at(i)?;
            let has_enough = if is_electra {
                validator.effective_balance >= self.s.min_activation_balance
            } else {
                validator.effective_balance == self.s.max_effective_balance
            };
            let is_new = validator.activation_eligibility_epoch == FAR_FUTURE && has_enough;
            let is_poor =
                is_active(validator, epoch) && validator.effective_balance <= ejection_balance;
            if is_new {
                let eligible = epoch.saturating_add(1);
                self.state.validators.edit(i)?.activation_eligibility_epoch = eligible;
            }
            // From Electra on, at most one of these happens to a validator.
            if is_poor && !(is_electra && is_new) {
                self.initiate_exit(i)?;
            }
            let validator = self.state.validators.at(i)?;
            if validator.activation_eligibility_epoch <= finalized
                && validator.activation_epoch == FAR_FUTURE
            {
                if !is_electra {
                    queue.push((validator.activation_eligibility_epoch, i));
                } else if !is_new && !is_poor {
                    self.state.validators.edit(i)?.activation_epoch = activation_epoch;
                }
            }
        }
        if is_electra {
            return Ok(());
        }
        // Those who became eligible first come first.
        queue.sort();
        let mut limit = self.churn_limit();
        if self.s.has(Fork::Deneb) {
            limit = limit.min(self.s.max_per_epoch_activation_churn_limit);
        }
        let mut k = 0;
        while k < queue.len() && (k as u64) < limit {
            let place = queue[k].1;
            self.state.validators.edit(place)?.activation_epoch = activation_epoch;
            k += 1;
        }
        Ok(())
    }

    /// Takes more from slashed validators the more there are.
    pub fn process_slashings(&mut self) -> Outcome {
        let places = self.places_of(|v| v.slashed());
        self.apply_slashings(places)
    }

    pub(crate) fn apply_slashings(&mut self, places: Vec<usize>) -> Outcome {
        let target = add(self.current_epoch(), self.s.epochs_per_slashings_vector / 2)?;
        let total = self.active().balance;
        let multiplier = if self.s.has(Fork::Bellatrix) {
            self.s.proportional_slashing_multiplier_bellatrix
        } else if self.s.has(Fork::Altair) {
            self.s.proportional_slashing_multiplier_altair
        } else {
            self.s.proportional_slashing_multiplier
        };
        let mut sum = 0;
        for page in self.state.slashings.pages() {
            for slashed in page.iter() {
                sum = add(sum, *slashed)?;
            }
        }
        let slashed = multiply(sum, multiplier)?.min(total);
        let increment = self.s.effective_balance_increment;
        let per_increment = divide(slashed, divide(total, increment));
        for i in places {
            let validator = self.state.validators.at(i)?;
            // An exit during registry updates can change this epoch.
            if validator.withdrawable_epoch != target {
                continue;
            }
            let increments = divide(validator.effective_balance, increment);
            let penalty = if self.s.has(Fork::Electra) {
                multiply(per_increment, increments)?
            } else {
                multiply(scale(increments, slashed, total)?, increment)?
            };
            self.decrease_balance(i, penalty)?;
        }
        Ok(())
    }

    /// Moves balances of validators that became one with another.
    pub fn process_pending_consolidations(&mut self) -> Outcome {
        let next_epoch = self.current_epoch().saturating_add(1);
        let count = self.state.pending_consolidations.len();
        let mut done = 0;
        while done < count {
            let consolidation = self.state.pending_consolidations.at(done)?.clone();
            let source = self.place(consolidation.source_index)?;
            let target = self.place(consolidation.target_index)?;
            let validator = self.state.validators.at(source)?;
            if !validator.slashed() {
                if validator.withdrawable_epoch > next_epoch {
                    break;
                }
                let balance = *self.state.balances.at(source)?;
                let amount = balance.min(validator.effective_balance);
                self.decrease_balance(source, amount)?;
                self.increase_balance(target, amount)?;
            }
            done += 1;
        }
        if done > 0 {
            let queue = self.state.pending_consolidations.to_vec();
            self.state.pending_consolidations.replace(rest(queue, done));
        }
        Ok(())
    }

    /// Lets effective balances follow the real ones, but not every small
    /// change, since that would be a lot to hash.
    pub fn process_effective_balance_updates(&mut self) -> Outcome {
        let increment = self.s.effective_balance_increment;
        let step = divide(increment, self.s.hysteresis_quotient);
        let down = multiply(step, self.s.hysteresis_downward_multiplier)?;
        let up = multiply(step, self.s.hysteresis_upward_multiplier)?;
        let balances = self.state.balances.to_vec();
        let mut changes = Vec::new();
        let mut i = 0usize;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                let balance = *at(&balances, i)?;
                let old = validator.effective_balance;
                if add(balance, down)? < old || add(old, up)? < balance {
                    let new = effective_balance(&self.s, validator, balance);
                    if new != old {
                        changes.push((i, new));
                    }
                }
                i = i.saturating_add(1);
            }
        }
        for (i, new) in changes {
            self.state.validators.edit(i)?.effective_balance = new;
        }
        self.active = None;
        Ok(())
    }
}
