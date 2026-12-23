// Leaving: exits, slashings, and how many validators can come and go at once.

use crate::constants::{PROPOSER_WEIGHT, WEIGHT_DENOMINATOR};
use crate::edit::Edit;
use crate::math::{Outcome, add, divide, ensure, multiply, remainder, subtract};
use crate::step::Step;
use types::{FAR_FUTURE, Fork, PendingConsolidation};

impl<'a> Step<'a> {
    /// How many validators can leave in an epoch, before Electra.
    pub(crate) fn churn_limit(&mut self) -> u64 {
        let share = divide(self.active().count, self.s.churn_limit_quotient);
        share.max(self.s.min_per_epoch_churn_limit)
    }

    /// A share of the active balance, in whole increments.
    fn balance_churn(&mut self, quotient: u64, least: u64) -> u64 {
        let churn = divide(self.active().balance, quotient).max(least);
        churn.saturating_sub(remainder(churn, self.s.effective_balance_increment))
    }

    /// The balance that can become active in an epoch, from Electra on.
    pub(crate) fn activation_churn(&mut self) -> u64 {
        let least = self.s.min_per_epoch_churn_limit_electra;
        if self.s.has(Fork::Gloas) {
            let churn = self.balance_churn(self.s.churn_limit_quotient_gloas, least);
            return churn.min(self.s.max_per_epoch_activation_churn_limit_gloas);
        }
        let churn = self.balance_churn(self.s.churn_limit_quotient, least);
        churn.min(self.s.max_per_epoch_activation_exit_churn_limit)
    }

    /// The balance that can leave in an epoch, from Electra on.
    pub(crate) fn exit_churn(&mut self) -> u64 {
        if self.s.has(Fork::Gloas) {
            let least = self.s.min_per_epoch_churn_limit_electra;
            return self.balance_churn(self.s.churn_limit_quotient_gloas, least);
        }
        self.activation_churn()
    }

    /// The balance that can move between validators in an epoch.
    pub(crate) fn consolidation_churn(&mut self) -> u64 {
        if self.s.has(Fork::Gloas) {
            return self.balance_churn(self.s.consolidation_churn_limit_quotient, 0);
        }
        let least = self.s.min_per_epoch_churn_limit_electra;
        let churn = self.balance_churn(self.s.churn_limit_quotient, least);
        churn.saturating_sub(self.activation_churn())
    }

    /// Finds the epoch in which a balance can go, given the epoch that is
    /// filled now and what is left of it. Gives both anew.
    fn queue_balance(
        &self,
        balance: u64,
        filled: u64,
        left: u64,
        per_epoch: u64,
    ) -> Outcome<(u64, u64)> {
        let mut epoch = self.effective_epoch(self.current_epoch())?;
        let mut left = left;
        if filled < epoch {
            left = per_epoch;
        } else {
            epoch = filled;
        }
        if balance > left {
            ensure(per_epoch > 0, "no balance can move")?;
            let more = add(divide(balance - left - 1, per_epoch), 1)?;
            epoch = add(epoch, more)?;
            left = add(left, multiply(more, per_epoch)?)?;
        }
        Ok((epoch, subtract(left, balance)?))
    }

    /// The epoch in which a balance can leave.
    pub(crate) fn queue_exit(&mut self, balance: u64) -> Outcome<u64> {
        let per_epoch = self.exit_churn();
        let filled = self.state.earliest_exit_epoch;
        let left = self.state.exit_balance_to_consume;
        let (epoch, left) = self.queue_balance(balance, filled, left, per_epoch)?;
        self.state.earliest_exit_epoch = epoch;
        self.state.exit_balance_to_consume = left;
        Ok(epoch)
    }

    fn queue_consolidation(&mut self, balance: u64) -> Outcome<u64> {
        let per_epoch = self.consolidation_churn();
        let filled = self.state.earliest_consolidation_epoch;
        let left = self.state.consolidation_balance_to_consume;
        let (epoch, left) = self.queue_balance(balance, filled, left, per_epoch)?;
        self.state.earliest_consolidation_epoch = epoch;
        self.state.consolidation_balance_to_consume = left;
        Ok(epoch)
    }

    /// The next epoch that fewer than the allowed number of validators leave
    /// in, before Electra.
    fn queue_one_exit(&mut self) -> Outcome<u64> {
        let (last, count) = match self.exit_queue {
            Some(queue) => queue,
            None => {
                let mut last = 0;
                let mut count: u64 = 0;
                for page in self.state.validators.pages() {
                    for validator in page.iter() {
                        let epoch = validator.exit_epoch;
                        if epoch != FAR_FUTURE {
                            if epoch > last {
                                last = epoch;
                                count = 0;
                            }
                            if epoch == last {
                                count = count.saturating_add(1);
                            }
                        }
                    }
                }
                (last, count)
            }
        };
        let first = self.effective_epoch(self.current_epoch())?;
        let mut queue = if first > last {
            (first, 0)
        } else {
            (last, count)
        };
        if queue.1 >= self.churn_limit() {
            queue = (add(queue.0, 1)?, 0);
        }
        self.exit_queue = Some((queue.0, queue.1.saturating_add(1)));
        Ok(queue.0)
    }

    /// Makes a validator leave, if it isn't leaving yet.
    pub(crate) fn initiate_exit(&mut self, place: usize) -> Outcome {
        let validator = self.state.validators.at(place)?;
        if validator.exit_epoch != FAR_FUTURE {
            return Ok(());
        }
        let epoch = if self.s.has(Fork::Electra) {
            let balance = validator.effective_balance;
            self.queue_exit(balance)?
        } else {
            self.queue_one_exit()?
        };
        self.leave(place, epoch)
    }

    fn leave(&mut self, place: usize, epoch: u64) -> Outcome {
        let withdrawable_epoch = add(epoch, self.s.min_validator_withdrawability_delay)?;
        let validator = self.state.validators.edit(place)?;
        validator.exit_epoch = epoch;
        validator.withdrawable_epoch = withdrawable_epoch;
        if self.s.has(Fork::Heze) && !self.s.keeps_registrations() {
            self.remove_validator_registration(place as u64)?;
        }
        Ok(())
    }

    /// Makes a validator's balance move to another one.
    pub(crate) fn initiate_consolidation(&mut self, source: usize, target: usize) -> Outcome {
        let balance = self.state.validators.at(source)?.effective_balance;
        let epoch = self.queue_consolidation(balance)?;
        self.leave(source, epoch)?;
        self.state
            .pending_consolidations
            .push(PendingConsolidation {
                source_index: source as u64,
                target_index: target as u64,
            });
        Ok(())
    }

    /// What the proposer gets for the slashing of a validator with some effective balance.
    pub(crate) fn whistleblower_reward(&self, balance: u64) -> u64 {
        if self.s.has(Fork::Electra) {
            divide(balance, self.s.whistleblower_reward_quotient_electra)
        } else {
            divide(balance, self.s.whistleblower_reward_quotient)
        }
    }

    /// Punishes a validator, and rewards the proposer for it.
    pub(crate) fn slash(&mut self, place: usize) -> Outcome {
        let epoch = self.current_epoch();
        self.initiate_exit(place)?;
        let vector = self.s.epochs_per_slashings_vector;
        let validator = self.state.validators.edit(place)?;
        validator.slashed = true;
        validator.withdrawable_epoch = validator.withdrawable_epoch.max(add(epoch, vector)?);
        let balance = validator.effective_balance;
        let entry = remainder(epoch, vector) as usize;
        let slashed = add(*self.state.slashings.at(entry)?, balance)?;
        self.state.slashings.set(entry, slashed)?;
        let reward = self.whistleblower_reward(balance);
        let s = &self.s;
        let quotient = if s.has(Fork::Electra) {
            s.min_slashing_penalty_quotient_electra
        } else if s.has(Fork::Bellatrix) {
            s.min_slashing_penalty_quotient_bellatrix
        } else if s.has(Fork::Altair) {
            s.min_slashing_penalty_quotient_altair
        } else {
            s.min_slashing_penalty_quotient
        };
        self.decrease_balance(place, divide(balance, quotient))?;
        // The proposer is the whistleblower, too. Both parts are added in turn,
        // which comes to the same as the whole.
        let proposer_part = if self.s.has(Fork::Altair) {
            multiply(reward, PROPOSER_WEIGHT)? / WEIGHT_DENOMINATOR
        } else {
            divide(reward, self.s.proposer_reward_quotient)
        };
        let proposer = self.proposer()? as usize;
        self.increase_balance(proposer, proposer_part)?;
        self.increase_balance(proposer, subtract(reward, proposer_part)?)?;
        if self.s.has(Fork::Gloas) {
            self.cancel_payments(place as u64)?;
        }
        Ok(())
    }

    /// A slashed proposer's builder doesn't have to pay.
    fn cancel_payments(&mut self, proposer: u64) -> Outcome {
        let count = self.state.builder_pending_payments.len();
        let mut i = 0;
        while i < count {
            if self.state.builder_pending_payments.at(i)?.proposer_index == proposer {
                self.clear_payment(i)?;
            }
            i += 1;
        }
        Ok(())
    }
}
