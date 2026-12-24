// Finality: which epochs two thirds of the balance agree on (Casper FFG).

use crate::constants::{GENESIS_EPOCH, TIMELY_TARGET};
use crate::math::{Outcome, add, multiply};
use crate::rewards::{Brief, CURRENT_CORE, PREVIOUS_CORE};
use crate::step::Step;
use types::{Checkpoint, Fork};

impl<'a> Step<'a> {
    /// The balance that attested to the right targets in the previous epoch and
    /// in the current one.
    fn target_balances(&mut self, brief: &Brief) -> Outcome<(u64, u64)> {
        if !self.s.has(Fork::Altair) {
            let previous = self.attesters_of(self.previous_epoch())?;
            let current = self.attesters_of(self.current_epoch())?;
            return Ok((
                self.balance_of(&previous.target),
                self.balance_of(&current.target),
            ));
        }
        // From Izar on, only the core counts, which `brief` takes care of.
        let flag = TIMELY_TARGET as u32;
        Ok((
            self.participating_balance(brief, flag, PREVIOUS_CORE)?,
            self.participating_balance(brief, flag, CURRENT_CORE)?,
        ))
    }

    pub fn process_justification_and_finalization(&mut self) -> Outcome {
        // The first checkpoints have no real roots.
        if self.current_epoch() <= GENESIS_EPOCH + 1 {
            return Ok(());
        }
        let Some(targets) = self.targets()? else {
            let brief = self.brief()?;
            return self.justify(&brief);
        };
        let total = self.active().balance;
        self.justify_by(
            total,
            self.at_least_one_increment(targets.previous),
            self.at_least_one_increment(targets.current),
        )
    }

    /// As `process_justification_and_finalization`.
    pub(crate) fn justify(&mut self, brief: &Brief) -> Outcome {
        if self.current_epoch() <= GENESIS_EPOCH + 1 {
            return Ok(());
        }
        let total = match &brief.sets {
            Some(sets) => sets.core_balance,
            None => self.active().balance,
        };
        let (previous_balance, current_balance) = self.target_balances(brief)?;
        self.justify_by(total, previous_balance, current_balance)
    }

    /// The same with the balance of all, and that which attested to the right targets.
    fn justify_by(&mut self, total: u64, previous_balance: u64, current_balance: u64) -> Outcome {
        let previous = self.previous_epoch();
        let current = self.current_epoch();
        let old_previous = self.state.previous_justified_checkpoint;
        let old_current = self.state.current_justified_checkpoint;

        self.state.previous_justified_checkpoint = old_current;
        let mut i = 3;
        while i > 0 {
            let bit = self.state.justification_bits.get(i - 1);
            self.state.justification_bits.set(i, bit);
            i -= 1;
        }
        self.state.justification_bits.set(0, false);
        if multiply(previous_balance, 3)? >= multiply(total, 2)? {
            self.state.current_justified_checkpoint = Checkpoint {
                epoch: previous,
                root: self.block_root(previous)?,
            };
            self.state.justification_bits.set(1, true);
        }
        if multiply(current_balance, 3)? >= multiply(total, 2)? {
            self.state.current_justified_checkpoint = Checkpoint {
                epoch: current,
                root: self.block_root(current)?,
            };
            self.state.justification_bits.set(0, true);
        }

        // An epoch is final once it justified a later one and all between.
        let bits = &self.state.justification_bits;
        let (first, second) = (bits.get(0), bits.get(1));
        let (third, fourth) = (bits.get(2), bits.get(3));
        let since_previous = |epochs: u64| add(old_previous.epoch, epochs) == Ok(current);
        let since_current = |epochs: u64| add(old_current.epoch, epochs) == Ok(current);
        if second && third && fourth && since_previous(3) {
            self.state.finalized_checkpoint = old_previous;
        }
        if second && third && since_previous(2) {
            self.state.finalized_checkpoint = old_previous;
        }
        if first && second && third && since_current(2) {
            self.state.finalized_checkpoint = old_current;
        }
        if first && second && since_current(1) {
            self.state.finalized_checkpoint = old_current;
        }
        Ok(())
    }

    /// Whether nothing has become final for too long.
    pub(crate) fn is_leaking(&self) -> bool {
        self.finality_delay() > self.s.min_epochs_to_inactivity_penalty
    }

    pub(crate) fn finality_delay(&self) -> u64 {
        self.previous_epoch()
            .saturating_sub(self.state.finalized_checkpoint.epoch)
    }
}
