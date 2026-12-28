// What is justified and final, and how that changes with time.

use crate::resting::RESTING;
use crate::store::{Balances, Store};
use std::sync::Arc;
use table::Table;
use transition::math::divide;
use transition::{Outcome, Step, is_active};
use types::{Checkpoint, Fork};

impl Balances {
    /// How much each validator of a checkpoint's state counts. From Izar on, only the core
    /// counts.
    pub(crate) fn new(step: &Step, checkpoint: Checkpoint) -> Balances {
        let epoch = step.current_epoch();
        let validators = &step.state.validators;
        let mut each;
        let mut slashed = Table::new();
        if step.s.has(Fork::Izar) {
            each = vec![0; validators.len()];
            // Without the core, nobody counts.
            if let Ok(set) = step.attesting_set(epoch) {
                for index in set.core.iter() {
                    let place = *index as usize;
                    if let Some(validator) = validators.get(place)
                        && let Some(balance) = each.get_mut(place)
                    {
                        if validator.slashed() {
                            slashed.insert(*index, validator.effective_balance);
                        } else {
                            *balance = validator.effective_balance;
                        }
                    }
                }
            }
        } else {
            each = Vec::with_capacity(validators.len());
            for page in validators.pages() {
                for validator in page.iter() {
                    let mut balance = 0;
                    if is_active(validator, epoch) {
                        if validator.slashed() {
                            slashed.insert(each.len() as u64, validator.effective_balance);
                        } else {
                            balance = validator.effective_balance;
                        }
                    }
                    each.push(balance);
                }
            }
        }
        let mut voting: u64 = 0;
        for balance in &each {
            voting = voting.saturating_add(*balance);
        }
        let mut total = voting;
        for (_, balance) in slashed.entries() {
            total = total.saturating_add(*balance);
        }
        // All together count as one increment at least.
        let least = step.s.effective_balance_increment;
        Balances {
            checkpoint,
            each,
            slashed,
            total: total.max(least),
            per_slot: divide(voting.max(least), step.s.slots_per_epoch),
        }
    }

    /// What a validator counts if slashed ones do too.
    pub(crate) fn with_slashed(&self, validator: usize) -> u64 {
        match self.each.get(validator) {
            // Few are slashed.
            Some(0) => match self.slashed.get(&(validator as u64)) {
                Some(balance) => *balance,
                None => 0,
            },
            Some(balance) => *balance,
            None => 0,
        }
    }
}

/// A part of what a slot's committees have.
pub(crate) fn percent_of(per_slot: u64, percent: u64) -> u64 {
    per_slot.saturating_mul(percent) / 100
}

impl Store {
    /// Whether only votes from Izar on count, and only those of the core. A node that is far
    /// behind still counts as the chain did then.
    pub(crate) fn counts_core(&self) -> bool {
        let start = self.s.start_of(Fork::Izar);
        self.current_epoch() >= start && self.epoch_of(self.newest_slot).saturating_add(2) >= start
    }

    /// The checkpoint whose state says who counts. The core is only known from Izar on, so
    /// older ones are looked at as if nothing had happened until then.
    pub(crate) fn counted(&self, checkpoint: &Checkpoint) -> Checkpoint {
        let start = self.s.start_of(Fork::Izar);
        if checkpoint.epoch < start && self.counts_core() {
            Checkpoint {
                epoch: start,
                root: checkpoint.root,
            }
        } else {
            *checkpoint
        }
    }

    /// How much validators count at a checkpoint, as `counted` gives it.
    pub(crate) fn balances_at(&mut self, checkpoint: &Checkpoint) -> Outcome<Arc<Balances>> {
        if let Some(balances) = &self.balances
            && balances.checkpoint == *checkpoint
        {
            return Ok(Arc::clone(balances));
        }
        self.at_checkpoint(checkpoint, |step| {
            Arc::new(Balances::new(step, *checkpoint))
        })
    }

    /// How much validators count now.
    pub(crate) fn balances(&mut self) -> Outcome<&Balances> {
        let checkpoint = self.counted(&self.justified);
        let is_known = match &self.balances {
            Some(balances) => balances.checkpoint == checkpoint,
            None => false,
        };
        if !is_known {
            match self.balances_at(&checkpoint) {
                // Until its state is here, those of the checkpoint before count.
                Err(invalid) if invalid == RESTING && self.balances.is_some() => {}
                Err(invalid) => return Err(invalid),
                Ok(balances) => {
                    self.balances = None;
                    self.tally = None;
                    return Ok(self.balances.insert(balances));
                }
            }
        }
        match &self.balances {
            Some(balances) => Ok(balances),
            None => Err(transition::Invalid("no balances")),
        }
    }

    pub(crate) fn update_checkpoints(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        if justified.epoch > self.justified.epoch {
            self.justified = justified;
        }
        if finalized.epoch > self.finalized.epoch {
            self.finalized = finalized;
        }
    }

    fn update_unrealized(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        if justified.epoch > self.unrealized_justified.epoch {
            self.unrealized_justified = justified;
        }
        if finalized.epoch > self.unrealized_finalized.epoch {
            self.unrealized_finalized = finalized;
        }
    }

    /// Finds out what would be justified if the epoch ended with a block.
    pub(crate) fn pull_up(&mut self, place: usize) -> Outcome {
        let (justified, finalized) = self.at_block(place, |step| {
            let state = &step.state;
            let previous_justified = state.previous_justified_checkpoint;
            let current_justified = state.current_justified_checkpoint;
            let finalized = state.finalized_checkpoint;
            let bits = state.justification_bits.clone();
            let outcome = step.process_justification_and_finalization();
            let state = &mut step.state;
            let found = (
                state.current_justified_checkpoint,
                state.finalized_checkpoint,
            );
            // Nothing else has changed.
            state.previous_justified_checkpoint = previous_justified;
            state.current_justified_checkpoint = current_justified;
            state.finalized_checkpoint = finalized;
            state.justification_bits = bits;
            match outcome {
                Ok(()) => Ok(found),
                Err(invalid) => Err(invalid),
            }
        })??;
        if let Some(entry) = self.entries.get_mut(place) {
            entry.unrealized_justified = justified;
        }
        self.update_unrealized(justified, finalized);
        if self.epoch_of(self.entry(place)?.slot) < self.current_epoch() {
            self.update_checkpoints(justified, finalized);
        }
        Ok(())
    }

    fn tick(&mut self, time_ms: u64) {
        let before = self.current_slot();
        self.time_ms = time_ms;
        let now = self.current_slot();
        if now > before {
            self.boosted = None;
            if self.is_epoch_start(now) {
                self.update_checkpoints(self.unrealized_justified, self.unrealized_finalized);
            }
        }
    }

    /// Moves the clock on, in milliseconds. A clock that was set back changes nothing, since
    /// the specs only ever move it on: a slot that started would start again, and lose the
    /// boost of its block.
    pub fn on_tick(&mut self, time_ms: u64) {
        if time_ms < self.time_ms {
            return;
        }
        // Each slot that starts in between counts.
        let next = self.current_slot().saturating_add(1);
        for slot in next..self.slot_at(time_ms).saturating_add(1) {
            let since_genesis = slot.saturating_mul(self.s.slot_duration_ms);
            self.tick(self.genesis_time_ms.saturating_add(since_genesis));
        }
        self.tick(time_ms);
    }
}
