// The effective balances of all validators during an epoch, next to each other.
//
// An aggregate attestation of mainnet has tens of thousands of attesters, and a block has several
// of them. The registry is too large to be looked at for each: most of the time would go into
// waiting for memory. But effective balances only change when an epoch ends, so a list with two
// bytes for each validator is right until the next one does.
//
// This learns from Lighthouse and Lodestar, which keep such lists as well.

use crate::math::divide;
use crate::shared::Shared;
use crate::step::Step;
use std::sync::Arc;
use types::{Fork, Root, Validator};

/// Set for someone who was slashed. The other bits count increments of effective balance.
const SLASHED: u16 = 1 << 15;

/// How many epochs' lists are kept.
const KEPT: usize = 3;

/// What one validator weighs.
#[derive(Clone, Copy)]
pub(crate) struct Weight(u16);

impl Weight {
    pub fn increments(self) -> u64 {
        (self.0 & !SLASHED) as u64
    }

    pub fn is_slashed(self) -> bool {
        self.0 & SLASHED != 0
    }
}

/// The weights of an epoch.
pub(crate) struct Weights {
    epoch: u64,
    /// The last block before the epoch. Together with the fork, it decides them.
    decision: Root,
    fork: Fork,
    each: Arc<Vec<Weight>>,
}

impl Shared {
    pub(crate) fn keep_weights(
        &mut self,
        epoch: u64,
        decision: Root,
        fork: Fork,
        each: Arc<Vec<Weight>>,
    ) {
        if self.weights.len() >= KEPT && !self.weights.is_empty() {
            self.weights.remove(0);
        }
        self.weights.push(Weights {
            epoch,
            decision,
            fork,
            each,
        });
    }

    fn find_weights(&self, epoch: u64, decision: &Root, fork: Fork) -> Option<Arc<Vec<Weight>>> {
        for weights in &self.weights {
            if weights.epoch == epoch && weights.decision == *decision && weights.fork == fork {
                return Some(Arc::clone(&weights.each));
            }
        }
        None
    }
}

impl<'a> Step<'a> {
    /// What a validator weighs. `None` if its effective balance isn't a whole number of
    /// increments that fits.
    pub(crate) fn weight_of(&self, validator: &Validator) -> Option<Weight> {
        let balance = validator.effective_balance;
        let count = divide(balance, self.s.effective_balance_increment);
        if count >= SLASHED as u64
            || count.wrapping_mul(self.s.effective_balance_increment) != balance
        {
            return None;
        }
        let slashed = if validator.slashed() { SLASHED } else { 0 };
        Some(Weight(count as u16 | slashed))
    }

    /// Keeps the weights of the next epoch, when all of its effective balances are fixed.
    pub(crate) fn keep_next_weights(&mut self, decision: Root, weights: Arc<Vec<Weight>>) {
        let next = self.current_epoch().saturating_add(1);
        self.shared
            .keep_weights(next, decision, self.s.fork, weights);
    }

    /// Goes through the registry once. `None` if an effective balance isn't a whole number of
    /// increments that fits.
    pub(crate) fn weigh(&self) -> Option<Arc<Vec<Weight>>> {
        let mut each = Vec::with_capacity(self.state.validators.len());
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                each.push(self.weight_of(validator)?);
            }
        }
        Some(Arc::new(each))
    }

    /// The weights in the current epoch of all who were there when it started, which has everyone
    /// who can attest in it. `None` if someone was slashed since, or if they don't fit.
    pub(crate) fn weights(&mut self) -> Option<Arc<Vec<Weight>>> {
        let epoch = self.current_epoch();
        // The balance of those who are slashed in an epoch is added up here.
        let place = crate::math::remainder(epoch, self.s.epochs_per_slashings_vector);
        if self.state.slashings.get(place as usize) != Some(&0) {
            return None;
        }
        let first = self.start_of(epoch).ok()?;
        let decision = if first == 0 {
            self.state.genesis_validators_root
        } else {
            self.block_root_at(first - 1).ok()?
        };
        let fork = self.s.fork;
        if let Some(each) = self.shared.find_weights(epoch, &decision, fork) {
            return Some(each);
        }
        let each = self.weigh()?;
        self.shared
            .keep_weights(epoch, decision, fork, Arc::clone(&each));
        Some(each)
    }
}
