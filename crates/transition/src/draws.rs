// The duties that are drawn when an epoch ends: who proposes in each slot of a later one, and
// whose votes on its payload count. Each slot has its own draw, so several threads can share
// them out.

use crate::committees::Committees;
use crate::math::{Invalid, Outcome};
use crate::orbit::is_candidate;
use crate::step::Step;
use crate::validators::is_active;
use crate::weights::Weight;
use std::mem::take;
use std::sync::Arc;
use types::{Fork, Ptc};

/// What the draws of all slots look at.
pub struct Draw {
    epoch: u64,
    /// Who can propose.
    candidates: Vec<u64>,
    /// `None` if a balance doesn't fit.
    weights: Option<Arc<Vec<Weight>>>,
}

/// The duties of some slots in a row.
#[derive(Default)]
pub struct Duties {
    proposers: Vec<u64>,
    ptcs: Vec<Ptc>,
}

impl Duties {
    /// Adds those of the slots after them.
    pub fn append(&mut self, mut later: Duties) {
        self.proposers.append(&mut later.proposers);
        self.ptcs.append(&mut later.ptcs);
    }
}

impl<'a> Step<'a> {
    /// What is needed to draw the duties that `open_epoch` fixes, after `close_epoch`. `None` if
    /// it draws none, or from Izar on, where it has something else to do first.
    pub fn next_draw(&self) -> Option<Draw> {
        if !self.s.has(Fork::Fulu) || self.s.has(Fork::Izar) {
            return None;
        }
        let epoch = self.epoch_to_fix();
        let has_builders = self.s.has(Fork::Gloas);
        let count = self.state.validators.len();
        let mut candidates = Vec::with_capacity(count);
        let mut each = Vec::with_capacity(count);
        let mut i = 0u64;
        // The registry is large, so this goes through it once for both.
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                let can_propose = if has_builders {
                    is_candidate(validator, epoch)
                } else {
                    is_active(validator, epoch)
                };
                if can_propose {
                    candidates.push(i);
                }
                if let Some(weight) = self.weight_of(validator) {
                    each.push(weight);
                }
                i = i.saturating_add(1);
            }
        }
        let weights = if each.len() == count {
            Some(Arc::new(each))
        } else {
            None
        };
        Some(Draw {
            epoch,
            candidates,
            weights,
        })
    }

    /// Draws the duties of the epoch's slots from `first` up to before `end`.
    pub fn draw_duties(&self, draw: &Draw, first: u64, end: u64) -> Outcome<Duties> {
        let weights: &[Weight] = match &draw.weights {
            Some(weights) => weights,
            None => &[],
        };
        let proposers =
            self.find_proposers_in(draw.epoch, &draw.candidates, weights, first, end)?;
        let mut ptcs = Vec::new();
        if self.s.has(Fork::Gloas) {
            let committees = self.kept_committees(draw.epoch)?;
            ptcs = self.find_ptcs_in(draw.epoch, committees, weights, first, end)?;
        }
        Ok(Duties { proposers, ptcs })
    }

    /// The committees that `keep_next_committees` took.
    fn kept_committees(&self, epoch: u64) -> Outcome<&Committees> {
        if let Some(decision) = &self.last_block
            && let Some(place) = self.shared.find_committees(epoch, decision, false)
            && let Some(committees) = self.shared.committees.get(place)
        {
            return Ok(committees);
        }
        Err(Invalid("the committees aren't known"))
    }

    /// Takes the duties of all slots, for `open_epoch`.
    pub fn keep_duties(&mut self, draw: Draw, duties: Duties) {
        if let (Some(decision), Some(weights)) = (self.last_block, draw.weights) {
            self.keep_next_weights(decision, weights);
        }
        self.duties = Some(duties);
    }

    /// The proposers of the epoch that is decided now, if `keep_duties` got them.
    pub(crate) fn take_proposers(&mut self) -> Option<Vec<u64>> {
        let proposers = take(&mut self.duties.as_mut()?.proposers);
        if proposers.len() as u64 == self.s.slots_per_epoch {
            Some(proposers)
        } else {
            None
        }
    }

    /// The same for its payload timeliness committees.
    pub(crate) fn take_ptcs(&mut self) -> Option<Vec<Ptc>> {
        let ptcs = take(&mut self.duties.as_mut()?.ptcs);
        if ptcs.len() as u64 == self.s.slots_per_epoch {
            Some(ptcs)
        } else {
            None
        }
    }
}
