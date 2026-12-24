// Sums over all validators, which are kept until their epoch ends.
//
// Every block needs the balance of all active validators, and the fork choice wants to know after
// each what would be justified if the epoch ended with it. Mainnet has about a million
// validators, so going through all of them for that takes longer than much of the block. But who
// is active in an epoch and with what effective balance is fixed once it starts, and the balance
// of those who attested to the right target only changes with an attestation or a slashing.
//
// This learns from Lighthouse, whose progressive balances are such sums.

use crate::constants::TIMELY_TARGET;
use crate::edit::Edit;
use crate::math::Outcome;
use crate::step::{Active, Step};
use crate::validators::is_active;
use types::Fork;

/// The effective balance of those who attested to the right target, of the previous epoch and of
/// the current one, and weren't slashed.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Targets {
    pub previous: u64,
    pub current: u64,
}

/// What a step found out about its state, for another step that goes on from the same state.
#[derive(Clone, Copy)]
pub struct Totals {
    epoch: u64,
    active: Option<Active>,
    targets: Option<Targets>,
}

impl Totals {
    /// Of a state that nobody looked at yet.
    pub fn unknown() -> Totals {
        Totals {
            epoch: 0,
            active: None,
            targets: None,
        }
    }
}

/// Whether a validator with these flags attested to the right target.
fn has_target(flags: u8) -> bool {
    flags >> TIMELY_TARGET & 1 == 1
}

impl<'a> Step<'a> {
    /// What is known about the state as it is now.
    pub fn totals(&self) -> Totals {
        Totals {
            epoch: self.current_epoch(),
            active: self.active,
            targets: self.targets,
        }
    }

    /// Takes what an earlier step gave for the very same state.
    pub fn recall(&mut self, totals: &Totals) {
        if totals.epoch == self.current_epoch() {
            self.active = totals.active;
            self.targets = totals.targets;
        }
    }

    /// Finds all of it out now, so that the next block needn't.
    pub fn learn_totals(&mut self) -> Outcome {
        self.active();
        self.targets()?;
        Ok(())
    }

    /// Whether going through all validators again gives the same as what is known. This is for
    /// tests.
    pub fn has_right_totals(&mut self) -> Outcome<bool> {
        let (active, targets) = (self.active, self.targets);
        self.active = None;
        self.targets = None;
        self.learn_totals()?;
        Ok((active.is_none() || active == self.active)
            && (targets.is_none() || targets == self.targets))
    }

    /// The balances that attested to the right targets. `None` before Altair, when a state has
    /// the attestations themselves, and from Izar on, when only the core counts.
    pub(crate) fn targets(&mut self) -> Outcome<Option<Targets>> {
        if !self.s.has(Fork::Altair) || self.s.has(Fork::Izar) {
            return Ok(None);
        }
        if self.targets.is_none() {
            self.targets = Some(self.count_targets()?);
        }
        Ok(self.targets)
    }

    /// Goes through all validators.
    fn count_targets(&self) -> Outcome<Targets> {
        let (previous, current) = (self.previous_epoch(), self.current_epoch());
        let mut targets = Targets {
            previous: 0,
            current: 0,
        };
        let mut i = 0usize;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if !validator.slashed() {
                    let balance = validator.effective_balance;
                    if is_active(validator, previous)
                        && has_target(*self.state.previous_epoch_participation.at(i)?)
                    {
                        targets.previous = targets.previous.saturating_add(balance);
                    }
                    if is_active(validator, current)
                        && has_target(*self.state.current_epoch_participation.at(i)?)
                    {
                        targets.current = targets.current.saturating_add(balance);
                    }
                }
                i = i.saturating_add(1);
            }
        }
        Ok(targets)
    }

    /// Takes a validator out that is about to be slashed.
    pub(crate) fn drop_target(&mut self, place: usize) -> Outcome {
        let Some(mut targets) = self.targets else {
            return Ok(());
        };
        let validator = self.state.validators.at(place)?;
        if validator.slashed() {
            return Ok(());
        }
        let balance = validator.effective_balance;
        if is_active(validator, self.previous_epoch())
            && has_target(*self.state.previous_epoch_participation.at(place)?)
        {
            targets.previous = targets.previous.saturating_sub(balance);
        }
        if is_active(validator, self.current_epoch())
            && has_target(*self.state.current_epoch_participation.at(place)?)
        {
            targets.current = targets.current.saturating_sub(balance);
        }
        self.targets = Some(targets);
        Ok(())
    }

    /// Notes that a validator attested to the right target, which it hadn't before.
    pub(crate) fn add_target(&mut self, is_current: bool, is_slashed: bool, balance: u64) {
        if is_slashed {
            return;
        }
        if let Some(targets) = &mut self.targets {
            let sum = if is_current {
                &mut targets.current
            } else {
                &mut targets.previous
            };
            *sum = sum.saturating_add(balance);
        }
    }
}
