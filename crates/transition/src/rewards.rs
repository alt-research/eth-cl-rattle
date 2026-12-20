// Rewards and penalties for what validators did in the previous epoch.

use crate::constants::{
    BASE_REWARDS_PER_EPOCH, FLAG_WEIGHTS, GENESIS_EPOCH, TIMELY_HEAD, TIMELY_TARGET,
    WEIGHT_DENOMINATOR,
};
use crate::edit::Edit;
use crate::math::{Outcome, add, at, divide, multiply, scale, subtract};
use crate::step::Step;
use crate::validators::is_active;
use types::{Fork, Validator};

/// What each validator gains and loses.
#[derive(Clone, PartialEq, Debug)]
pub struct Deltas {
    pub rewards: Vec<u64>,
    pub penalties: Vec<u64>,
}

impl Deltas {
    fn new(count: usize) -> Deltas {
        Deltas {
            rewards: vec![0; count],
            penalties: vec![0; count],
        }
    }
}

/// Who attested to what in an epoch, before Altair. Slashed validators don't
/// count.
pub(crate) struct Attesters {
    pub source: Vec<bool>,
    pub target: Vec<bool>,
    pub head: Vec<bool>,
    /// For each validator, the delay of its earliest inclusion and who included
    /// it.
    pub inclusion: Vec<Option<(u64, u64)>>,
}

fn mark(members: &mut [bool], i: usize, holds: bool) {
    if let Some(member) = members.get_mut(i) {
        *member |= holds;
    }
}

/// Puts a value in its place.
fn put(deltas: &mut [u64], i: usize, value: u64) {
    if let Some(delta) = deltas.get_mut(i) {
        *delta = value;
    }
}

impl<'a> Step<'a> {
    pub(crate) fn base_reward_per_increment(&mut self) -> Outcome<u64> {
        let increment = self.s.effective_balance_increment;
        let whole = multiply(increment, self.s.base_reward_factor)?;
        Ok(divide(whole, self.active().root))
    }

    /// The unit of all rewards.
    pub(crate) fn base_reward(&mut self, effective_balance: u64) -> Outcome<u64> {
        if self.s.has(Fork::Altair) {
            let increments = divide(effective_balance, self.s.effective_balance_increment);
            return multiply(increments, self.base_reward_per_increment()?);
        }
        let whole = multiply(effective_balance, self.s.base_reward_factor)?;
        Ok(divide(whole, self.active().root) / BASE_REWARDS_PER_EPOCH)
    }

    /// Whether a validator can get rewards and penalties for the previous
    /// epoch.
    fn is_eligible(&self, validator: &Validator) -> bool {
        let previous = self.previous_epoch();
        is_active(validator, previous)
            || validator.slashed && previous.saturating_add(1) < validator.withdrawable_epoch
    }

    /// Whether a validator did its duty, and wasn't slashed.
    fn has_participated(&self, i: usize, flag: u32, in_previous: bool) -> Outcome<bool> {
        let (epoch, participation) = if in_previous {
            (
                self.previous_epoch(),
                &self.state.previous_epoch_participation,
            )
        } else {
            (
                self.current_epoch(),
                &self.state.current_epoch_participation,
            )
        };
        let validator = at(&self.state.validators, i)?;
        Ok(!validator.slashed
            && is_active(validator, epoch)
            && at(participation, i)?.wrapping_shr(flag) & 1 == 1)
    }

    /// The balance of those who did their duty.
    pub(crate) fn participating_balance(&self, flag: u32, in_previous: bool) -> Outcome<u64> {
        let validators = &self.state.validators[..];
        let mut balance: u64 = 0;
        let mut i = 0;
        while i < validators.len() {
            if self.has_participated(i, flag, in_previous)? {
                balance = balance.saturating_add(validators[i].effective_balance);
            }
            i += 1;
        }
        Ok(self.at_least_one_increment(balance))
    }

    /// The balance of some validators.
    pub(crate) fn balance_of(&self, members: &[bool]) -> u64 {
        let validators = &self.state.validators[..];
        let mut balance: u64 = 0;
        let mut i = 0;
        while i < members.len() && i < validators.len() {
            if members[i] {
                balance = balance.saturating_add(validators[i].effective_balance);
            }
            i += 1;
        }
        self.at_least_one_increment(balance)
    }

    /// Goes through the attestations that blocks included for an epoch, which
    /// is the current one or the one before.
    pub(crate) fn attesters_of(&mut self, epoch: u64) -> Outcome<Attesters> {
        let count = self.state.validators.len();
        let mut attesters = Attesters {
            source: vec![false; count],
            target: vec![false; count],
            head: vec![false; count],
            inclusion: vec![None; count],
        };
        let is_current = epoch == self.current_epoch();
        let length = if is_current {
            self.state.current_epoch_attestations.len()
        } else {
            self.state.previous_epoch_attestations.len()
        };
        let mut i = 0;
        while i < length {
            let attestation = if is_current {
                at(&self.state.current_epoch_attestations, i)?.clone()
            } else {
                at(&self.state.previous_epoch_attestations, i)?.clone()
            };
            i += 1;
            let data = attestation.data;
            let has_target = data.target.root == self.block_root(epoch)?;
            let has_head =
                has_target && self.block_root_at(data.slot) == Ok(data.beacon_block_root);
            let committee = self.committee(data.slot, data.index)?;
            let mut k = 0;
            while k < committee.len() {
                let member = committee[k] as usize;
                let has_attested = attestation.aggregation_bits.get(k);
                k += 1;
                if !has_attested || at(&self.state.validators, member)?.slashed {
                    continue;
                }
                mark(&mut attesters.source, member, true);
                mark(&mut attesters.target, member, has_target);
                mark(&mut attesters.head, member, has_head);
                if let Some(inclusion) = attesters.inclusion.get_mut(member) {
                    let is_earlier = match *inclusion {
                        Some((delay, _)) => attestation.inclusion_delay < delay,
                        None => true,
                    };
                    if is_earlier {
                        *inclusion =
                            Some((attestation.inclusion_delay, attestation.proposer_index));
                    }
                }
            }
        }
        Ok(attesters)
    }

    /// Rewards for one of the three parts of an attestation, before Altair.
    fn component_deltas(&mut self, attesters: &[bool]) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        let increment = self.s.effective_balance_increment;
        let total = divide(self.active().balance, increment);
        let attesting = divide(self.balance_of(attesters), increment);
        let is_leaking = self.is_leaking();
        let mut i = 0;
        while i < count {
            let validator = at(&self.state.validators, i)?;
            if self.is_eligible(validator) {
                let reward = self.base_reward(validator.effective_balance)?;
                if !*at(attesters, i)? {
                    put(&mut deltas.penalties, i, reward);
                } else if is_leaking {
                    // The inactivity penalty takes it back.
                    put(&mut deltas.rewards, i, reward);
                } else {
                    let part = divide(multiply(reward, attesting)?, total);
                    put(&mut deltas.rewards, i, part);
                }
            }
            i += 1;
        }
        Ok(deltas)
    }

    /// Rewards for attestations that were included soon, before Altair.
    fn inclusion_deltas(&mut self, attesters: &Attesters) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        let mut i = 0;
        while i < count {
            if let Some((delay, proposer)) = *at(&attesters.inclusion, i)? {
                let balance = at(&self.state.validators, i)?.effective_balance;
                let reward = self.base_reward(balance)?;
                let proposer_part = divide(reward, self.s.proposer_reward_quotient);
                let proposer = self.place(proposer)?;
                let sum = add(*at(&deltas.rewards, proposer)?, proposer_part)?;
                put(&mut deltas.rewards, proposer, sum);
                // A pending attestation's delay is at least one.
                let own_part = reward.saturating_sub(proposer_part) / delay.max(1);
                let sum = add(*at(&deltas.rewards, i)?, own_part)?;
                put(&mut deltas.rewards, i, sum);
            }
            i += 1;
        }
        Ok(deltas)
    }

    fn leak_deltas(&mut self, attesters: &Attesters) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        if !self.is_leaking() {
            return Ok(deltas);
        }
        let delay = self.finality_delay();
        let mut i = 0;
        while i < count {
            let validator = at(&self.state.validators, i)?;
            let balance = validator.effective_balance;
            if self.is_eligible(validator) {
                let reward = self.base_reward(balance)?;
                let proposer_part = divide(reward, self.s.proposer_reward_quotient);
                let mut penalty =
                    subtract(multiply(BASE_REWARDS_PER_EPOCH, reward)?, proposer_part)?;
                if !*at(&attesters.target, i)? {
                    let more = scale(balance, delay, self.s.inactivity_penalty_quotient)?;
                    penalty = add(penalty, more)?;
                }
                put(&mut deltas.penalties, i, penalty);
            }
            i += 1;
        }
        Ok(deltas)
    }

    /// Rewards for one flag, from Altair on.
    fn flag_deltas(&mut self, flag: u32) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        let increment = self.s.effective_balance_increment;
        let weight = *at(&FLAG_WEIGHTS, flag as usize)?;
        let participating = divide(self.participating_balance(flag, true)?, increment);
        let active = divide(self.active().balance, increment);
        let most = multiply(active, WEIGHT_DENOMINATOR)?;
        let is_leaking = self.is_leaking();
        let mut i = 0;
        while i < count {
            let validator = at(&self.state.validators, i)?;
            if self.is_eligible(validator) {
                let share = multiply(self.base_reward(validator.effective_balance)?, weight)?;
                if self.has_participated(i, flag, true)? {
                    if !is_leaking {
                        let reward = divide(multiply(share, participating)?, most);
                        put(&mut deltas.rewards, i, reward);
                    }
                } else if flag as usize != TIMELY_HEAD {
                    put(&mut deltas.penalties, i, share / WEIGHT_DENOMINATOR);
                }
            }
            i += 1;
        }
        Ok(deltas)
    }

    fn inactivity_deltas(&mut self) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        let quotient = if self.s.has(Fork::Bellatrix) {
            self.s.inactivity_penalty_quotient_bellatrix
        } else {
            self.s.inactivity_penalty_quotient_altair
        };
        let denominator = multiply(self.s.inactivity_score_bias, quotient)?;
        let mut i = 0;
        while i < count {
            let validator = at(&self.state.validators, i)?;
            if self.is_eligible(validator)
                && !self.has_participated(i, TIMELY_TARGET as u32, true)?
            {
                let score = *at(&self.state.inactivity_scores, i)?;
                let penalty = scale(validator.effective_balance, score, denominator)?;
                put(&mut deltas.penalties, i, penalty);
            }
            i += 1;
        }
        Ok(deltas)
    }

    /// All parts of the rewards, in the order in which they count: source,
    /// target, head, inclusion (only before Altair), and inactivity.
    pub fn reward_parts(&mut self) -> Outcome<Vec<Deltas>> {
        if self.s.has(Fork::Altair) {
            return Ok(vec![
                self.flag_deltas(0)?,
                self.flag_deltas(1)?,
                self.flag_deltas(2)?,
                self.inactivity_deltas()?,
            ]);
        }
        let attesters = self.attesters_of(self.previous_epoch())?;
        Ok(vec![
            self.component_deltas(&attesters.source)?,
            self.component_deltas(&attesters.target)?,
            self.component_deltas(&attesters.head)?,
            self.inclusion_deltas(&attesters)?,
            self.leak_deltas(&attesters)?,
        ])
    }

    pub fn process_rewards_and_penalties(&mut self) -> Outcome {
        // Nobody had a duty before the first epoch.
        if self.current_epoch() == GENESIS_EPOCH {
            return Ok(());
        }
        let parts = self.reward_parts()?;
        // Balances stop at zero, so it matters how the parts are added up.
        let adds_up_first = !self.s.has(Fork::Altair);
        let count = self.state.validators.len();
        let mut i = 0;
        while i < count {
            let old = *at(&self.state.balances, i)?;
            let mut balance = old;
            let mut penalty = 0;
            for part in &parts {
                balance = add(balance, *at(&part.rewards, i)?)?;
                if adds_up_first {
                    penalty = add(penalty, *at(&part.penalties, i)?)?;
                } else {
                    balance = balance.saturating_sub(*at(&part.penalties, i)?);
                }
            }
            balance = balance.saturating_sub(penalty);
            if balance != old {
                self.state.balances.set(i, balance)?;
            }
            i += 1;
        }
        Ok(())
    }

    /// Counts how long validators have been offline while nothing was final.
    pub fn process_inactivity_updates(&mut self) -> Outcome {
        if self.current_epoch() == GENESIS_EPOCH {
            return Ok(());
        }
        let is_leaking = self.is_leaking();
        let count = self.state.validators.len();
        let mut i = 0;
        while i < count {
            if self.is_eligible(at(&self.state.validators, i)?) {
                let old = *at(&self.state.inactivity_scores, i)?;
                let mut score = if self.has_participated(i, TIMELY_TARGET as u32, true)? {
                    old.saturating_sub(1)
                } else {
                    add(old, self.s.inactivity_score_bias)?
                };
                if !is_leaking {
                    score = score.saturating_sub(self.s.inactivity_score_recovery_rate);
                }
                if score != old {
                    self.state.inactivity_scores.set(i, score)?;
                }
            }
            i += 1;
        }
        Ok(())
    }
}
