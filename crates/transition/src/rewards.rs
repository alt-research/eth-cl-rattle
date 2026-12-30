// Rewards and penalties for what validators did in the previous epoch.

use crate::constants::{
    BASE_REWARDS_PER_EPOCH, FLAG_WEIGHTS, FLAG_WEIGHTS_IZAR, GENESIS_EPOCH, TIMELY_HEAD,
    TIMELY_TARGET, WEIGHT_DENOMINATOR,
};
use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, at, divide, ensure, multiply, scale, subtract};
use crate::registry::Candidates;
use crate::step::Step;
use crate::validators::{is_active, largest_balance};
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

/// What the steps at the end of an epoch need to know of each validator, kept small.
/// The list of validators is too large to go through for each of them.
pub(crate) struct Brief {
    /// `ELIGIBLE` and all that follow, added up.
    kinds: Vec<u8>,
    effective_balances: Vec<u64>,
    /// Who did which duty in the previous and in the current epoch, from Altair on.
    previous: Vec<u8>,
    current: Vec<u8>,
    /// From Izar on.
    pub sets: Option<Sets>,
}

/// What the steps at the end of an epoch need to know of the attesting sets.
pub(crate) struct Sets {
    /// The balance of the previous epoch's set.
    previous_balance: u64,
    /// That of the current epoch's core.
    pub core_balance: u64,
    /// How many the previous epoch's orbit was drawn from, and how many it has.
    candidates: u64,
    orbit: u64,
}

/// The validator can get rewards and penalties for the previous epoch.
const ELIGIBLE: u8 = 1;
/// It was active in the previous epoch, and isn't slashed.
const IN_PREVIOUS: u8 = 2;
/// Its votes for the previous epoch and for the current one can make epochs final. Until Izar,
/// those of all active validators can.
pub(crate) const PREVIOUS_CORE: u8 = 4;
pub(crate) const CURRENT_CORE: u8 = 8;
/// It was in the previous epoch's orbit, and isn't slashed.
const IN_ORBIT: u8 = 16;

/// How many ideal rewards there are at most. Izar has 8192 effective balances.
const MOST_IDEALS: u64 = 1 << 13;

fn mark(members: &mut [bool], i: usize, holds: bool) {
    if let Some(member) = members.get_mut(i) {
        *member |= holds;
    }
}

/// What the reward for one duty depends on, besides the validator.
struct Duty {
    /// The duty's part of all rewards. Before Altair, each has a whole base reward.
    weight: u64,
    /// The balance of those who did it, and what it's compared with.
    participating: u64,
    most: u64,
    is_leaking: bool,
}

impl Duty {
    /// The reward from Altair on, for a base reward times the weight.
    fn reward(&self, share: u64) -> Outcome<u64> {
        if self.is_leaking {
            return Ok(0);
        }
        Ok(divide(multiply(share, self.participating)?, self.most))
    }

    /// The reward before Altair, for a base reward.
    fn component_reward(&self, base: u64) -> Outcome<u64> {
        if self.is_leaking {
            // The inactivity penalty takes it back.
            return Ok(base);
        }
        self.reward(base)
    }
}

/// What rewards and penalties from Altair on depend on, besides the validator.
struct Terms {
    /// By the flag.
    duties: [Duty; 3],
    /// The base reward for one increment of effective balance.
    per_increment: u64,
    /// What a balance times its inactivity score is divided by.
    inactivity: u64,
}

/// What a flag is worth to validators with some effective balance.
#[derive(Clone, Copy)]
struct Worth {
    balance: u64,
    reward: Outcome<u64>,
    penalty: u64,
}

/// What someone with some effective balance gets who does everything right.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IdealReward {
    pub effective_balance: u64,
    pub source: u64,
    pub target: u64,
    pub head: u64,
    /// For an inclusion in the next slot, before Altair.
    pub inclusion: Option<u64>,
}

/// What validators get for their attestations of an epoch.
pub struct AttestationRewards {
    /// By the effective balance.
    pub ideal: Vec<IdealReward>,
    /// As from `reward_parts`, but without what proposers get for the inclusion.
    pub parts: Vec<Deltas>,
    /// Whether a validator can get rewards and penalties for the epoch at all.
    pub is_eligible: Vec<bool>,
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
            || validator.slashed() && previous.saturating_add(1) < validator.withdrawable_epoch
    }

    /// Goes through the validators once. This holds until one of them changes, or the
    /// epoch does.
    pub(crate) fn brief(&self) -> Outcome<Brief> {
        self.summarize(None)
    }

    /// At an epoch boundary the same pass also finds candidates for the registry and slashings.
    pub(crate) fn summarize(&self, mut candidates: Option<&mut Candidates>) -> Outcome<Brief> {
        if self.s.has(Fork::Izar) {
            return self.brief_of_sets(candidates);
        }
        let previous = self.previous_epoch();
        let current = self.current_epoch();
        let count = self.state.validators.len();
        let mut kinds = Vec::with_capacity(count);
        let mut effective_balances = Vec::with_capacity(count);
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if let Some(list) = &mut candidates {
                    list.note(kinds.len(), validator, self.s.ejection_balance);
                }
                let mut kind = 0;
                if self.is_eligible(validator) {
                    kind |= ELIGIBLE;
                }
                if !validator.slashed() {
                    if is_active(validator, previous) {
                        kind |= IN_PREVIOUS | PREVIOUS_CORE;
                    }
                    if is_active(validator, current) {
                        kind |= CURRENT_CORE;
                    }
                }
                kinds.push(kind);
                effective_balances.push(validator.effective_balance);
            }
        }
        Ok(self.brief_from(kinds, effective_balances, None))
    }

    fn brief_from(
        &self,
        kinds: Vec<u8>,
        effective_balances: Vec<u64>,
        sets: Option<Sets>,
    ) -> Brief {
        Brief {
            kinds,
            effective_balances,
            previous: self.state.previous_epoch_participation.to_vec(),
            current: self.state.current_epoch_participation.to_vec(),
            sets,
        }
    }

    /// The same from Izar on, when only those count who were chosen to attest.
    fn brief_of_sets(&self, mut candidates: Option<&mut Candidates>) -> Outcome<Brief> {
        let previous_epoch = self.previous_epoch();
        let next = previous_epoch.saturating_add(1);
        let count = self.state.validators.len();
        let mut kinds = Vec::with_capacity(count);
        let mut effective_balances = Vec::with_capacity(count);
        let mut is_slashed = Vec::with_capacity(count);
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if let Some(list) = &mut candidates {
                    list.note(kinds.len(), validator, self.s.ejection_balance);
                }
                let is_punished = validator.slashed() && next < validator.withdrawable_epoch;
                kinds.push(if is_punished { ELIGIBLE } else { 0 });
                effective_balances.push(validator.effective_balance);
                is_slashed.push(validator.slashed());
            }
        }
        let previous = self.attesting_set(previous_epoch)?;
        let current = self.attesting_set(self.current_epoch())?;
        // Who is slashed only loses, whatever it was chosen for.
        for (members, always, unslashed) in [
            (&previous.core, ELIGIBLE, IN_PREVIOUS | PREVIOUS_CORE),
            (&previous.orbit, ELIGIBLE, IN_PREVIOUS | IN_ORBIT),
            (&current.core, 0, CURRENT_CORE),
        ] {
            for index in members.iter() {
                let place = self.place(*index)?;
                let kind = if *at(&is_slashed, place)? {
                    always
                } else {
                    always | unslashed
                };
                if let Some(kinds) = kinds.get_mut(place) {
                    *kinds |= kind;
                }
            }
        }
        let sets = Sets {
            previous_balance: self.balance_of_indices(&self.attesters_in(previous_epoch)?)?,
            core_balance: self.balance_of_indices(&current.core)?,
            candidates: previous.orbit_candidate_count,
            orbit: previous.orbit.len() as u64,
        };
        Ok(self.brief_from(kinds, effective_balances, Some(sets)))
    }

    /// Whether a validator of some kind did its duty, and wasn't slashed. The kind is one that
    /// says in which epoch it had the duty.
    fn has_participated(&self, brief: &Brief, i: usize, flag: u32, kind: u8) -> Outcome<bool> {
        let participation = if kind == CURRENT_CORE {
            &brief.current
        } else {
            &brief.previous
        };
        Ok(*at(&brief.kinds, i)? & kind != 0 && at(participation, i)?.wrapping_shr(flag) & 1 == 1)
    }

    /// The balance of those of some kind who did their duty.
    pub(crate) fn participating_balance(&self, brief: &Brief, flag: u32, kind: u8) -> Outcome<u64> {
        let count = brief.kinds.len();
        let mut balance: u64 = 0;
        let mut i = 0;
        while i < count {
            if self.has_participated(brief, i, flag, kind)? {
                balance = balance.saturating_add(*at(&brief.effective_balances, i)?);
            }
            i += 1;
        }
        Ok(self.at_least_one_increment(balance))
    }

    /// The balance of some validators.
    pub(crate) fn balance_of(&self, members: &[bool]) -> u64 {
        let mut balance: u64 = 0;
        let mut rest = members;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                let Some((is_member, after)) = rest.split_first() else {
                    break;
                };
                rest = after;
                if *is_member {
                    balance = balance.saturating_add(validator.effective_balance);
                }
            }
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
                self.state.current_epoch_attestations.at(i)?.clone()
            } else {
                self.state.previous_epoch_attestations.at(i)?.clone()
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
                if !has_attested || self.state.validators.at(member)?.slashed() {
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

    /// One of the three parts of an attestation, before Altair.
    fn component(&mut self, attesters: &[bool]) -> Duty {
        let increment = self.s.effective_balance_increment;
        Duty {
            weight: 1,
            participating: divide(self.balance_of(attesters), increment),
            most: divide(self.active().balance, increment),
            is_leaking: self.is_leaking(),
        }
    }

    /// Rewards for one of the three parts of an attestation, before Altair.
    fn component_deltas(&mut self, attesters: &[bool]) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        let duty = self.component(attesters);
        let mut i = 0;
        while i < count {
            let validator = self.state.validators.at(i)?;
            if self.is_eligible(validator) {
                let reward = self.base_reward(validator.effective_balance)?;
                if !*at(attesters, i)? {
                    put(&mut deltas.penalties, i, reward);
                } else {
                    put(&mut deltas.rewards, i, duty.component_reward(reward)?);
                }
            }
            i += 1;
        }
        Ok(deltas)
    }

    /// Rewards for attestations that were included soon, before Altair. Those of the
    /// proposers who included them can be left out.
    fn inclusion_deltas(&mut self, attesters: &Attesters, with_proposers: bool) -> Outcome<Deltas> {
        let count = self.state.validators.len();
        let mut deltas = Deltas::new(count);
        let mut i = 0;
        while i < count {
            if let Some((delay, proposer)) = *at(&attesters.inclusion, i)? {
                let balance = self.state.validators.at(i)?.effective_balance;
                let reward = self.base_reward(balance)?;
                let proposer_part = divide(reward, self.s.proposer_reward_quotient);
                if with_proposers {
                    let proposer = self.place(proposer)?;
                    let sum = add(*at(&deltas.rewards, proposer)?, proposer_part)?;
                    put(&mut deltas.rewards, proposer, sum);
                }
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
            let validator = self.state.validators.at(i)?;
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

    /// What each flag is worth.
    pub(crate) fn flag_weights(&self) -> [u64; 3] {
        if self.s.has(Fork::Izar) {
            FLAG_WEIGHTS_IZAR
        } else {
            FLAG_WEIGHTS
        }
    }

    /// The duty of one flag, from Altair on.
    fn duty(&mut self, brief: &Brief, flag: u32) -> Outcome<Duty> {
        let increment = self.s.effective_balance_increment;
        let balance = match &brief.sets {
            Some(sets) => sets.previous_balance,
            None => self.active().balance,
        };
        let active = divide(balance, increment);
        let participating = self.participating_balance(brief, flag, IN_PREVIOUS)?;
        Ok(Duty {
            weight: *at(&self.flag_weights(), flag as usize)?,
            participating: divide(participating, increment),
            most: multiply(active, WEIGHT_DENOMINATOR)?,
            is_leaking: self.is_leaking(),
        })
    }

    /// What rewards and penalties from Altair on depend on, besides the validator.
    fn terms(&mut self, brief: &Brief) -> Outcome<Terms> {
        let quotient = if self.s.has(Fork::Bellatrix) {
            self.s.inactivity_penalty_quotient_bellatrix
        } else {
            self.s.inactivity_penalty_quotient_altair
        };
        Ok(Terms {
            duties: [
                self.duty(brief, 0)?,
                self.duty(brief, 1)?,
                self.duty(brief, 2)?,
            ],
            per_increment: self.base_reward_per_increment()?,
            inactivity: multiply(self.s.inactivity_score_bias, quotient)?,
        })
    }

    /// The reward and the penalty of a validator for one flag, from Altair on. `last` has what
    /// the flag is worth to the validator before, since most have the same balance.
    fn flag_delta(
        &self,
        brief: &Brief,
        terms: &Terms,
        flag: usize,
        i: usize,
        last: &mut Option<Worth>,
    ) -> Outcome<(u64, u64)> {
        let kind = *at(&brief.kinds, i)?;
        if kind & ELIGIBLE == 0 {
            return Ok((0, 0));
        }
        let balance = *at(&brief.effective_balances, i)?;
        let worth = match *last {
            Some(worth) if worth.balance == balance => worth,
            _ => {
                let duty = at(&terms.duties, flag)?;
                let increments = divide(balance, self.s.effective_balance_increment);
                let share = multiply(multiply(increments, terms.per_increment)?, duty.weight)?;
                Worth {
                    balance,
                    reward: duty.reward(share),
                    penalty: share / WEIGHT_DENOMINATOR,
                }
            }
        };
        *last = Some(worth);
        let (mut reward, mut penalty) = (0, 0);
        if self.has_participated(brief, i, flag as u32, IN_PREVIOUS)? {
            reward = worth.reward?;
        } else if flag != TIMELY_HEAD {
            penalty = worth.penalty;
        }
        // Who is seldom drawn gets and loses more when it is.
        if let Some(sets) = &brief.sets
            && kind & IN_ORBIT != 0
        {
            reward = scale(reward, sets.candidates, sets.orbit)?;
            penalty = scale(penalty, sets.candidates, sets.orbit)?;
        }
        Ok((reward, penalty))
    }

    /// What a validator loses for its votes that were missing while nothing was final, from
    /// Altair on.
    fn inactivity_penalty(&self, brief: &Brief, terms: &Terms, i: usize) -> Outcome<u64> {
        if *at(&brief.kinds, i)? & ELIGIBLE == 0
            || self.has_participated(brief, i, TIMELY_TARGET as u32, IN_PREVIOUS)?
        {
            return Ok(0);
        }
        let score = *self.state.inactivity_scores.at(i)?;
        scale(*at(&brief.effective_balances, i)?, score, terms.inactivity)
    }

    /// Rewards for one flag, from Altair on.
    fn flag_deltas(&self, brief: &Brief, terms: &Terms, flag: usize) -> Outcome<Deltas> {
        let count = brief.kinds.len();
        let mut deltas = Deltas::new(count);
        let mut last = None;
        let mut i = 0;
        while i < count {
            let (reward, penalty) = self.flag_delta(brief, terms, flag, i, &mut last)?;
            put(&mut deltas.rewards, i, reward);
            put(&mut deltas.penalties, i, penalty);
            i += 1;
        }
        Ok(deltas)
    }

    fn inactivity_deltas(&self, brief: &Brief, terms: &Terms) -> Outcome<Deltas> {
        let count = brief.kinds.len();
        let mut deltas = Deltas::new(count);
        let mut i = 0;
        while i < count {
            let penalty = self.inactivity_penalty(brief, terms, i)?;
            put(&mut deltas.penalties, i, penalty);
            i += 1;
        }
        Ok(deltas)
    }

    /// The balance of a validator after all its rewards and penalties, from Altair on. It stops
    /// at zero after each penalty, so their order matters.
    fn paid(
        &self,
        brief: &Brief,
        terms: &Terms,
        i: usize,
        old: u64,
        last: &mut [Option<Worth>; 3],
    ) -> Outcome<u64> {
        let mut balance = old;
        let mut flag = 0;
        while flag < 3 {
            let (reward, penalty) = self.flag_delta(brief, terms, flag, i, &mut last[flag])?;
            balance = add(balance, reward)?.saturating_sub(penalty);
            flag += 1;
        }
        Ok(balance.saturating_sub(self.inactivity_penalty(brief, terms, i)?))
    }

    /// All parts of the rewards, in the order in which they count: source,
    /// target, head, inclusion (only before Altair), and inactivity.
    pub fn reward_parts(&mut self) -> Outcome<Vec<Deltas>> {
        let brief = self.brief()?;
        self.reward_parts_of(&brief)
    }

    fn reward_parts_of(&mut self, brief: &Brief) -> Outcome<Vec<Deltas>> {
        if self.s.has(Fork::Altair) {
            let terms = self.terms(brief)?;
            return Ok(vec![
                self.flag_deltas(brief, &terms, 0)?,
                self.flag_deltas(brief, &terms, 1)?,
                self.flag_deltas(brief, &terms, 2)?,
                self.inactivity_deltas(brief, &terms)?,
            ]);
        }
        let attesters = self.attesters_of(self.previous_epoch())?;
        self.component_parts(&attesters, true)
    }

    /// What someone gets who does everything right, for each effective balance that a
    /// validator can have.
    fn ideal_rewards(&mut self, duties: &[Duty; 3]) -> Outcome<Vec<IdealReward>> {
        let has_flags = self.s.has(Fork::Altair);
        let increment = self.s.effective_balance_increment;
        let most = largest_balance(&self.s);
        let steps = divide(most, increment).min(MOST_IDEALS);
        let mut list = Vec::new();
        for step in 1..steps.saturating_add(1) {
            let effective_balance = multiply(step, increment)?;
            let base = self.base_reward(effective_balance)?;
            let mut parts = [0; 3];
            for (part, duty) in parts.iter_mut().zip(duties.iter()) {
                *part = if has_flags {
                    duty.reward(multiply(base, duty.weight)?)?
                } else {
                    duty.component_reward(base)?
                };
            }
            let [source, target, head] = parts;
            let proposer_part = divide(base, self.s.proposer_reward_quotient);
            list.push(IdealReward {
                effective_balance,
                source,
                target,
                head,
                inclusion: (!has_flags).then_some(base.saturating_sub(proposer_part)),
            });
        }
        Ok(list)
    }

    /// The rewards for the attestations of the previous epoch. They are fixed at the end of
    /// the current one, so the state has to be that of its last slot. As the end of an
    /// epoch does, this first looks at what is final.
    pub fn attestation_rewards(&mut self) -> Outcome<AttestationRewards> {
        ensure(
            self.current_epoch() > GENESIS_EPOCH,
            "nobody had a duty before the first epoch",
        )?;
        let brief = self.brief()?;
        self.justify(&brief)?;
        let mut is_eligible = Vec::with_capacity(brief.kinds.len());
        for kind in &brief.kinds {
            is_eligible.push(*kind & ELIGIBLE != 0);
        }
        let (duties, parts) = if self.s.has(Fork::Altair) {
            self.update_inactivity(&brief)?;
            let duties = [
                self.duty(&brief, 0)?,
                self.duty(&brief, 1)?,
                self.duty(&brief, 2)?,
            ];
            (duties, self.reward_parts_of(&brief)?)
        } else {
            let attesters = self.attesters_of(self.previous_epoch())?;
            let duties = [
                self.component(&attesters.source),
                self.component(&attesters.target),
                self.component(&attesters.head),
            ];
            (duties, self.component_parts(&attesters, false)?)
        };
        Ok(AttestationRewards {
            ideal: self.ideal_rewards(&duties)?,
            parts,
            is_eligible,
        })
    }

    /// The parts before Altair.
    fn component_parts(
        &mut self,
        attesters: &Attesters,
        with_proposers: bool,
    ) -> Outcome<Vec<Deltas>> {
        Ok(vec![
            self.component_deltas(&attesters.source)?,
            self.component_deltas(&attesters.target)?,
            self.component_deltas(&attesters.head)?,
            self.inclusion_deltas(attesters, with_proposers)?,
            self.leak_deltas(attesters)?,
        ])
    }

    pub fn process_rewards_and_penalties(&mut self) -> Outcome {
        let brief = self.brief()?;
        self.reward(&brief)
    }

    /// As `process_rewards_and_penalties`.
    pub(crate) fn reward(&mut self, brief: &Brief) -> Outcome {
        // Nobody had a duty before the first epoch.
        if self.current_epoch() == GENESIS_EPOCH {
            return Ok(());
        }
        let count = self.state.validators.len();
        if self.state.balances.len() != count {
            return Err(Invalid::SHORT);
        }
        let mut balances = Vec::with_capacity(count);
        let mut i = 0usize;
        if self.s.has(Fork::Altair) {
            // A list for each part, as before Altair, would take longer to fill than all else.
            let terms = self.terms(brief)?;
            let mut last = [None; 3];
            for page in self.state.balances.pages() {
                for old in page.iter() {
                    balances.push(self.paid(brief, &terms, i, *old, &mut last)?);
                    i = i.saturating_add(1);
                }
            }
            self.state.balances.replace(balances);
            return Ok(());
        }
        let parts = self.reward_parts_of(brief)?;
        for page in self.state.balances.pages() {
            for old in page.iter() {
                let mut balance = *old;
                let mut penalty = 0;
                for part in &parts {
                    balance = add(balance, *at(&part.rewards, i)?)?;
                    penalty = add(penalty, *at(&part.penalties, i)?)?;
                }
                balances.push(balance.saturating_sub(penalty));
                i = i.saturating_add(1);
            }
        }
        self.state.balances.replace(balances);
        Ok(())
    }

    /// Counts how long validators have been offline while nothing was final.
    pub fn process_inactivity_updates(&mut self) -> Outcome {
        let brief = self.brief()?;
        self.update_inactivity(&brief)
    }

    /// As `process_inactivity_updates`.
    pub(crate) fn update_inactivity(&mut self, brief: &Brief) -> Outcome {
        if self.current_epoch() == GENESIS_EPOCH {
            return Ok(());
        }
        let is_leaking = self.is_leaking();
        let count = brief.kinds.len();
        let mut i = 0;
        while i < count {
            if *at(&brief.kinds, i)? & ELIGIBLE != 0 {
                let old = *self.state.inactivity_scores.at(i)?;
                let has_target =
                    self.has_participated(brief, i, TIMELY_TARGET as u32, IN_PREVIOUS)?;
                let mut score = if has_target {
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
