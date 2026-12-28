// Who has which duty: proposers, and committees of attesters.

use crate::constants::{DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER, DOMAIN_PTC_ATTESTER};
use crate::math::{Invalid, Outcome, add, at, divide, ensure, multiply, remainder};
use crate::shuffle::{Randomness, Shuffle};
use crate::step::Step;
use crate::validators::largest_balance;
use crate::weights::Weight;
use bls::KeySum;
use std::sync::Arc;
use types::{Fork, Ptc, Root, Spec};

/// How often to try for each place that `select` has to fill.
const TRIES: u64 = 1 << 20;

/// For how many committees of an epoch the sum of the keys is kept. Mainnet has
/// up to 64 in each of 32 slots.
const SUMS_KEPT: usize = 1 << 12;

/// The committees of one epoch.
pub struct Committees {
    pub epoch: u64,
    /// The last block that had a say in them.
    pub(crate) decision: Root,
    /// Whether they are made of an attesting set, as from Izar on.
    pub(crate) is_set: bool,
    /// How many there are in each slot.
    pub per_slot: u64,
    /// Everyone who attests in the epoch, in their shuffled order. Copies share it.
    members: Arc<Vec<u32>>,
    /// The sum of each committee's public keys, once someone added them up.
    /// The decision's block commits to the validators, and so to their keys.
    key_sums: Vec<Option<KeySum>>,
}

impl Committees {
    /// Who is in committee `index` of a slot of the epoch. `index` is less than
    /// `per_slot`.
    pub fn get(&self, s: &Spec, slot: u64, index: u64) -> &[u32] {
        let count = self.per_slot.saturating_mul(s.slots_per_epoch);
        let place = self.place(s, slot, index);
        let length = self.members.len() as u64;
        let first = divide(length.saturating_mul(place), count);
        let end = divide(length.saturating_mul(place.saturating_add(1)), count);
        match self.members.get(first as usize..end as usize) {
            Some(members) => members,
            None => &[],
        }
    }

    /// The same as indices.
    pub fn members(&self, s: &Spec, slot: u64, index: u64) -> Vec<u64> {
        let mut members = Vec::new();
        self.add_members(s, slot, index, &mut members);
        members
    }

    /// Adds the members of a committee to a list.
    pub(crate) fn add_members(&self, s: &Spec, slot: u64, index: u64, members: &mut Vec<u64>) {
        let committee = self.get(s, slot, index);
        members.reserve(committee.len());
        for member in committee {
            members.push(*member as u64);
        }
    }

    /// Which of the epoch's committees one is.
    fn place(&self, s: &Spec, slot: u64, index: u64) -> u64 {
        remainder(slot, s.slots_per_epoch)
            .saturating_mul(self.per_slot)
            .saturating_add(index)
    }

    /// The sum of a committee's public keys, if it was kept.
    pub(crate) fn key_sum(&self, s: &Spec, slot: u64, index: u64) -> Option<KeySum> {
        if index >= self.per_slot {
            return None;
        }
        let place = self.place(s, slot, index);
        match self.key_sums.get(place as usize) {
            Some(kept) => *kept,
            None => None,
        }
    }

    pub(crate) fn keep_key_sum(&mut self, s: &Spec, slot: u64, index: u64, sum: KeySum) {
        let place = self.place(s, slot, index);
        if index >= self.per_slot || place >= SUMS_KEPT as u64 {
            return;
        }
        let place = place as usize;
        if self.key_sums.len() <= place {
            self.key_sums.resize(place.saturating_add(1), None);
        }
        if let Some(kept) = self.key_sums.get_mut(place) {
            *kept = Some(sum);
        }
    }

    /// A copy without the sums, which takes no time.
    pub(crate) fn copy(&self) -> Committees {
        Committees {
            epoch: self.epoch,
            decision: self.decision,
            is_set: self.is_set,
            per_slot: self.per_slot,
            members: Arc::clone(&self.members),
            key_sums: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn shares_with(&self, other: &Committees) -> bool {
        Arc::ptr_eq(&self.members, &other.members)
    }

    pub(crate) fn forget_key_sums(&mut self) {
        self.key_sums.clear();
    }
}

impl<'a> Step<'a> {
    /// The root of the last block before the epoch's randomness was fixed. States
    /// that have the same one have the same committees in that epoch.
    pub fn decision_root(&self, epoch: u64) -> Option<Root> {
        // Izar draws the duties of its first epoch anew when it starts.
        let is_drawn_late = self.s.has(Fork::Izar) && epoch == self.s.start_of(Fork::Izar);
        let lookahead = if is_drawn_late {
            0
        } else {
            self.s.min_seed_lookahead
        };
        let first = self.start_of(epoch.saturating_sub(lookahead)).ok()?;
        if first == 0 {
            return Some(self.state.genesis_validators_root);
        }
        self.block_root_at(first - 1).ok()
    }

    /// Whether the randomness of an epoch is fixed in this state.
    pub fn knows_committees(&self, epoch: u64) -> bool {
        self.decision_root(epoch).is_some()
    }

    /// Validators in the order that a seed gives them.
    pub(crate) fn shuffled(&self, indices: &[u64], seed: &Root) -> Outcome<Vec<u32>> {
        let mut members = Vec::with_capacity(indices.len());
        for index in indices {
            // So many validators would take more than 500 GB.
            ensure(
                *index <= u32::MAX as u64,
                "there are too many validators to shuffle",
            )?;
            members.push(*index as u32);
        }
        if !indices.is_empty() {
            let count = indices.len() as u64;
            Shuffle::new(*seed, count, self.s.shuffle_round_count).apply(&mut members);
        }
        Ok(members)
    }

    pub(crate) fn shuffle_committees(&self, epoch: u64, decision: Root) -> Outcome<Committees> {
        let attesters = self.attesters_in(epoch)?;
        let count = attesters.len() as u64;
        let members = if count > 0 {
            self.shuffled(&attesters, &self.seed(epoch, DOMAIN_BEACON_ATTESTER)?)?
        } else {
            Vec::new()
        };
        let of_slot = divide(count, self.s.slots_per_epoch);
        let per_slot = divide(of_slot, self.s.target_committee_size);
        Ok(Committees {
            epoch,
            decision,
            is_set: self.s.has(Fork::Izar),
            per_slot: per_slot.min(self.s.max_committees_per_slot).max(1),
            members: Arc::new(members),
            key_sums: Vec::new(),
        })
    }

    /// The committees of the current epoch or one next to it.
    pub fn committees(&mut self, epoch: u64) -> Outcome<&Committees> {
        let Some(decision) = self.decision_root(epoch) else {
            return Err(Invalid("the committees aren't known"));
        };
        let is_set = self.s.has(Fork::Izar);
        let place = match self.shared.find_committees(epoch, &decision, is_set) {
            Some(place) => place,
            None => {
                let committees = self.shuffle_committees(epoch, decision)?;
                self.shared.keep_committees(committees)
            }
        };
        match self.shared.committees.get(place) {
            Some(committees) => Ok(committees),
            None => Err(Invalid("the committees aren't known")),
        }
    }

    /// A validator's effective balance, from `weights` if it's there. Picking many validators
    /// looks at a million of them in no order.
    fn effective_balance_of(&self, index: u64, weights: &[Weight]) -> Outcome<u64> {
        if let Some(weight) = weights.get(index as usize) {
            return multiply(weight.increments(), self.s.effective_balance_increment);
        }
        Ok(self.validator(index)?.effective_balance)
    }

    /// Picks validators at random, those with more balance more often.
    ///
    /// The specifications have no limit on how often it tries, so they don't end if all
    /// candidates have an effective balance of zero. `TRIES` for each place are so many
    /// that they only run out in such a state. With a single increment of balance, the
    /// chance of that is less than one in e^500.
    pub(crate) fn select(
        &self,
        candidates: &[u64],
        seed: &Root,
        size: u64,
        shuffles: bool,
        weights: &[Weight],
    ) -> Outcome<Vec<u64>> {
        let total = candidates.len() as u64;
        ensure(total > 0, "there are no active validators")?;
        let rounds = if shuffles {
            self.s.shuffle_round_count
        } else {
            0
        };
        let order = Shuffle::new(*seed, total, rounds);
        let mut randomness = Randomness::new(*seed);
        let is_fine = self.s.has(Fork::Electra);
        let mut selected = Vec::new();
        let most = multiply(size, TRIES)?;
        let mut i = 0;
        let mut places = [0; 8];
        while i < most {
            if selected.len() as u64 >= size {
                return Ok(selected);
            }
            let lane = (i % 8) as usize;
            if lane == 0 {
                places = order.eight_from(i);
            }
            let candidate = *at(candidates, places[lane] as usize)?;
            let balance = self.effective_balance_of(candidate, weights)?;
            let is_selected = if is_fine {
                let most = largest_balance(&self.s);
                multiply(balance, 0xffff)? >= multiply(most, randomness.pair(i))?
            } else {
                let most = self.s.max_effective_balance;
                multiply(balance, 0xff)? >= multiply(most, randomness.byte(i))?
            };
            if is_selected {
                selected.push(candidate);
            }
            i += 1;
        }
        ensure(
            selected.len() as u64 >= size,
            "the active validators have too little balance",
        )?;
        Ok(selected)
    }

    /// The same for one place.
    fn select_one(&self, candidates: &[u64], seed: &Root, weights: &[Weight]) -> Outcome<u64> {
        Ok(*at(&self.select(candidates, seed, 1, true, weights)?, 0)?)
    }

    pub(crate) fn find_proposer(&self) -> Outcome<u64> {
        self.proposer_at(self.state.slot)
    }

    /// The proposer of a slot in the current epoch, or from Fulu on also in the
    /// next one.
    pub fn proposer_at(&self, slot: u64) -> Outcome<u64> {
        let epoch = self.current_epoch();
        if self.s.has(Fork::Fulu) {
            let start = self.start_of(epoch)?;
            let length = self.state.proposer_lookahead.len() as u64;
            ensure(
                slot >= start && slot - start < length,
                "the proposers aren't known",
            )?;
            let place = slot.saturating_sub(start) as usize;
            return Ok(*at(&self.state.proposer_lookahead, place)?);
        }
        ensure(
            self.epoch_of(slot) == epoch,
            "the proposers aren't known yet",
        )?;
        let seed = self.seed(epoch, DOMAIN_BEACON_PROPOSER)?;
        let seed = self.slot_seed(&seed, slot);
        self.select_one(&self.active_indices(epoch), &seed, &[])
    }

    /// The proposers of an epoch whose randomness is fixed.
    pub(crate) fn find_proposers(&self, epoch: u64) -> Outcome<Vec<u64>> {
        let candidates = if self.s.has(Fork::Gloas) {
            self.candidates(epoch)
        } else {
            self.active_indices(epoch)
        };
        self.find_proposers_in(epoch, &candidates, &[], 0, self.s.slots_per_epoch)
    }

    /// The same for the epoch's slots from `first` up to before `end`.
    pub(crate) fn find_proposers_in(
        &self,
        epoch: u64,
        candidates: &[u64],
        weights: &[Weight],
        first: u64,
        end: u64,
    ) -> Outcome<Vec<u64>> {
        let seed = self.seed(epoch, DOMAIN_BEACON_PROPOSER)?;
        let start = self.start_of(epoch)?;
        let mut proposers = Vec::new();
        let mut i = first;
        while i < end {
            let seed = self.slot_seed(&seed, add(start, i)?);
            proposers.push(self.select_one(candidates, &seed, weights)?);
            i += 1;
        }
        Ok(proposers)
    }

    /// The payload timeliness committees of an epoch's slots (EIP-7732), which
    /// are parts of their attesters.
    pub(crate) fn find_ptcs(&self, epoch: u64) -> Outcome<Vec<Ptc>> {
        let committees = self.shuffle_committees(epoch, [0; 32])?;
        let weights = self.weigh().unwrap_or_default();
        self.find_ptcs_in(epoch, &committees, &weights, 0, self.s.slots_per_epoch)
    }

    /// The committees of the epoch that is decided when the current one ends. They only depend
    /// on its last block's randomness and on who is active then, and whoever becomes active or
    /// leaves from now on does so later. So they can be found while `close_epoch` runs, with the
    /// state from before it. `None` from Izar on, where the end of the epoch has a say in them.
    pub fn next_committees(&self) -> Outcome<Option<Committees>> {
        if self.s.has(Fork::Izar) {
            return Ok(None);
        }
        // `keep_next_committees` knows which block decided them.
        Ok(Some(self.shuffle_committees(self.epoch_to_fix(), [0; 32])?))
    }

    /// Takes what `next_committees` found, between `close_epoch` and `open_epoch`.
    pub fn keep_next_committees(&mut self, mut committees: Committees) {
        if let Some(decision) = self.last_block
            && self
                .shared
                .find_committees(committees.epoch, &decision, committees.is_set)
                .is_none()
        {
            committees.decision = decision;
            self.shared.keep_committees(committees);
        }
    }

    /// The payload timeliness committees of that epoch. Its other committees are kept, since
    /// its attestations will need them.
    pub(crate) fn find_new_ptcs(&mut self, epoch: u64) -> Outcome<Vec<Ptc>> {
        let Some(decision) = self.last_block else {
            return self.find_ptcs(epoch);
        };
        if let Some(ptcs) = self.take_ptcs() {
            return Ok(ptcs);
        }
        let slots = self.s.slots_per_epoch;
        let is_set = self.s.has(Fork::Izar);
        let place = match self.shared.find_committees(epoch, &decision, is_set) {
            Some(place) => place,
            None => {
                let committees = self.shuffle_committees(epoch, decision)?;
                self.shared.keep_committees(committees)
            }
        };
        let Some(committees) = self.shared.committees.get(place) else {
            return Err(Invalid("the committees aren't known"));
        };
        let weights = self.weigh();
        let ptcs = match &weights {
            Some(weights) => self.find_ptcs_in(epoch, committees, weights, 0, slots)?,
            None => self.find_ptcs_in(epoch, committees, &[], 0, slots)?,
        };
        if let Some(weights) = weights {
            self.keep_next_weights(decision, weights);
        }
        Ok(ptcs)
    }

    /// Those of the epoch's slots from `first` up to before `end`.
    pub(crate) fn find_ptcs_in(
        &self,
        epoch: u64,
        committees: &Committees,
        weights: &[Weight],
        first: u64,
        end: u64,
    ) -> Outcome<Vec<Ptc>> {
        let seed = self.seed(epoch, DOMAIN_PTC_ATTESTER)?;
        let start = self.start_of(epoch)?;
        let size = self.s.ptc_seats();
        let mut ptcs = Vec::new();
        let mut i = first;
        while i < end {
            let slot = add(start, i)?;
            let mut candidates = Vec::new();
            let mut index = 0;
            while index < committees.per_slot {
                committees.add_members(&self.s, slot, index, &mut candidates);
                index += 1;
            }
            let seed = self.slot_seed(&seed, slot);
            let members = self.select(&candidates, &seed, size, false, weights)?;
            ptcs.push(Ptc::new(members));
            i += 1;
        }
        Ok(ptcs)
    }
}
