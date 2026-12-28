// Who attests in an epoch, from Izar on (EIP-8558): the core and the orbit. The core has the
// validators with the most balance. They stay in it, and only their votes make epochs final.
// The orbit is drawn anew for each epoch from everyone else.

use crate::constants::DOMAIN_ORBIT;
use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, at, ensure, multiply, remainder};
use crate::step::Step;
use crate::validators::is_active;
use hashes::{low_word, sha256_blocks};
use types::{AttestingSet, FAR_FUTURE, Fork, Memo, Root, Seq, Validator};

/// Where a validator stands among those who could be in the core, the best first: how much
/// its balance lacks to the largest one, a lot that is drawn anew for each epoch, and its
/// index.
type Rank = (u64, u64, u64);

/// Whether a sorted list has a value.
pub(crate) fn has(sorted: &[u64], value: u64) -> bool {
    let mut rest = sorted;
    while !rest.is_empty() {
        let middle = rest.len() / 2;
        let found = rest[middle];
        if found == value {
            return true;
        }
        rest = if found < value {
            &rest[middle + 1..]
        } else {
            &rest[..middle]
        };
    }
    false
}

/// Marks the places of some validators.
fn marked(count: usize, indices: &[u64]) -> Vec<bool> {
    let mut marks = vec![false; count];
    for index in indices {
        if let Some(mark) = marks.get_mut(*index as usize) {
            *mark = true;
        }
    }
    marks
}

fn is_marked(marks: &[bool], index: u64) -> bool {
    marks.get(index as usize) == Some(&true)
}

/// Whether a validator can be in the orbit, or propose.
pub(crate) fn is_candidate(validator: &Validator, epoch: u64) -> bool {
    is_active(validator, epoch) && !validator.slashed()
}

/// The lots that the seed of an epoch gives to validators: the first word of the hash of the
/// seed and the index, as `slot_seed` has it for a slot. They are drawn eight at a time.
pub(crate) fn lots(seed: &Root, indices: &[u64]) -> Vec<u64> {
    // The message takes 40 bytes. With its padding it fills a block.
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(seed);
    block[40] = 0x80;
    block[56..].copy_from_slice(&(40u64 * 8).to_be_bytes());
    let mut blocks = [block; 8];
    let mut lots = Vec::with_capacity(indices.len());
    for some in indices.chunks(8) {
        for (block, index) in blocks.iter_mut().zip(some) {
            block[32..40].copy_from_slice(&index.to_le_bytes());
        }
        for (_, hash) in some.iter().zip(&sha256_blocks(&blocks)) {
            lots.push(low_word(hash));
        }
    }
    lots
}

impl<'a> Step<'a> {
    /// The core and the orbit of the last epoch, this one or the next.
    pub fn attesting_set(&self, epoch: u64) -> Outcome<&AttestingSet> {
        let place = remainder(epoch, self.s.attesting_set_epochs);
        let set = at(&self.state.attesting_sets, place as usize)?;
        ensure(set.epoch == epoch, "an epoch's attesters aren't known")?;
        Ok(set)
    }

    /// Whether a validator attests in an epoch as one of the orbit, from Izar on.
    pub fn is_in_orbit(&self, epoch: u64, index: u64) -> Outcome<bool> {
        Ok(has(&self.attesting_set(epoch)?.orbit, index))
    }

    /// Who attests in an epoch, in order. Before Izar, all active validators do.
    pub fn attesters_in(&self, epoch: u64) -> Outcome<Vec<u64>> {
        if !self.s.has(Fork::Izar) {
            return Ok(self.active_indices(epoch));
        }
        let set = self.attesting_set(epoch)?;
        let mut members = set.core.to_vec();
        members.extend_from_slice(&set.orbit);
        members.sort();
        Ok(members)
    }

    /// The validators that can propose in an epoch, from Gloas on.
    pub(crate) fn candidates(&self, epoch: u64) -> Vec<u64> {
        let mut candidates = Vec::new();
        let mut i = 0u64;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if is_candidate(validator, epoch) {
                    candidates.push(i);
                }
                i = i.saturating_add(1);
            }
        }
        candidates
    }

    /// Those who can enter the core of an epoch and those who are in it, the best first.
    fn ranks(&self, epoch: u64, in_core: &[bool]) -> Outcome<Vec<Rank>> {
        let seed = self.seed(epoch, DOMAIN_ORBIT)?;
        let mut indices = Vec::new();
        let mut balances = Vec::new();
        let mut i = 0u64;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                let can_enter =
                    is_candidate(validator, epoch) && validator.exit_epoch == FAR_FUTURE;
                if can_enter || is_marked(in_core, i) {
                    indices.push(i);
                    balances.push(validator.effective_balance);
                }
                i = i.saturating_add(1);
            }
        }
        let most = self.s.max_effective_balance_izar;
        let mut ranks = Vec::with_capacity(indices.len());
        for ((index, balance), lot) in indices.iter().zip(&balances).zip(&lots(&seed, &indices)) {
            ranks.push((most.saturating_sub(*balance), *lot, *index));
        }
        ranks.sort();
        Ok(ranks)
    }

    /// The core of an epoch, from that of the one before. Those in it stay while they are
    /// active. Only so much balance can enter in an epoch, and who takes the place of another
    /// one counts for more.
    fn next_core(&mut self, epoch: u64) -> Outcome<Vec<u64>> {
        let mut core = Vec::new();
        for index in self.attesting_set(epoch.saturating_sub(1))?.core.iter() {
            if is_active(self.validator(*index)?, epoch) {
                core.push(*index);
            }
        }
        if self.is_leaking() && !core.is_empty() {
            return Ok(core);
        }
        let mut budget = add(self.state.core_entry_balance, self.exit_churn())?;
        let seats = self.s.core_size as usize;
        let count = self.state.validators.len();
        let in_core = marked(count, &core);
        let ranks = self.ranks(epoch, &in_core)?;
        let mut staying = Vec::with_capacity(core.len());
        for rank in &ranks {
            if is_marked(&in_core, rank.2) {
                staying.push(rank.2);
            }
        }
        let mut entered: Vec<u64> = Vec::new();
        let mut is_waiting = false;
        for rank in ranks.iter().take(seats) {
            let index = rank.2;
            if is_marked(&in_core, index) {
                continue;
            }
            let mut cost = self.validator(index)?.effective_balance;
            let is_full = staying.len().saturating_add(entered.len()) >= seats;
            if is_full {
                let Some(last) = staying.last() else {
                    return Err(Invalid("the core has too many validators"));
                };
                let displaced = self.validator(*last)?.effective_balance;
                cost = add(cost, multiply(displaced, 2)?)?;
            }
            if cost > budget {
                is_waiting = true;
                break;
            }
            if is_full {
                staying.pop();
            }
            entered.push(index);
            budget = budget.saturating_sub(cost);
        }
        // What is left is only kept while someone waits for it.
        self.state.core_entry_balance = if is_waiting { budget } else { 0 };
        staying.extend_from_slice(&entered);
        let chosen = marked(count, &staying);
        let mut core = Vec::with_capacity(staying.len());
        for rank in &ranks {
            if is_marked(&chosen, rank.2) {
                core.push(rank.2);
            }
        }
        Ok(core)
    }

    /// Draws the orbit that goes with a core.
    pub(crate) fn with_orbit(&self, epoch: u64, core: Vec<u64>) -> Outcome<AttestingSet> {
        let in_core = marked(self.state.validators.len(), &core);
        let mut candidates = self.candidates(epoch);
        candidates.retain(|index| !is_marked(&in_core, *index));
        let total = candidates.len() as u64;
        let mut orbit = Vec::new();
        if total > 0 {
            let seed = self.seed(epoch, DOMAIN_ORBIT)?;
            // One place takes a hash for each round, and the whole list only one for 256 places.
            let order = self.shuffled(&candidates, &seed)?;
            for index in order.iter().take(self.s.orbit_size as usize) {
                orbit.push(*index as u64);
            }
        }
        orbit.sort();
        Ok(AttestingSet {
            epoch,
            core: Seq::new(core),
            orbit: Seq::new(orbit),
            orbit_candidate_count: total,
        })
    }

    fn keep_attesting_set(&mut self, set: AttestingSet) -> Outcome {
        let place = remainder(set.epoch, self.s.attesting_set_epochs);
        let mut sets = self.state.attesting_sets.to_vec();
        match sets.get_mut(place as usize) {
            Some(kept) => *kept = set,
            None => return Err(Invalid::SHORT),
        }
        self.state.attesting_sets = Memo::new(Seq::new(sets));
        Ok(())
    }

    /// Fixes who attests in the epoch after the next one.
    pub fn process_attesting_set_update(&mut self) -> Outcome {
        let epoch = self.epoch_to_fix();
        let core = self.next_core(epoch)?;
        let set = self.with_orbit(epoch, core)?;
        self.keep_attesting_set(set)
    }

    /// The first sets, for when Izar starts. Nobody attests in the epoch before any more.
    pub(crate) fn start_attesting_sets(&mut self) -> Outcome {
        let epoch = self.current_epoch();
        if epoch > 0 {
            self.keep_attesting_set(AttestingSet {
                epoch: epoch - 1,
                core: Seq::new(Vec::new()),
                orbit: Seq::new(Vec::new()),
                orbit_candidate_count: 0,
            })?;
        }
        let mut core = Vec::new();
        for rank in self
            .ranks(epoch, &[])?
            .iter()
            .take(self.s.core_size as usize)
        {
            core.push(rank.2);
        }
        let next = self.with_orbit(add(epoch, 1)?, core.clone())?;
        let current = self.with_orbit(epoch, core)?;
        self.keep_attesting_set(current)?;
        self.keep_attesting_set(next)
    }

    /// The balance of some validators, which counts as one increment at least.
    pub(crate) fn balance_of_indices(&self, indices: &[u64]) -> Outcome<u64> {
        let mut balance: u64 = 0;
        for index in indices {
            let place = self.place(*index)?;
            balance = balance.saturating_add(self.state.validators.at(place)?.effective_balance);
        }
        Ok(self.at_least_one_increment(balance))
    }
}
