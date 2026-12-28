// Votes, from attestations.

use crate::store::{Message, Store};
use crate::tree::pending;
use std::mem::take;
use transition::{Invalid, Outcome, Step, ensure, is_slashable_data, with_attesters};
use types::{
    Attestation, AttestationData, AttesterSlashing, BeaconBlock, Fork, IndexedAttestation, Ssz,
};

/// If more than one in so many votes has moved since all were counted, they are counted again when
/// someone asks, in one pass, instead of moved one by one. That is so while a node catches up.
const FEW: usize = 8;

/// With so many votes, it makes no difference.
const ALWAYS_FEW: usize = 4096;

impl Store {
    /// Whether a vote can count now. Those from blocks can be older.
    fn check_vote(&self, data: &AttestationData, is_from_block: bool) -> Outcome<usize> {
        let target = &data.target;
        let current = self.current_epoch();
        ensure(
            is_from_block || target.epoch == current || target.epoch == current.saturating_sub(1),
            "an attestation is for another epoch",
        )?;
        ensure(
            target.epoch >= self.s.start_of(Fork::Izar) || !self.counts_core(),
            "an attestation is from before Izar",
        )?;
        ensure(
            target.epoch == self.epoch_of(data.slot),
            "an attestation's slot isn't in its epoch",
        )?;
        ensure(
            self.find(&target.root).is_some(),
            "an attestation's target isn't known",
        )?;
        let Some(place) = self.find(&data.beacon_block_root) else {
            return Err(Invalid("an attestation's block isn't known"));
        };
        let entry = self.entry(place)?;
        let slot = entry.slot;
        ensure(slot <= data.slot, "an attestation is older than its block")?;
        if self.s.fork_at(target.epoch) >= Fork::Gloas {
            ensure(
                data.index == 0 || data.index == 1 && slot < data.slot,
                "an attestation can't know the payload",
            )?;
            ensure(
                data.index == 0 || !entry.has_late_payload() || self.has_payload(place),
                "an attestation's payload isn't known",
            )?;
        }
        ensure(
            self.has_checkpoint(place, target),
            "an attestation's target isn't in its block's chain",
        )?;
        ensure(
            self.current_slot() > data.slot,
            "an attestation can't count before the next slot",
        )?;
        Ok(place)
    }

    /// Counts the votes of an attestation, from a block or from the network.
    pub fn on_attestation(&mut self, attestation: &Attestation, is_from_block: bool) -> Outcome {
        let data = &attestation.data;
        let place = self.check_vote(data, is_from_block)?;
        let attesters = self.at_checkpoint(&data.target, |step| {
            let attesters = step.index_attestation(attestation)?;
            step.check_indexed_attestation(&attesters)?;
            step.settle()?;
            Ok(attesters.attesting_indices)
        })??;
        self.count_votes(data, place, &attesters);
        Ok(())
    }

    /// The same for an attestation from the network whose signature was checked before, which
    /// takes far longer than all the rest.
    pub fn on_checked_attestation(&mut self, attestation: &Attestation) -> Outcome {
        let data = &attestation.data;
        let place = self.check_vote(data, false)?;
        let attesters = self.index_checked(attestation, place)?;
        self.count_votes(data, place, &attesters.attesting_indices);
        Ok(())
    }

    /// The same for the vote of one validator, who was found in the committee that it names
    /// when the signature was checked.
    pub fn on_checked_vote(&mut self, data: &AttestationData, attester: u64) -> Outcome {
        let place = self.check_vote(data, false)?;
        self.count_votes(data, place, &[attester]);
        Ok(())
    }

    /// Who voted for the block at a place. The state at the vote's checkpoint has the committees.
    /// If that isn't there, making it can be as much work as an epoch's end, and the state after
    /// the block has the same ones: they are fixed an epoch before, by the chain of both.
    fn index_checked(
        &mut self,
        attestation: &Attestation,
        place: usize,
    ) -> Outcome<IndexedAttestation> {
        let target = &attestation.data.target;
        let fork = self.s.fork_at(target.epoch);
        if !self.has_state_of(target) && self.entry(place)?.fork == fork {
            let found = self.at_block(place, |step| {
                if step.knows_committees(target.epoch) {
                    Some(step.index_attestation(attestation))
                } else {
                    None
                }
            })?;
            if let Some(attesters) = found {
                return attesters;
            }
        }
        self.at_checkpoint(target, |step| step.index_attestation(attestation))?
    }

    /// Counts the votes in a block that was just added, and stops counting those that it
    /// slashes. Applying the block has checked the signatures, with the committees of its
    /// own chain, so these are used here as well. If asked, gives all of the votes with
    /// their validators, as a slasher takes them.
    pub fn take_votes(&mut self, block: &BeaconBlock, gives: bool) -> Vec<IndexedAttestation> {
        let mut given = Vec::new();
        let s = self.s.at(self.s.fork_at(self.epoch_of(block.slot)));
        let root = block.root(&s);
        let Some(place) = self.find(&root) else {
            return given;
        };
        // Applying the block has found them.
        let mut voters = match self.voters.take() {
            Some((of, voters)) if of == root => voters,
            _ => Vec::new(),
        };
        for slashing in block.body.attester_slashings.iter() {
            self.stop_counting(slashing);
        }
        for (i, attestation) in block.body.attestations.iter().enumerate() {
            let data = &attestation.data;
            // Votes that this store can't count matter only to a slasher.
            let voted = self.check_vote(data, true);
            if voted.is_err() && !gives {
                continue;
            }
            let attesters = match voters.get_mut(i) {
                Some(attesters) => Ok(Ok(take(attesters))),
                None => self.at_block(place, |step| step.attesters(attestation)),
            };
            if let Ok(Ok(attesters)) = attesters {
                if let Ok(voted) = voted {
                    self.count_votes(data, voted, &attesters);
                }
                if gives {
                    given.push(with_attesters(attestation, attesters));
                }
            }
        }
        given
    }

    pub(crate) fn count_votes(&mut self, data: &AttestationData, place: usize, attesters: &[u64]) {
        let is_gloas = self.s.fork_at(data.target.epoch) >= Fork::Gloas;
        if self.moved > (self.messages.len() / FEW).max(ALWAYS_FEW) {
            self.tally = None;
        }
        let new = Message::new(data.slot, Some(place), data.index == 1);
        for attester in attesters {
            let validator = *attester as usize;
            if self.messages.len() <= validator {
                self.messages.resize(validator.saturating_add(1), None);
            }
            if self.is_equivocating(validator) {
                continue;
            }
            let last = self.last_message(validator);
            let is_newer = match last {
                None => true,
                Some(old) if is_gloas => data.slot > old.slot,
                Some(old) => data.target.epoch > self.epoch_of(old.slot),
            };
            if is_newer && let Some(message) = self.messages.get_mut(validator) {
                *message = Some(new);
                self.moved = self.moved.saturating_add(1);
                self.move_vote(validator, last, new);
            }
        }
    }

    /// Stops counting validators who signed what excludes each other.
    pub fn on_attester_slashing(&mut self, slashing: &AttesterSlashing) -> Outcome {
        let first = &slashing.attestation_1;
        let second = &slashing.attestation_2;
        ensure(
            is_slashable_data(&first.data, &second.data),
            "two attestations don't exclude each other",
        )?;
        let Some(justified) = self.find(&self.justified.root) else {
            return Err(Invalid("the justified block isn't known"));
        };
        let look = |step: &mut Step| {
            step.check_indexed_attestation(first)?;
            step.check_indexed_attestation(second)?;
            step.settle()
        };
        if self.counts_core() {
            // The state after the block can be from before Izar, without the new keys.
            let checkpoint = self.counted(&self.justified);
            self.at_checkpoint(&checkpoint, look)??;
        } else {
            self.at_block(justified, look)??;
        }
        self.stop_counting(slashing);
        Ok(())
    }

    /// Notes who signed both attestations.
    fn stop_counting(&mut self, slashing: &AttesterSlashing) {
        let first = &slashing.attestation_1;
        let second = &slashing.attestation_2;
        // Both lists are in order.
        let ones = &first.attesting_indices[..];
        let others = &second.attesting_indices[..];
        let mut i = 0;
        let mut k = 0;
        while i < ones.len() && k < others.len() {
            if ones[i] < others[k] {
                i += 1;
            } else if ones[i] > others[k] {
                k += 1;
            } else {
                let validator = ones[i] as usize;
                if self.equivocating.len() <= validator {
                    self.equivocating.resize(validator.saturating_add(1), false);
                }
                if let Some(is_equivocating) = self.equivocating.get_mut(validator)
                    && !*is_equivocating
                {
                    *is_equivocating = true;
                    self.tally = None;
                }
                i += 1;
                k += 1;
            }
        }
    }

    /// The block that decided the duties of an epoch, in a block's chain.
    pub fn dependent_block(&self, place: usize, epoch: u64) -> Option<usize> {
        let first = epoch.saturating_sub(self.s.min_seed_lookahead);
        let slot = first.checked_mul(self.s.slots_per_epoch)?.saturating_sub(1);
        Some(self.ancestor(pending(place), slot)?.place)
    }
}
