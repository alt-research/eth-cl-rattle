// The sync committee, whose signatures light clients follow.

use crate::constants::{
    DOMAIN_SYNC_COMMITTEE, PROPOSER_WEIGHT, SYNC_REWARD_WEIGHT, WEIGHT_DENOMINATOR,
};
use crate::math::{Outcome, divide, multiply};
use crate::signing;
use crate::step::Step;
use types::{Fork, Seq, SyncAggregate, SyncCommittee};

impl<'a> Step<'a> {
    /// Who is in the committee that starts after the next one.
    pub(crate) fn next_sync_members(&self) -> Outcome<Vec<u64>> {
        let epoch = self.current_epoch().saturating_add(1);
        let seed = self.seed(epoch, DOMAIN_SYNC_COMMITTEE)?;
        let mut candidates = self.active_indices(epoch);
        // From Electra on, a validator with little balance is seldom taken, so there are ten
        // thousands of tries. One place of the shuffled list takes as many hashes as there are
        // rounds, and all places together take less than those.
        let is_fine = self.s.has(Fork::Electra);
        if is_fine {
            let shuffled = self.shuffled(&candidates, &seed)?;
            candidates.clear();
            for index in &shuffled {
                candidates.push(*index as u64);
            }
        }
        let size = self.s.sync_committee_size;
        self.select(&candidates, &seed, size, !is_fine, &[])
    }

    /// The committee that starts after the next one.
    pub fn next_sync_committee(&mut self) -> Outcome<SyncCommittee> {
        let members = self.next_sync_members()?;
        let pubkeys = self.pubkeys(&members)?;
        let aggregate_pubkey = self.shared.aggregate_key(&pubkeys)?;
        Ok(SyncCommittee {
            pubkeys: Seq::new(pubkeys),
            aggregate_pubkey,
        })
    }

    /// The committee that signs for the block of a slot, which is the one of
    /// the slot after it.
    pub fn sync_committee_of(&self, slot: u64) -> &SyncCommittee {
        let length = self.s.epochs_per_sync_committee_period;
        let period = divide(self.epoch_of(slot.saturating_add(1)), length);
        if period == divide(self.current_epoch(), length) {
            &self.state.current_sync_committee
        } else {
            &self.state.next_sync_committee
        }
    }

    /// What each member of the committee gets for its signature, and the proposer for
    /// including it. A share of the rewards of the slot is for the committee.
    pub(crate) fn sync_rewards(&mut self) -> Outcome<(u64, u64)> {
        let increments = divide(self.active().balance, self.s.effective_balance_increment);
        let rewards = multiply(self.base_reward_per_increment()?, increments)?;
        let of_epoch = multiply(rewards, SYNC_REWARD_WEIGHT)? / WEIGHT_DENOMINATOR;
        let of_slot = divide(of_epoch, self.s.slots_per_epoch);
        let reward = divide(of_slot, self.s.sync_committee_size);
        let proposer_reward =
            multiply(reward, PROPOSER_WEIGHT)? / (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT);
        Ok((reward, proposer_reward))
    }

    pub fn process_sync_aggregate(&mut self, aggregate: &SyncAggregate) -> Outcome {
        let committee = self.state.current_sync_committee.pubkeys.to_vec();
        let bits = &aggregate.sync_committee_bits;
        let mut participants = Vec::new();
        let mut i = 0;
        while i < committee.len() {
            if bits.get(i) {
                participants.push(committee[i]);
            }
            i += 1;
        }
        let previous_slot = self.state.slot.saturating_sub(1);
        let root = self.block_root_at(previous_slot)?;
        let domain = self.domain(DOMAIN_SYNC_COMMITTEE, self.epoch_of(previous_slot));
        let message = signing::signing_root(&self.s, &root, &domain);
        self.expect_signature_of_any(&participants, &message, &aggregate.sync_committee_signature)?;

        let (reward, proposer_reward) = self.sync_rewards()?;
        let places = self.shared.places(&self.state.validators, &committee)?;
        let proposer = self.proposer()? as usize;
        i = 0;
        while i < places.len() {
            if bits.get(i) {
                self.increase_balance(places[i], reward)?;
                self.increase_balance(proposer, proposer_reward)?;
            } else {
                self.decrease_balance(places[i], reward)?;
            }
            i += 1;
        }
        Ok(())
    }
}
