// What a block brings its proposer and the sync committee. Applying the block pays it, too,
// but only as a part of the balances.

use crate::edit::Edit;
use crate::math::{Outcome, add, ensure};
use crate::step::Step;
use types::{BeaconBlock, Fork, SyncAggregate};

/// What a proposer gets for each part of its block.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct BlockRewards {
    pub attestations: u64,
    pub sync_aggregate: u64,
    pub proposer_slashings: u64,
    pub attester_slashings: u64,
}

impl BlockRewards {
    pub fn total(&self) -> Outcome<u64> {
        let slashings = add(self.proposer_slashings, self.attester_slashings)?;
        add(add(self.attestations, self.sync_aggregate)?, slashings)
    }
}

impl<'a> Step<'a> {
    /// The rewards for a block that is known to be valid. The state is the one before the
    /// block, in the block's slot, and is of no use afterwards. Before Altair, a proposer
    /// only gets its rewards for attestations at the end of the epoch.
    pub fn block_rewards(&mut self, block: &BeaconBlock) -> Outcome<BlockRewards> {
        ensure(
            self.s.has(Fork::Altair),
            "a block of Phase 0 has no rewards of its own",
        )?;
        ensure(block.slot == self.state.slot, "a block is for another slot")?;
        let checks_signatures = self.s.checks_signatures;
        self.s.checks_signatures = false;
        let rewards = self.add_up_rewards(block);
        self.s.checks_signatures = checks_signatures;
        rewards
    }

    fn add_up_rewards(&mut self, block: &BeaconBlock) -> Outcome<BlockRewards> {
        let body = &block.body;
        let parent_slot = self.state.latest_block_header.slot;
        let mut rewards = BlockRewards::default();
        if self.s.has(Fork::Gloas) {
            // It decides which votes were right about the last payload.
            self.process_parent_execution_payload(block)?;
        }
        for slashing in body.proposer_slashings.iter() {
            let index = slashing.signed_header_1.message.proposer_index;
            let reward = self.reward_for(index)?;
            rewards.proposer_slashings = add(rewards.proposer_slashings, reward)?;
            self.process_proposer_slashing(slashing)?;
        }
        for slashing in body.attester_slashings.iter() {
            for place in self.check_attester_slashing(slashing)? {
                let reward = self.reward_for(place as u64)?;
                rewards.attester_slashings = add(rewards.attester_slashings, reward)?;
                self.slash(place)?;
            }
        }
        // Attestations change no other balance than the proposer's, and only raise that.
        let proposer = self.proposer()?;
        let before = self.balance(proposer)?;
        for attestation in body.attestations.iter() {
            self.process_attestation(attestation, parent_slot)?;
        }
        rewards.attestations = self.balance(proposer)?.saturating_sub(before);
        if self.s.has(Fork::Izar) {
            return Ok(rewards);
        }
        let (_, for_each) = self.sync_rewards()?;
        let count = self.state.current_sync_committee.pubkeys.len();
        for i in 0..count {
            if body.sync_aggregate.sync_committee_bits.get(i) {
                rewards.sync_aggregate = add(rewards.sync_aggregate, for_each)?;
            }
        }
        Ok(rewards)
    }

    /// What the sync committee gets for a block, for each of its places: the validator, the
    /// amount, and whether it signed. Who didn't loses as much as the others get. The state
    /// can be any one from the block's epoch.
    pub fn sync_committee_rewards(
        &mut self,
        aggregate: &SyncAggregate,
    ) -> Outcome<Vec<(u64, u64, bool)>> {
        ensure(
            self.s.has(Fork::Altair) && !self.s.has(Fork::Izar),
            "there is no sync committee in this fork",
        )?;
        let (reward, _) = self.sync_rewards()?;
        let committee = self.state.current_sync_committee.pubkeys.to_vec();
        let places = self.shared.places(&self.state.validators, &committee)?;
        let mut list = Vec::with_capacity(places.len());
        let mut i = 0usize;
        for place in places {
            let has_signed = aggregate.sync_committee_bits.get(i);
            list.push((place as u64, reward, has_signed));
            i = i.saturating_add(1);
        }
        Ok(list)
    }

    fn reward_for(&self, slashed: u64) -> Outcome<u64> {
        Ok(self.whistleblower_reward(self.validator(slashed)?.effective_balance))
    }

    fn balance(&self, index: u64) -> Outcome<u64> {
        Ok(*self.state.balances.at(self.place(index)?)?)
    }
}
