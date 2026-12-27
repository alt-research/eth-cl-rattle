// What validators got for blocks and attestations, for those who ask the API. The rules are
// those that the transition pays them by.
//
// It all comes from states, and only those that aren't final are at hand.

use crate::api::Api;
use beacon_api::{
    AttestationReward, AttestationRewards, BlockPlace, BlockRewards, IdealReward, Refusal,
};
use transition::{Deltas, Outcome, Step};
use types::{Fork, SignedBeaconBlock, Ssz};

fn no_state() -> Refusal {
    Refusal::Unknown("the state for these rewards isn't kept any more".to_string())
}

fn failed<T>(outcome: Outcome<T>) -> Result<T, Refusal> {
    outcome.map_err(|invalid| Refusal::Failed(invalid.0.to_string()))
}

/// A gain without the loss. Both are far smaller than what fits.
fn difference(gain: u64, loss: u64) -> i64 {
    let signed = |amount: u64| i64::try_from(amount).unwrap_or(i64::MAX);
    signed(gain).saturating_sub(signed(loss))
}

fn delta(part: Option<&Deltas>, index: usize) -> i64 {
    let Some(part) = part else {
        return 0;
    };
    let gain = part.rewards.get(index).copied().unwrap_or(0);
    let loss = part.penalties.get(index).copied().unwrap_or(0);
    difference(gain, loss)
}

/// What one validator gets. Who had no duty gets nothing.
fn reward_of(rewards: &transition::AttestationRewards, index: usize) -> AttestationReward {
    // Only Phase 0 has five parts, and pays for an early inclusion.
    let (inclusion, inactivity) = match rewards.parts.len() {
        5 => (rewards.parts.get(3), rewards.parts.get(4)),
        _ => (None, rewards.parts.get(3)),
    };
    AttestationReward {
        validator_index: index as u64,
        source: delta(rewards.parts.first(), index),
        target: delta(rewards.parts.get(1), index),
        head: delta(rewards.parts.get(2), index),
        inclusion_delay: inclusion.map(|part| part.rewards.get(index).copied().unwrap_or(0)),
        inactivity: delta(inactivity, index),
    }
}

impl Api<'_, '_> {
    /// A block that isn't final, or is the last final one, and its place in the fork choice.
    fn block_with_state(&self, block: &BlockPlace) -> Result<(usize, SignedBeaconBlock), Refusal> {
        let s = self.node.spec_at(block.slot);
        if !s.has(Fork::Altair) {
            // A proposer gets them at the end of the epoch, and there is no sync committee.
            let reason = "blocks before altair have no rewards of their own";
            return Err(Refusal::Bad(reason.to_string()));
        }
        let place = self.node.store.find(&block.root).ok_or_else(no_state)?;
        let ssz = match self.node.database.block(&block.root) {
            Ok(Some(ssz)) => ssz,
            // The genesis is only in memory, and has no rewards.
            Ok(None) => return Err(no_state()),
            Err(reason) => return Err(Refusal::Failed(reason)),
        };
        let signed = SignedBeaconBlock::read(&s, &ssz)
            .map_err(|_| Refusal::Failed("the stored block can't be read".to_string()))?;
        Ok((place, signed))
    }

    pub fn rewards_of_block(&mut self, block: &BlockPlace) -> Result<BlockRewards, Refusal> {
        let (place, signed) = self.block_with_state(block)?;
        let store = &mut self.node.store;
        let parent = store
            .entries
            .get(place)
            .and_then(|entry| store.entries.get(entry.parent?))
            .ok_or_else(no_state)?;
        let s = self.node.settings.spec.at(parent.fork);
        let mut state = parent.state().ok_or_else(no_state)?.clone();
        let mut step = Step::new(&s, &mut state, &mut store.shared);
        failed(step.process_slots(block.slot))?;
        let rewards = failed(step.block_rewards(&signed.message))?;
        Ok(BlockRewards {
            proposer_index: signed.message.proposer_index,
            total: failed(rewards.total())?,
            attestations: rewards.attestations,
            sync_aggregate: rewards.sync_aggregate,
            proposer_slashings: rewards.proposer_slashings,
            attester_slashings: rewards.attester_slashings,
        })
    }

    /// A validator can be in the committee more than once, and gets all of it.
    pub fn rewards_of_sync_committee(
        &mut self,
        block: &BlockPlace,
    ) -> Result<Vec<(u64, i64)>, Refusal> {
        let (place, signed) = self.block_with_state(block)?;
        let aggregate = &signed.message.body.sync_aggregate;
        let store = &mut self.node.store;
        let each = store.at_block(place, |step| step.sync_committee_rewards(aggregate));
        let mut each = failed(failed(each)?)?;
        each.sort_unstable();
        let mut found: Vec<(u64, i64)> = Vec::with_capacity(each.len());
        for (index, amount, has_signed) in each {
            let reward = if has_signed {
                difference(amount, 0)
            } else {
                difference(0, amount)
            };
            match found.last_mut() {
                Some((last, sum)) if *last == index => *sum = sum.saturating_add(reward),
                _ => found.push((index, reward)),
            }
        }
        Ok(found)
    }

    /// Attestations can be included until the end of the next epoch, so its last state says
    /// what they bring.
    pub fn rewards_of_epoch(
        &mut self,
        epoch: u64,
        validators: Option<&[u64]>,
    ) -> Result<AttestationRewards, Refusal> {
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        let slot = epoch
            .checked_add(2)
            .and_then(|end| end.checked_mul(per_epoch)?.checked_sub(1))
            .ok_or_else(|| Refusal::Bad("there is no such epoch".to_string()))?;
        if slot > self.node.store.current_slot() {
            let reason = "the rewards of this epoch aren't fixed yet";
            return Err(Refusal::Unknown(reason.to_string()));
        }
        let block = self.last_until(slot).ok_or_else(no_state)?;
        let store = &mut self.node.store;
        let place = store.find(&block).ok_or_else(no_state)?;
        let is_optimistic = store.is_optimistic(place);
        let entry = store.entries.get(place).ok_or_else(no_state)?;
        let s = self.node.settings.spec.at(entry.fork);
        // The rules change what the state says of finality, so they get their own.
        let mut state = entry.state().ok_or_else(no_state)?.clone();
        let mut step = Step::new(&s, &mut state, &mut store.shared);
        if step.state.slot < slot {
            failed(step.process_slots(slot))?;
        }
        let rewards = failed(step.attestation_rewards())?;
        let mut ideal = Vec::with_capacity(rewards.ideal.len());
        for reward in &rewards.ideal {
            ideal.push(IdealReward {
                effective_balance: reward.effective_balance,
                head: reward.head,
                target: reward.target,
                source: reward.source,
                inclusion_delay: reward.inclusion,
            });
        }
        let count = rewards.is_eligible.len();
        let mut each = Vec::with_capacity(validators.map_or(count, |some| some.len()));
        match validators {
            Some(validators) => {
                for index in validators {
                    let index = usize::try_from(*index).unwrap_or(usize::MAX);
                    if index < count {
                        each.push(reward_of(&rewards, index));
                    }
                }
            }
            None => {
                for index in 0..count {
                    if rewards.is_eligible.get(index) == Some(&true) {
                        each.push(reward_of(&rewards, index));
                    }
                }
            }
        }
        Ok(AttestationRewards {
            is_optimistic,
            is_finalized: slot <= self.final_slot(),
            ideal,
            each,
        })
    }
}
