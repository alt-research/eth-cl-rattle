// The answers for block explorers, and what anyone can hand in for a block.

use crate::api::Api;
use crate::clock::milliseconds;
use crate::network::Order;
use beacon_api::{
    AttestationRewards, BlockPlace, BlockRewards, ChoiceNode, Committee, Exploring, ForkChoice,
    Leaf, LightUpdate, Operation, PayloadState, Refusal, StatePlace, Validity,
};
use fork_choice::{PayloadStatus, Verdict as PayloadVerdict};
use gossip::{Gate, Topic, Verdict};
use transition::math::divide;
use transition::signing::fork_digest;
use transition::{Outcome, Step, versioned_hash};
use types::light::{LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::network::DataColumnSidecar;
use types::{
    Attestation, AttesterSlashing, Checkpoint, Fork, ProposerSlashing, Root, SignedBeaconBlock,
    SignedBlsToExecutionChange, SignedVoluntaryExit, Ssz, encode,
};

/// For what a state doesn't say, such as something far ahead.
fn known<T>(outcome: Outcome<T>) -> Result<T, Refusal> {
    outcome.map_err(|invalid| Refusal::Bad(invalid.0.to_string()))
}

/// Light clients aren't served here.
fn no_light() -> Refusal {
    Refusal::Unknown("Light client data is not kept here".to_string())
}

fn state_of(status: PayloadStatus) -> PayloadState {
    match status {
        PayloadStatus::Pending => PayloadState::Pending,
        PayloadStatus::Empty => PayloadState::Empty,
        PayloadStatus::Full => PayloadState::Full,
    }
}

fn no_state() -> Refusal {
    Refusal::Unknown("State not found".to_string())
}

/// Whether an operation is new. One that has come before is no fault, but isn't published
/// again.
fn is_new(verdict: Verdict) -> Result<bool, Refusal> {
    match verdict {
        Ok(()) => Ok(true),
        Err(gossip::Refusal::Known(_)) => Ok(false),
        Err(gossip::Refusal::Ignore(reason) | gossip::Refusal::Reject(reason)) => {
            Err(Refusal::Bad(reason.to_string()))
        }
    }
}

/// The items of a pool, without the validators that it finds them by.
fn items<T: Clone>(pool: &[(u64, T)]) -> Vec<T> {
    let mut found = Vec::with_capacity(pool.len());
    for (_, item) in pool {
        found.push(item.clone());
    }
    found
}

/// The validators in the sync committee of an epoch, in its order.
fn validators_of(step: &mut Step, epoch: u64) -> Result<Vec<u64>, Refusal> {
    if !step.s.has(Fork::Altair) {
        let reason = "there is no sync committee before altair";
        return Err(Refusal::Bad(reason.to_string()));
    }
    let length = step.s.epochs_per_sync_committee_period;
    let period = divide(epoch, length);
    let now = divide(step.current_epoch(), length);
    let committee = if period == now {
        &step.state.current_sync_committee
    } else if period == now.saturating_add(1) {
        &step.state.next_sync_committee
    } else {
        let reason = "the state doesn't know the sync committee of this epoch";
        return Err(Refusal::Bad(reason.to_string()));
    };
    let pubkeys = committee.pubkeys.to_vec();
    let mut found = Vec::with_capacity(pubkeys.len());
    for pubkey in &pubkeys {
        match step.find(pubkey) {
            Some(place) => found.push(place as u64),
            None => return Err(Refusal::Failed("a member isn't a validator".to_string())),
        }
    }
    Ok(found)
}

impl Api<'_, '_> {
    fn check(&mut self, look: impl FnOnce(&mut Gate) -> Verdict) -> Result<bool, Refusal> {
        is_new(look(&mut Gate::new(
            &mut self.node.store,
            self.seen,
            milliseconds(),
        )))
    }

    fn spread<T: Ssz>(&self, topic: Topic, value: &T) {
        let store = &self.node.store;
        let epoch = store.current_epoch();
        let s = self.node.spec_at(store.current_slot());
        let data = encode(&s, value);
        self.orders.put(Order::Publish { topic, epoch, data });
    }

    fn column(&self, block: &BlockPlace, index: u64) -> Result<Option<DataColumnSidecar>, Refusal> {
        let kept = self.node.database.column(&block.root, index);
        let Some(ssz) = kept.map_err(Refusal::Failed)? else {
            return Ok(None);
        };
        let s = self.node.spec_at(block.slot);
        match DataColumnSidecar::read(&s, &ssz) {
            Ok(column) => Ok(Some(column)),
            Err(_) => Err(Refusal::Failed("a stored column can't be read".to_string())),
        }
    }

    /// The versioned hashes of a block's blobs.
    fn blob_hashes(&self, block: &BlockPlace) -> Result<Vec<Root>, Refusal> {
        let kept = self.node.database.block(&block.root);
        let Some(ssz) = kept.map_err(Refusal::Failed)? else {
            // The genesis isn't in the database, and has none.
            return Ok(Vec::new());
        };
        let s = self.node.spec_at(block.slot);
        let signed = SignedBeaconBlock::read(&s, &ssz)
            .map_err(|_| Refusal::Failed("the stored block can't be read".to_string()))?;
        let body = &signed.message.body;
        let commitments = if s.has(Fork::Gloas) {
            &body
                .signed_execution_payload_bid
                .message
                .blob_kzg_commitments
        } else {
            &body.blob_kzg_commitments
        };
        let mut hashes = Vec::with_capacity(commitments.len());
        for commitment in commitments.iter() {
            hashes.push(versioned_hash(commitment));
        }
        Ok(hashes)
    }
}

impl Exploring for Api<'_, '_> {
    fn attestation_rewards(
        &mut self,
        epoch: u64,
        validators: Option<&[u64]>,
    ) -> Result<AttestationRewards, Refusal> {
        self.rewards_of_epoch(epoch, validators)
    }

    fn block_rewards(&mut self, block: &BlockPlace) -> Result<BlockRewards, Refusal> {
        self.rewards_of_block(block)
    }

    fn sync_rewards(&mut self, block: &BlockPlace) -> Result<Vec<(u64, i64)>, Refusal> {
        self.rewards_of_sync_committee(block)
    }

    fn committees(&mut self, state: &StatePlace, epoch: u64) -> Result<Vec<Committee>, Refusal> {
        let look = |step: &mut Step| {
            let s = step.s.clone();
            let first = known(step.start_of(epoch))?;
            let committees = known(step.committees(epoch))?;
            let mut found = Vec::new();
            for i in 0..s.slots_per_epoch {
                let slot = first.saturating_add(i);
                for index in 0..committees.per_slot {
                    let validators = committees.get(&s, slot, index).to_vec();
                    found.push(Committee {
                        index,
                        slot,
                        validators,
                    });
                }
            }
            Ok(found)
        };
        self.at_state(state, look).ok_or_else(no_state)?
    }

    fn sync_committee(&mut self, state: &StatePlace, epoch: u64) -> Result<Vec<u64>, Refusal> {
        self.at_state(state, |step| validators_of(step, epoch))
            .ok_or_else(no_state)?
    }

    fn payload_committee(&mut self, state: &StatePlace, slot: u64) -> Result<Vec<u64>, Refusal> {
        let look = |step: &mut Step| known(step.ptc(slot)).map(|members| members.to_vec());
        self.at_state(state, look).ok_or_else(no_state)?
    }

    fn columns(
        &self,
        block: &BlockPlace,
        indices: Option<&[u64]>,
    ) -> Result<Vec<DataColumnSidecar>, Refusal> {
        let mut found = Vec::new();
        for index in 0..self.node.settings.spec.number_of_columns {
            if indices.is_none_or(|indices| indices.contains(&index))
                && let Some(column) = self.column(block, index)?
            {
                found.push(column);
            }
        }
        Ok(found)
    }

    /// The first half of a blob's cells has the blob itself. A node that doesn't keep all of
    /// these columns has none.
    fn blobs(&self, block: &BlockPlace, hashes: Option<&[Root]>) -> Result<Vec<Vec<u8>>, Refusal> {
        let all = self.blob_hashes(block)?;
        let mut places = Vec::new();
        let mut place = 0usize;
        for hash in &all {
            if hashes.is_none_or(|hashes| hashes.contains(hash)) {
                places.push(place);
            }
            place = place.saturating_add(1);
        }
        let mut blobs = Vec::with_capacity(places.len());
        for _ in &places {
            blobs.push(Vec::new());
        }
        if places.is_empty() {
            return Ok(blobs);
        }
        for index in 0..self.node.settings.spec.number_of_columns / 2 {
            let missing = || Refusal::Unknown("this node doesn't keep all blobs".to_string());
            let sidecar = self.column(block, index)?.ok_or_else(missing)?;
            for (blob, place) in blobs.iter_mut().zip(&places) {
                let cell = sidecar.column.get(*place).ok_or_else(missing)?;
                blob.extend_from_slice(cell);
            }
        }
        Ok(blobs)
    }

    fn leaves(&mut self) -> Result<Vec<Leaf>, Refusal> {
        let store = &mut self.node.store;
        let leaves = store
            .leaves()
            .map_err(|invalid| Refusal::Failed(invalid.0.to_string()))?;
        let mut found = Vec::with_capacity(leaves.len());
        for leaf in &leaves {
            let Some(place) = store.find(&leaf.root) else {
                continue;
            };
            if let Some(entry) = store.entries.get(place) {
                found.push(Leaf {
                    root: leaf.root,
                    slot: entry.slot,
                    is_optimistic: store.is_optimistic(place),
                    is_full: leaf.status != PayloadStatus::Empty,
                });
            }
        }
        Ok(found)
    }

    fn pooled_votes(
        &mut self,
        slot: Option<u64>,
        committee: Option<u64>,
    ) -> Result<(Fork, Vec<Attestation>), Refusal> {
        let s = self.node.spec_at(self.node.store.current_slot());
        let votes = &self.desk.pools.attestations;
        Ok((s.fork, votes.list(&s, slot, committee)))
    }

    fn pooled_attester_slashings(&self) -> Result<Vec<AttesterSlashing>, Refusal> {
        Ok(self.desk.pools.operations.attester_slashings().to_vec())
    }

    fn pooled_proposer_slashings(&self) -> Result<Vec<ProposerSlashing>, Refusal> {
        Ok(items(self.desk.pools.operations.proposer_slashings()))
    }

    fn pooled_exits(&self) -> Result<Vec<SignedVoluntaryExit>, Refusal> {
        Ok(items(self.desk.pools.operations.exits()))
    }

    fn pooled_credentials_changes(&self) -> Result<Vec<SignedBlsToExecutionChange>, Refusal> {
        Ok(items(self.desk.pools.operations.credentials_changes()))
    }

    /// The checks are those for what comes from the network.
    fn take_operation(&mut self, operation: Operation) -> Result<(), Refusal> {
        match operation {
            Operation::AttesterSlashing(slashing) => {
                if self.check(|gate| gate.attester_slashing(&slashing))? {
                    // What can't count here is still good for others.
                    let _ = self.node.store.on_attester_slashing(&slashing);
                    self.desk.pools.operations.add_attester_slashing(&slashing);
                    self.spread(Topic::AttesterSlashing, &slashing);
                }
            }
            Operation::ProposerSlashing(slashing) => {
                if self.check(|gate| gate.proposer_slashing(&slashing))? {
                    self.desk.pools.operations.add_proposer_slashing(&slashing);
                    self.spread(Topic::ProposerSlashing, &slashing);
                }
            }
            Operation::CredentialsChange(change) => {
                if self.check(|gate| gate.credentials_change(&change))? {
                    self.desk.pools.operations.add_credentials_change(&change);
                    self.spread(Topic::CredentialsChange, &change);
                }
            }
        }
        Ok(())
    }

    fn light_bootstrap(&mut self, block: &Root) -> Result<(Fork, LightClientBootstrap), Refusal> {
        let Some(light) = &self.node.light else {
            return Err(no_light());
        };
        match light.bootstrap(block, &self.node.database) {
            Ok(Some(bootstrap)) => Ok(bootstrap),
            Ok(None) => Err(Refusal::Unknown("LC bootstrap unavailable".to_string())),
            Err(reason) => Err(Refusal::Failed(reason)),
        }
    }

    fn light_updates(&mut self, start: u64, count: u64) -> Result<Vec<LightUpdate>, Refusal> {
        let Some(light) = &self.node.light else {
            return Err(no_light());
        };
        let s = self.node.settings.spec;
        let root = self.node.genesis.validators_root;
        let mut found = Vec::new();
        for (fork, update) in light.updates(start, count) {
            let epoch = divide(update.attested_header.beacon.slot, s.slots_per_epoch);
            found.push(LightUpdate {
                fork,
                digest: fork_digest(s, epoch, root),
                update,
            });
        }
        Ok(found)
    }

    fn light_finality_update(&mut self) -> Result<(Fork, LightClientFinalityUpdate), Refusal> {
        let light = self.node.light.as_ref().ok_or_else(no_light)?;
        let update = light.finality().cloned();
        update.ok_or_else(|| Refusal::Unknown("No finality update available".to_string()))
    }

    fn light_optimistic_update(&mut self) -> Result<(Fork, LightClientOptimisticUpdate), Refusal> {
        let light = self.node.light.as_ref().ok_or_else(no_light)?;
        let update = light.optimistic().cloned();
        update.ok_or_else(|| Refusal::Unknown("No optimistic update available".to_string()))
    }

    fn fork_choice(&mut self) -> Result<ForkChoice, Refusal> {
        let store = &mut self.node.store;
        let weights = store
            .node_weights()
            .map_err(|invalid| Refusal::Failed(invalid.0.to_string()))?;
        let mut nodes = Vec::new();
        for (place, entry) in store.entries.iter().enumerate() {
            let validity = match store.payload_verdict(place) {
                Some(PayloadVerdict::Invalid(_)) => Validity::Invalid,
                _ if store.is_optimistic(place) => Validity::Optimistic,
                _ => Validity::Valid,
            };
            let votes = store.payload_votes(place);
            let (mut voted, mut present, mut available) = (0u64, 0u64, 0u64);
            for (is_present, is_available) in votes.iter().flatten() {
                voted = voted.saturating_add(1);
                present = present.saturating_add(u64::from(*is_present));
                available = available.saturating_add(u64::from(*is_available));
            }
            let parent = entry.parent.and_then(|place| store.entries.get(place));
            let parent_state = parent.map(|parent| {
                if parent.has_late_payload() {
                    state_of(entry.parent_status)
                } else {
                    PayloadState::Full
                }
            });
            let weight_of = |status: PayloadStatus| {
                let weights = weights.get(place);
                weights.and_then(|all| all.get(status.index())).copied()
            };
            let finalized = entry.state().finalized_checkpoint;
            let node = ChoiceNode {
                slot: entry.slot,
                root: entry.root,
                state: PayloadState::Full,
                parent_root: entry.parent_root,
                parent_state,
                justified: Checkpoint {
                    epoch: entry.justified.epoch,
                    root: entry.justified.root,
                },
                finalized: Checkpoint {
                    epoch: finalized.epoch,
                    root: finalized.root,
                },
                weight: weight_of(PayloadStatus::Pending).unwrap_or(0),
                validity,
                execution_block_hash: entry.block_hash,
                block_hash: entry.block_hash,
                payload_votes: 0,
                payload_present: 0,
                payload_available: 0,
            };
            if !entry.has_late_payload() {
                nodes.push(node);
                continue;
            }
            let pending = ChoiceNode {
                state: PayloadState::Pending,
                execution_block_hash: entry.parent_hash,
                payload_votes: voted,
                payload_present: present,
                payload_available: available,
                ..node
            };
            nodes.push(pending);
            let mut statuses = vec![PayloadStatus::Empty];
            if store.has_payload(place) {
                statuses.push(PayloadStatus::Full);
            }
            for status in statuses {
                nodes.push(ChoiceNode {
                    state: state_of(status),
                    parent_root: entry.root,
                    parent_state: Some(PayloadState::Pending),
                    weight: weight_of(status).unwrap_or(0),
                    execution_block_hash: if status == PayloadStatus::Full {
                        entry.block_hash
                    } else {
                        entry.parent_hash
                    },
                    ..pending
                });
            }
        }
        let (justified, finalized) = (store.justified, store.finalized);
        Ok(ForkChoice {
            justified: Checkpoint {
                epoch: justified.epoch,
                root: justified.root,
            },
            finalized: Checkpoint {
                epoch: finalized.epoch,
                root: finalized.root,
            },
            nodes,
        })
    }
}
