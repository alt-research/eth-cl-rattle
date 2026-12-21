// The answers to validators, and what is done with the things that they sign.

use crate::api::Api;
use crate::clock::milliseconds;
use crate::desk::Own;
use crate::network::Order;
use crate::node::NO_ROOT;
use beacon_api::{
    BlockDuty, CommitteeWish, Duties, Handed, NewBlock, Refusal, SignedContents, SyncDuty,
    SyncWish, Validating, VoteDuty,
};
use engine::BlobsBundle;
use follow::{Block, Place};
use gossip::{Gate, Topic, Verdict};
use keystore::{
    attester_duties, dependent_root, proposer_dependent_root, proposer_duties, sync_duties,
};
use produce::{column_sidecars, is_bundle_proved};
use transition::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use transition::math::remainder;
use transition::{Outcome, Step};
use types::network::SyncCommitteeContribution;
use types::{
    Address, Attestation, AttestationData, Checkpoint, Fork, Root, Signature, Ssz, encode,
};

fn failed(reason: &str) -> Refusal {
    Refusal::Failed(reason.to_string())
}

fn bad(reason: &str) -> Refusal {
    Refusal::Bad(reason.to_string())
}

/// For what the state can't answer.
fn known<T>(outcome: Outcome<T>) -> Verdict<T> {
    outcome.map_err(|invalid| gossip::Refusal::Ignore(invalid.0))
}

/// For questions.
fn answered<T>(verdict: Verdict<T>) -> Result<T, Refusal> {
    verdict.map_err(|refusal| match refusal {
        gossip::Refusal::Ignore(reason)
        | gossip::Refusal::Known(reason)
        | gossip::Refusal::Reject(reason) => failed(reason),
    })
}

/// For what validators hand in.
fn accepted<T>(verdict: Verdict<T>) -> Result<T, Refusal> {
    verdict.map_err(|refusal| match refusal {
        gossip::Refusal::Ignore(reason)
        | gossip::Refusal::Known(reason)
        | gossip::Refusal::Reject(reason) => bad(reason),
    })
}

/// Whether what a validator hands in is new. Two aggregators often have the same votes, and
/// a client can ask again if it got no answer, so it's no fault if it isn't. But then it
/// isn't published again.
fn is_new(verdict: Verdict) -> Result<bool, Refusal> {
    if matches!(verdict, Err(gossip::Refusal::Known(_))) {
        return Ok(false);
    }
    accepted(verdict)?;
    Ok(true)
}

/// The subnet for the votes of a committee.
fn vote_subnet(step: &mut Step, slot: u64, committee: u64) -> Verdict<u64> {
    let epoch = step.epoch_of(slot);
    let per_slot = known(step.committees(epoch))?.per_slot;
    let before = per_slot.saturating_mul(remainder(slot, step.s.slots_per_epoch));
    let subnets = step.s.attestation_subnet_count;
    Ok(remainder(before.saturating_add(committee), subnets))
}

impl Api<'_, '_> {
    fn gate(&mut self) -> Gate<'_> {
        Gate::new(&mut self.node.store, self.seen, milliseconds())
    }

    fn epoch_of(&self, slot: u64) -> u64 {
        self.node.store.epoch_of(slot)
    }

    /// Whether the head is one that validators can sign for.
    fn expect_ready(&self) -> Result<(), Refusal> {
        let syncing = beacon_api::Node::syncing(self);
        if syncing.is_syncing || syncing.is_optimistic {
            return Err(Refusal::Behind);
        }
        Ok(())
    }

    /// Duties are known until the end of the next epoch.
    fn expect_near(&self, epoch: u64) -> Result<(), Refusal> {
        let now = self.node.store.current_epoch();
        if epoch > now.saturating_add(1) {
            return Err(bad("the epoch is too far ahead"));
        }
        if epoch.saturating_add(1) < now {
            return Err(bad("the epoch is over for too long"));
        }
        Ok(())
    }

    fn duties<T>(&self, dependent: Option<Root>, list: Vec<T>) -> Duties<T> {
        let genesis = || match &self.node.first_block {
            Some(first) => first.root,
            None => NO_ROOT,
        };
        Duties {
            dependent_root: dependent.unwrap_or_else(genesis),
            is_optimistic: beacon_api::Node::syncing(self).is_optimistic,
            list,
        }
    }

    fn publish(&self, topic: Topic, epoch: u64, data: Vec<u8>) {
        self.orders.put(Order::Publish { topic, epoch, data });
    }

    /// The parts of the sync committee that a validator is in at a slot.
    fn sync_subnets(&mut self, slot: u64, validator: u64) -> Result<Vec<u64>, Refusal> {
        let verdict = self.gate().at_head(|step| {
            let pubkey = known(step.validator(validator))?.pubkey;
            let size = step.s.sync_committee_size / SYNC_COMMITTEE_SUBNET_COUNT;
            let mut subnets = Vec::new();
            let mut place = 0u64;
            for member in step.sync_committee_of(slot).pubkeys.iter() {
                let subnet = place.checked_div(size).unwrap_or(0);
                if *member == pubkey && !subnets.contains(&subnet) {
                    subnets.push(subnet);
                }
                place = place.saturating_add(1);
            }
            Ok(subnets)
        });
        accepted(verdict)
    }
}

/// What a vote for a block has to name as justified, in an epoch that starts with this slot.
/// Only the state knows it: the fork choice takes the first block itself as justified.
pub fn justified_at(gate: &mut Gate, place: usize, start: u64) -> Verdict<Checkpoint> {
    let look = |step: &mut Step| Ok(step.state.current_justified_checkpoint);
    if gate
        .store
        .entries
        .get(place)
        .is_some_and(|entry| entry.slot >= start)
    {
        return known(gate.store.at_block(place, look))?;
    }
    gate.at_later_slot(place, start, look)
}

impl Validating for Api<'_, '_> {
    fn vote_duties(&mut self, epoch: u64, indices: &[u64]) -> Result<Duties<VoteDuty>, Refusal> {
        self.expect_near(epoch)?;
        self.desk.open();
        let (dependent, found) = answered(self.gate().at_duties(epoch, |step| {
            let found = known(attester_duties(step, epoch, indices))?;
            Ok((known(dependent_root(step, epoch))?, found))
        }))?;
        let mut list = Vec::new();
        for duty in found {
            list.push(VoteDuty {
                pubkey: duty.pubkey,
                validator_index: duty.validator_index,
                committee_index: duty.committee_index,
                committee_length: duty.committee_length,
                committees_at_slot: duty.committees_at_slot,
                position: duty.position,
                slot: duty.slot,
            });
        }
        Ok(self.duties(dependent, list))
    }

    fn block_duties(&mut self, epoch: u64, version: u8) -> Result<Duties<BlockDuty>, Refusal> {
        self.expect_near(epoch)?;
        self.desk.open();
        let look = |step: &mut Step| {
            let found = known(proposer_duties(step, epoch))?;
            let dependent = match version {
                1 => proposer_dependent_root(step, epoch),
                _ => dependent_root(step, epoch),
            };
            Ok((known(dependent)?, found))
        };
        let mut answer = self.gate().at_duties(epoch, look);
        if answer.is_err() {
            // Before Fulu, only a state of the epoch itself knows its proposers.
            let start = epoch.saturating_mul(self.node.settings.spec.slots_per_epoch);
            let place = self
                .node
                .store
                .find(&self.node.head)
                .ok_or_else(|| failed("there is no head"))?;
            if epoch == self.node.store.current_epoch() {
                answer = self.gate().at_later_slot(place, start, look);
            }
        }
        let (dependent, found) = answered(answer)?;
        let mut list = Vec::new();
        for duty in found {
            list.push(BlockDuty {
                pubkey: duty.pubkey,
                validator_index: duty.validator_index,
                slot: duty.slot,
            });
        }
        Ok(self.duties(dependent, list))
    }

    fn sync_duties(&mut self, epoch: u64, indices: &[u64]) -> Result<Duties<SyncDuty>, Refusal> {
        self.desk.open();
        let found = answered(
            self.gate()
                .at_head(|step| known(sync_duties(step, epoch, indices))),
        )?;
        let mut list = Vec::new();
        for duty in found {
            list.push(SyncDuty {
                pubkey: duty.pubkey,
                validator_index: duty.validator_index,
                positions: duty.positions,
            });
        }
        Ok(self.duties(None, list))
    }

    fn vote_data(&mut self, slot: u64, committee: u64) -> Result<AttestationData, Refusal> {
        self.expect_ready()?;
        self.node.tick();
        if slot > self.node.store.current_slot() {
            return Err(bad("the slot hasn't started"));
        }
        let epoch = self.epoch_of(slot);
        self.expect_near(epoch)?;
        let s = self.node.spec_at(slot);
        let start = epoch.saturating_mul(s.slots_per_epoch);
        let (Some(root), Some(target)) = (self.last_until(slot), self.last_until(start)) else {
            return Err(failed("the block isn't known any more"));
        };
        let Some(place) = self.node.store.find(&root) else {
            return Err(failed("the block isn't known any more"));
        };
        let source = answered(justified_at(&mut self.gate(), place, start))?;
        Ok(AttestationData {
            slot,
            // From Electra on, all committees of a slot vote for the same.
            index: if s.has(Fork::Electra) { 0 } else { committee },
            beacon_block_root: root,
            source,
            target: Checkpoint {
                epoch,
                root: target,
            },
        })
    }

    fn aggregate(
        &mut self,
        data_root: &Root,
        slot: u64,
        committee: u64,
    ) -> Result<(Fork, Attestation), Refusal> {
        let votes = &self.desk.pools.attestations;
        let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
        let found = answered(gate.at_head(|step| Ok(votes.aggregate(step, data_root, committee))))?;
        match found {
            Some(aggregate) => Ok((self.node.spec_at(slot).fork, aggregate)),
            None => Err(Refusal::Unknown("no such votes are known".to_string())),
        }
    }

    fn contribution(
        &mut self,
        slot: u64,
        subcommittee: u64,
        block_root: &Root,
    ) -> Result<SyncCommitteeContribution, Refusal> {
        self.desk
            .pools
            .sync
            .contribution(slot, block_root, subcommittee)
            .ok_or_else(|| Refusal::Unknown("no such signatures are known".to_string()))
    }

    fn new_block(
        &mut self,
        slot: u64,
        randao: &Signature,
        graffiti: &Root,
    ) -> Result<NewBlock, Refusal> {
        self.expect_ready()?;
        if !self.node.has_engine() {
            return Err(failed("there is no execution client"));
        }
        if self.node.is_engine_away() {
            return Err(failed("the execution client is away"));
        }
        self.node.tick();
        let now = self.node.store.current_slot();
        if slot < now || slot > now.saturating_add(1) {
            return Err(bad("it isn't time for the block of this slot"));
        }
        self.desk.new_block(self.node, slot, randao, graffiti)
    }

    fn take_block(&mut self, contents: SignedContents) -> Result<bool, Refusal> {
        self.node.tick();
        let SignedContents {
            fork,
            signed,
            proofs,
            blobs,
        } = contents;
        let slot = signed.message.slot;
        let s = self.node.spec_at(slot);
        if s.fork != fork {
            return Err(bad("the block is of another fork than its slot"));
        }
        let root = signed.message.root(&s);
        let bundle = BlobsBundle {
            commitments: signed.message.body.blob_kzg_commitments.to_vec(),
            proofs,
            blobs,
        };
        if !bundle.blobs.is_empty() && !s.has(Fork::Fulu) {
            return Err(bad("blobs from before Fulu aren't published here"));
        }
        if s.has(Fork::Deneb) && !bundle.has_right_counts(&s) {
            return Err(bad("the blobs aren't the block's"));
        }
        if self.desk.made != Some(root) && !is_bundle_proved(&s, self.setup, &bundle) {
            return Err(bad("the proofs of the blobs are wrong"));
        }
        if self.desk.published == Some(root) || self.node.store.find(&root).is_some() {
            // A client can ask again if it got no answer.
            return Ok(true);
        }
        accepted(self.gate().block(&signed))?;
        let epoch = self.epoch_of(slot);
        let ssz = encode(&s, &signed);
        // The block goes first, since the columns take longer.
        self.publish(Topic::Block, epoch, ssz.clone());
        let mut kept = Vec::new();
        if s.has(Fork::Fulu) {
            let mut cells = Vec::new();
            for blob in &bundle.blobs {
                let of_blob = self.setup.compute_cells(blob);
                cells.push(of_blob.map_err(|_| failed("a blob has no cells"))?);
            }
            let sidecars = column_sidecars(&s, &signed, &cells, &bundle.proofs)
                .ok_or_else(|| failed("the blobs have no columns"))?;
            for sidecar in &sidecars {
                let subnet = remainder(sidecar.index, s.data_column_sidecar_subnet_count);
                let ssz = encode(&s, sidecar);
                if self.columns.contains(&sidecar.index) {
                    kept.push((sidecar.index, ssz.clone()));
                }
                self.publish(Topic::Column(subnet), epoch, ssz);
            }
        }
        self.desk.published = Some(root);
        self.desk.blocks.push(Own {
            block: Block {
                place: Place { slot, root },
                signed,
                ssz,
            },
            columns: kept,
        });
        Ok(true)
    }

    fn take(&mut self, handed: Handed) -> Result<(), Refusal> {
        self.node.tick();
        match handed {
            Handed::Vote(vote) => {
                let data = &vote.data;
                let epoch = data.target.epoch;
                let s = self.node.spec_at(data.slot);
                let subnet = accepted(self.gate().at_duties(epoch, |step| {
                    vote_subnet(step, data.slot, vote.committee_index)
                }))?;
                if !is_new(self.gate().single_attestation(&vote, subnet))? {
                    return Ok(());
                }
                self.publish(Topic::Vote(subnet), epoch, encode(&s, &vote));
                let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
                self.desk.keep_vote(&mut gate, &vote);
            }
            Handed::Aggregate(signed) => {
                if !is_new(self.gate().aggregate(&signed))? {
                    return Ok(());
                }
                let aggregate = &signed.message.aggregate;
                let s = self.node.spec_at(aggregate.data.slot);
                let epoch = aggregate.data.target.epoch;
                self.publish(Topic::Aggregate, epoch, encode(&s, &signed));
                let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
                self.desk.keep_aggregate(&mut gate, aggregate);
                self.votes.push(signed.message.aggregate);
            }
            Handed::SyncMessage(message) => {
                let subnets = self.sync_subnets(message.slot, message.validator_index)?;
                if subnets.is_empty() {
                    return Err(bad("the validator isn't in the sync committee"));
                }
                let s = self.node.spec_at(message.slot);
                let epoch = self.epoch_of(message.slot);
                for subnet in subnets {
                    if !is_new(self.gate().sync_message(&message, subnet))? {
                        continue;
                    }
                    self.publish(Topic::SyncMessage(subnet), epoch, encode(&s, &message));
                    let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
                    self.desk.keep_sync(&mut gate, &message, subnet);
                }
            }
            Handed::Contribution(signed) => {
                if !is_new(self.gate().contribution(&signed))? {
                    return Ok(());
                }
                let contribution = &signed.message.contribution;
                let s = self.node.spec_at(contribution.slot);
                let epoch = self.epoch_of(contribution.slot);
                self.publish(Topic::Contribution, epoch, encode(&s, &signed));
                self.desk.keep_contribution(&s, contribution);
            }
            Handed::Exit(signed) => {
                if !is_new(self.gate().voluntary_exit(&signed))? {
                    return Ok(());
                }
                let epoch = self.node.store.current_epoch();
                let s = self.node.settings.spec;
                self.publish(Topic::Exit, epoch, encode(s, &signed));
                self.desk.pools.operations.add_exit(&signed);
            }
        }
        Ok(())
    }

    fn join_committees(&mut self, wishes: &[CommitteeWish]) -> Result<(), Refusal> {
        self.desk.open();
        let s = self.node.settings.spec;
        for wish in wishes {
            // The others only need nodes to send their votes to.
            if wish.is_aggregator {
                let place = remainder(wish.slot, s.slots_per_epoch);
                let before = wish.committees_at_slot.saturating_mul(place);
                let subnet = remainder(
                    before.saturating_add(wish.committee_index),
                    s.attestation_subnet_count,
                );
                self.desk.need_votes(wish.slot, subnet);
            }
        }
        Ok(())
    }

    fn join_sync_committees(&mut self, wishes: &[SyncWish]) -> Result<(), Refusal> {
        self.desk.open();
        for wish in wishes {
            self.desk.need_sync(self.node.settings.spec, wish);
        }
        Ok(())
    }

    fn prepare(&mut self, recipients: &[(u64, Address)]) -> Result<(), Refusal> {
        self.desk.open();
        for (validator, recipient) in recipients {
            self.desk.pay(*validator, *recipient);
        }
        Ok(())
    }

    /// Whoever has a vote in the chain was at work. Votes that didn't get there aren't
    /// noticed.
    fn liveness(&mut self, epoch: u64, indices: &[u64]) -> Result<Vec<bool>, Refusal> {
        self.expect_near(epoch)?;
        answered(self.gate().at_head(|step| {
            let now = step.current_epoch();
            let flags = if epoch == now {
                &step.state.current_epoch_participation
            } else if epoch.saturating_add(1) == now {
                &step.state.previous_epoch_participation
            } else if epoch > now {
                return Ok(vec![false; indices.len()]);
            } else {
                return Err(gossip::Refusal::Ignore("the epoch is over for too long"));
            };
            let mut seen = Vec::new();
            for index in indices {
                seen.push(flags.get(*index as usize).is_some_and(|flags| *flags != 0));
            }
            Ok(seen)
        }))
    }
}
