// The answers to validators, and what is done with the things that they sign.

use crate::api::Api;
use crate::clock::milliseconds;
use crate::desk::{Own, OwnPayload, head_node, start_of};
use crate::network::Order;
use crate::node::{NO_ROOT, log};
use crate::proving::proved_cells_of;
use crate::splitter::{Cells, Split, publish_columns};
use beacon_api::{
    BlockDuty, CommitteeWish, Duties, Handed, Level, NewBlock, PayloadDuty, Refusal, SignedBlinded,
    SignedContents, SignedEnvelope, SyncDuty, SyncWish, Validating, VoteDuty, Wishes,
};
use builder::{BuilderUrl, is_registration_signed, read_accepted, read_revealed};
use engine::BlobsBundle;
use follow::{Block, Place};
use fork_choice::PayloadStatus;
use gossip::{Gate, Topic, Verdict};
use keystore::{
    attester_duties, dependent_root, proposer_dependent_root, proposer_duties, ptc_dependent_root,
    ptc_duties, sync_duties,
};
use produce::unblind;
use transition::constants::{SELF_BUILD, SYNC_COMMITTEE_SUBNET_COUNT};
use transition::math::remainder;
use transition::{Invalid, Outcome, Step};
use types::builder::{
    BuilderPreferences, BuilderPreferencesEntry, BuilderPreferencesRequest,
    SignedValidatorRegistration,
};
use types::network::{SignedProposerPreferences, SyncCommitteeContribution};
use types::{
    Address, Attestation, AttestationData, Checkpoint, ExecutionPayloadEnvelope, Fork,
    PayloadAttestation, PayloadAttestationData, Pubkey, Reveal, Root, SignedBeaconBlock, Ssz,
    encode,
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

/// What is wrong with a block or a payload is the fault of whoever hands it in.
fn valid<T>(outcome: Outcome<T>) -> Result<T, Refusal> {
    outcome.map_err(|Invalid(reason)| bad(reason))
}

/// The subnet for the votes of a committee.
fn vote_subnet(step: &mut Step, slot: u64, committee: u64) -> Verdict<u64> {
    let epoch = step.epoch_of(slot);
    let per_slot = known(step.committees(epoch))?.per_slot;
    let before = per_slot.saturating_mul(remainder(slot, step.s.slots_per_epoch));
    let subnets = step.s.at(step.s.fork_at(epoch)).attestation_subnets();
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
        // Validators must be able to produce the first block after a run
        // of missed slots when the rest of the network shares our head.
        if self.waiting_for_chain || syncing.is_optimistic {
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

    /// Publishes the columns of a block or of its payload. Gives those that this node keeps,
    /// unless the splitter's thread does it, which hands them to the chain later.
    fn publish_columns(&self, split: Split) -> Result<Vec<(u64, Vec<u8>)>, Refusal> {
        if let Some(splitting) = &self.desk.splitting {
            splitting.publish(split);
            return Ok(Vec::new());
        }
        let threads = self.node.settings.threads;
        publish_columns(self.setup, threads, self.orders, split)
            .ok_or_else(|| failed("the blobs have no columns"))
    }

    /// The cells of blobs that a validator client handed in, if their proofs are right.
    fn cells_of_handed(&self, bundle: &BlobsBundle) -> Result<Option<Cells>, Refusal> {
        if bundle.blobs.is_empty() {
            return Ok(None);
        }
        let threads = self.node.settings.threads;
        let BlobsBundle {
            commitments,
            proofs,
            blobs,
        } = bundle;
        match proved_cells_of(self.setup, commitments, proofs, blobs, threads) {
            Some(cells) => Ok(Some(cells)),
            None => Err(bad("the proofs of the blobs are wrong")),
        }
    }

    /// How many validators the head's state has. What is said of others is noted nowhere: the
    /// chain doesn't know them yet, and anybody could name millions.
    fn validator_count(&self) -> u64 {
        let store = &self.node.store;
        let head = store
            .find(&self.node.head)
            .and_then(|place| store.entries.get(place));
        let state = head.and_then(|entry| entry.state());
        state.map_or(0, |state| state.validators.len() as u64)
    }

    fn proposer_of(&self, root: &Root) -> Option<u64> {
        let store = &self.node.store;
        let entry = store.entries.get(store.find(root)?)?;
        Some(entry.proposer_index)
    }

    /// Refuses a block, or its payload, whose proposer has signed another one of the slot, if
    /// that has to be checked.
    fn expect_only_block(
        &mut self,
        level: Level,
        slot: u64,
        proposer: u64,
        root: &Root,
    ) -> Result<(), Refusal> {
        if level == Level::ConsensusAndEquivocation
            && self.gate().has_other_block(slot, proposer, root)
        {
            return Err(bad("the proposer has signed another block of the slot"));
        }
        Ok(())
    }

    /// What a block has promised its payload to come with. `None` if the block isn't in the
    /// chain here, or from before Gloas.
    fn commitments_of(&self, root: &Root) -> Option<Vec<Pubkey>> {
        let store = &self.node.store;
        let entry = store.entries.get(store.find(root)?)?;
        entry
            .has_late_payload()
            .then(|| entry.bid.blob_kzg_commitments.to_vec())
    }

    /// Whether a vote in a slot says that the payload of its block is in the chain. That can't
    /// be said yet of a block of the same slot.
    fn says_full(&mut self, slot: u64) -> Result<bool, Refusal> {
        let head = head_node(self.node).map_err(Refusal::Failed)?;
        let store = &self.node.store;
        let Some(node) = store.ancestor(head, slot) else {
            return Err(failed("the block isn't known any more"));
        };
        let is_older = store
            .entries
            .get(node.place)
            .is_some_and(|entry| entry.slot < slot);
        // Blocks from before Gloas have their payloads in them.
        Ok(is_older && node.status != PayloadStatus::Empty)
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
    since(gate, place, start, |step| {
        Ok(step.state.current_justified_checkpoint)
    })
}

/// Looks at the state after a block, or at the epoch's first one if the block is older. The
/// epoch starts with this slot.
fn since<T>(
    gate: &mut Gate,
    place: usize,
    start: u64,
    look: impl FnOnce(&mut Step) -> Verdict<T>,
) -> Verdict<T> {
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
            // Before Fulu, only a state of the epoch itself knows its proposers, and later ones
            // never do.
            let length = self.node.settings.spec.slots_per_epoch;
            let start = epoch.saturating_mul(length);
            let head = head_node(self.node).map_err(Refusal::Failed)?;
            let now = self.node.store.current_epoch();
            if epoch == now {
                answer = self.gate().at_later_slot(head.place, start, look);
            } else if epoch < now {
                let last = start.saturating_add(length).saturating_sub(1);
                let Some(node) = self.node.store.ancestor(head, last) else {
                    return Err(bad("the epoch is over for too long"));
                };
                answer = since(&mut self.gate(), node.place, start, look);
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

    fn payload_duties(
        &mut self,
        epoch: u64,
        indices: &[u64],
    ) -> Result<Duties<PayloadDuty>, Refusal> {
        self.expect_near(epoch)?;
        let s = self.node.settings.spec;
        if s.fork_at(epoch) < Fork::Gloas {
            return Err(bad("there are no payload committees before Gloas"));
        }
        self.desk.open();
        let look = |step: &mut Step| {
            let found = known(ptc_duties(step, epoch, indices))?;
            Ok((known(ptc_dependent_root(step, epoch))?, found))
        };
        let head = self.node.store.find(&self.node.head);
        let head = head.ok_or_else(|| failed("there is no head"))?;
        let is_late = self
            .node
            .store
            .entries
            .get(head)
            .is_some_and(|entry| entry.has_late_payload());
        let answer = if is_late {
            self.gate().at_duties(epoch, look)
        } else {
            // The first committees are only chosen when the fork begins.
            let now = self.node.store.current_epoch();
            if s.fork_at(now) < Fork::Gloas {
                return Err(failed("the first payload committees aren't known yet"));
            }
            let start = now.saturating_mul(s.slots_per_epoch);
            self.gate().at_later_slot(head, start, look)
        };
        let (dependent, found) = answered(answer)?;
        let mut list = Vec::new();
        for duty in found {
            list.push(PayloadDuty {
                pubkey: duty.pubkey,
                validator_index: duty.validator_index,
                slot: duty.slot,
            });
        }
        Ok(self.duties(dependent, list))
    }

    fn payload_data(&mut self, slot: u64) -> Result<Option<PayloadAttestationData>, Refusal> {
        self.expect_ready()?;
        self.node.tick();
        let now = self.node.store.current_slot();
        if slot > now || slot.saturating_add(1) < now {
            return Err(bad("the slot isn't this one or the last"));
        }
        self.desk.look_at_head(self.node);
        let Some(root) = self.last_until(slot) else {
            return Err(failed("the block isn't known any more"));
        };
        let store = &self.node.store;
        let entry = store.find(&root).and_then(|place| store.entries.get(place));
        if entry.is_none_or(|entry| entry.slot != slot) {
            return Ok(None);
        }
        let Some(commitments) = self.commitments_of(&root) else {
            return Err(bad("the block is from before Gloas"));
        };
        let due = start_of(self.node, slot)
            .saturating_add(self.node.store.moment_ms(self.node.store.s.payload_due_bps));
        let (is_present, has_blobs) = self.desk.has_seen(&root, due);
        Ok(Some(PayloadAttestationData {
            beacon_block_root: root,
            slot,
            payload_present: is_present,
            blob_data_available: has_blobs || commitments.is_empty(),
        }))
    }

    fn payload_votes(&mut self, slot: Option<u64>) -> Result<Vec<PayloadAttestation>, Refusal> {
        let s = self.node.settings.spec.at(Fork::Gloas);
        Ok(self.desk.pools.payloads.list(&s, slot))
    }

    fn preferences(
        &mut self,
        slot: Option<u64>,
        dependent_root: Option<&Root>,
    ) -> Result<Vec<SignedProposerPreferences>, Refusal> {
        Ok(self.desk.preferences(slot, dependent_root))
    }

    fn new_envelope(
        &mut self,
        slot: u64,
        block_root: &Root,
    ) -> Result<ExecutionPayloadEnvelope, Refusal> {
        match self.desk.draft(block_root) {
            Some(draft) if draft.slot == slot => Ok(draft.envelope.clone()),
            _ => Err(Refusal::Unknown(
                "no payload was built here for this block".to_string(),
            )),
        }
    }

    fn take_envelope(&mut self, envelope: SignedEnvelope, level: Level) -> Result<bool, Refusal> {
        self.node.tick();
        let SignedEnvelope {
            fork,
            signed,
            blobs,
        } = envelope;
        let slot = signed.message.payload.slot_number;
        let root = signed.message.beacon_block_root;
        let s = self.node.spec_at(slot);
        if s.fork != fork {
            return Err(bad("the payload is of another fork than its slot"));
        }
        let Some(commitments) = self.commitments_of(&root) else {
            return Err(failed("the payload's block isn't in the chain here"));
        };
        let draft = self.desk.draft(&root);
        // Clients send back the blobs that they got with the block. If they are the same, they
        // needn't be proved, as they came from this node's execution client.
        let is_own = match (&blobs, draft) {
            (Some((proofs, blobs)), Some(draft)) => {
                draft.blobs.proofs == *proofs && draft.blobs.blobs == *blobs
            }
            (Some(_), None) => false,
            (None, _) => true,
        };
        let (proofs, blobs) = match (blobs, draft) {
            (Some(given), _) => given,
            (None, Some(draft)) => (draft.blobs.proofs.clone(), draft.blobs.blobs.clone()),
            (None, None) if commitments.is_empty() => (Vec::new(), Vec::new()),
            (None, None) => return Err(bad("the payload's blobs aren't known here")),
        };
        let bundle = BlobsBundle {
            commitments,
            proofs,
            blobs,
        };
        if !bundle.has_right_counts(&s) {
            return Err(bad("the blobs aren't the block's"));
        }
        let cells = if is_own {
            None
        } else {
            self.cells_of_handed(&bundle)?
        };
        if level != Level::Gossip {
            valid(self.node.store.check_envelope(&signed))?;
        }
        if let Some(proposer) = self.proposer_of(&root) {
            self.expect_only_block(level, slot, proposer, &root)?;
        }
        if !is_new(self.gate().envelope(&signed))? {
            return Ok(true);
        }
        let epoch = self.epoch_of(slot);
        let ssz = encode(&s, &signed);
        // It goes first, since the columns take longer.
        self.publish(Topic::Payload, epoch, ssz.clone());
        if self.desk.see_payload(slot, &root, milliseconds()) {
            let message = &signed.message;
            let (builder, hash) = (message.builder_index, &message.payload.block_hash);
            self.teller.payload_gossip(slot, builder, hash, &root);
        }
        if bundle.blobs.is_empty() || self.desk.splitting.is_none() {
            // If not, this is noted once the splitter has made the columns.
            self.desk.see_blobs(slot, &root);
        }
        let columns = if bundle.blobs.is_empty() {
            Vec::new()
        } else {
            self.publish_columns(Split {
                s,
                epoch,
                place: Place { slot, root },
                signed: None,
                bundle,
                cells,
                kept: self.columns.to_vec(),
            })?
        };
        self.desk.payloads.push(OwnPayload {
            slot,
            root,
            ssz,
            columns,
        });
        Ok(true)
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
        let index = if s.has(Fork::Gloas) {
            self.says_full(slot)? as u64
        } else if s.has(Fork::Electra) {
            // All committees of a slot vote for the same.
            0
        } else {
            committee
        };
        Ok(AttestationData {
            slot,
            index,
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
        reveal: Reveal,
        graffiti: &Root,
        wishes: &Wishes,
    ) -> Result<NewBlock, Refusal> {
        self.expect_ready()?;
        if !self.node.has_engine() {
            return Err(failed("there is no execution client"));
        }
        if self.node.is_engine_away() {
            return Err(failed("the execution client is away"));
        }
        self.node.tick();
        let store = &self.node.store;
        // The validator's clock may be a little ahead, but no more: until the payload comes,
        // the node waits, and does nothing else.
        let s = &store.s;
        let disparity = s.maximum_gossip_clock_disparity.min(s.slot_duration_ms / 2);
        let disparity = self.desk.early_ms.unwrap_or(disparity);
        let early = start_of(self.node, slot).saturating_sub(store.time_ms);
        if slot < store.current_slot() || early > disparity {
            return Err(bad("it isn't time for the block of this slot"));
        }
        self.desk
            .new_block(self.node, slot, reveal, graffiti, wishes)
    }

    /// Hands a signed blinded block to the builder. From Fulu on, the builder publishes the
    /// block and its columns itself. Before, or if it can't, it gives the payload, and this
    /// node publishes the block. If it gives nothing, the slot is lost.
    /// A block that the builder publishes is checked by the builder.
    fn take_blinded(&mut self, blinded: SignedBlinded, level: Level) -> Result<bool, Refusal> {
        self.node.tick();
        let SignedBlinded { fork, signed } = blinded;
        let slot = signed.message.slot;
        let s = self.node.spec_at(slot);
        if s.fork != fork {
            return Err(bad("the block is of another fork than its slot"));
        }
        let root = signed.message.root(&s);
        let Some(builders) = &mut self.desk.builders else {
            return Err(bad("this node has no builder"));
        };
        // From now on, no other block of the slot is published here.
        builders.note_signed(slot, &root);
        if self.desk.published == Some(root)
            || self.node.store.find(&root).is_some()
            || self.held.block(&root).is_some()
        {
            // A client can ask again if it got no answer. The operators of a distributed
            // validator each hand in the same block, through nodes of their own, so it may also
            // have come by gossip, and wait for its columns.
            return Ok(true);
        }
        if s.has(Fork::Fulu) {
            match builders.submit(&s, &signed, true) {
                Ok(answer) if read_accepted(&answer).is_ok() => {
                    log(&format!("The builder publishes the block of slot {slot}"));
                    self.desk.published = Some(root);
                    return Ok(true);
                }
                // As MEV-Boost does, a builder that can't is asked by the first version.
                Ok(answer) => log(&format!(
                    "The builder didn't take the block of slot {slot} by the second version ({}), so the first is tried",
                    answer.status
                )),
                Err(reason) => {
                    return Err(failed(&format!(
                        "the builder didn't answer for the block of slot {slot} ({reason}); only it can publish the block"
                    )));
                }
            }
        }
        let lost = |reason: String| {
            log(&format!(
                "The block of slot {slot} is lost, since the builder didn't give its payload: {reason}"
            ));
            failed(&format!("the builder didn't give the payload: {reason}"))
        };
        let answer = builders.submit(&s, &signed, false).map_err(lost)?;
        let revealed = read_revealed(&s, &answer).map_err(lost)?;
        let Some(full) = unblind(&s, &signed, &revealed.payload) else {
            return Err(lost("its payload isn't the one of the header".to_string()));
        };
        if s.has(Fork::Deneb)
            && revealed.commitments != full.message.body.blob_kzg_commitments.to_vec()
        {
            return Err(lost("its blobs aren't those of the block".to_string()));
        }
        let contents = SignedContents {
            fork,
            signed: full,
            proofs: revealed.proofs,
            blobs: revealed.blobs,
        };
        self.take_block(contents, level)
    }

    /// Only a block with a builder's bid goes to a builder, and only to one that this node
    /// may reach.
    fn hand_to_builder(&mut self, signed: &SignedBeaconBlock, url: Option<&str>) {
        let block = &signed.message;
        let s = self.node.spec_at(block.slot);
        let bid = &block.body.signed_execution_payload_bid.message;
        if !s.has(Fork::Gloas) || bid.builder_index == SELF_BUILD {
            return;
        }
        let root = block.root(&s);
        let url = match url {
            Some(text) => match BuilderUrl::parse(text) {
                Ok(url) => url,
                Err(reason) => {
                    log(&format!(
                        "The block of slot {} doesn't go to the builder that the validator \
                         client names: {reason}",
                        block.slot
                    ));
                    return;
                }
            },
            None => match &self.desk.won {
                Some((won, url)) if *won == root => url.clone(),
                _ => return,
            },
        };
        let Some(direct) = &mut self.desk.direct else {
            return;
        };
        let what = format!("The block of slot {} went to {}", block.slot, url.text);
        direct.tell(&url, url.submit_block(&s, signed), what);
    }

    /// Hands each entry to the builder at its address, if it is the proposer's for a slot that
    /// is to come and whose proposer is known. The answer waits for the builders.
    fn submit_preferences(
        &mut self,
        _fork: Fork,
        entries: Vec<Result<BuilderPreferencesEntry, String>>,
    ) -> Result<Vec<(u64, String)>, Refusal> {
        self.expect_ready()?;
        if self.desk.direct.is_none() {
            return Err(Refusal::Missing);
        }
        self.node.tick();
        self.desk.open();
        let now = self.node.store.current_slot();
        // The proposers are known up to the end of the next epoch, as `proposer_lookahead` has
        // them.
        let s = self.node.spec_at(now);
        let epochs = s.min_seed_lookahead.saturating_add(1);
        let first = now.checked_div(s.slots_per_epoch).unwrap_or(0);
        let end = first
            .saturating_add(epochs)
            .saturating_mul(s.slots_per_epoch);
        let mut slots = Vec::new();
        for entry in entries.iter().flatten() {
            let slot = entry.auth.message.slot;
            if slot >= now && slot < end && !slots.contains(&slot) {
                slots.push(slot);
            }
        }
        // The proposers of this epoch and the next. Before the first block of an epoch, the
        // head's state doesn't know those of the next yet, so it is taken into this epoch.
        let last = first.saturating_add(s.min_seed_lookahead);
        let proposers = answered(self.gate().at_duties(last, |step| {
            let mut found = Vec::new();
            for slot in &slots {
                let proposer = step.proposer_at(*slot).ok();
                let validator = proposer.and_then(|index| step.validator(index).ok());
                found.push((*slot, validator.map(|validator| validator.pubkey)));
            }
            Ok(found)
        }))?;
        let mut asked = Vec::new();
        for (at, entry) in entries.into_iter().enumerate() {
            let request = entry.and_then(|entry| {
                let slot = entry.auth.message.slot;
                let s = self.node.spec_at(slot);
                let url = std::str::from_utf8(&entry.url)
                    .map_err(|_| "the url isn't UTF-8".to_string())
                    .and_then(BuilderUrl::parse)?;
                if entry.auth.message.data.is_empty() {
                    return Err("auth.message.data is empty".to_string());
                }
                if slot < now {
                    return Err(format!("slot {slot} is over"));
                }
                if !s.has(Fork::Gloas) {
                    return Err(format!("slot {slot} is before Gloas"));
                }
                if s.has(Fork::Izar) {
                    return Err(format!(
                        "from Izar on, builders aren't asked for slot {slot}"
                    ));
                }
                let proposer = proposers.iter().find(|(known, _)| *known == slot);
                match proposer {
                    Some((_, Some(pubkey))) if *pubkey == entry.proposer_pubkey => {}
                    Some((_, Some(_))) => {
                        return Err(format!("the key isn't the proposer's of slot {slot}"));
                    }
                    _ => return Err(format!("the proposer of slot {slot} isn't known yet")),
                }
                let request = BuilderPreferencesRequest {
                    preferences: BuilderPreferences {
                        max_execution_payment: entry.max_execution_payment,
                    },
                    auth: entry.auth,
                };
                let bytes = url.submit_preferences(&s, &entry.proposer_pubkey, &request);
                Ok((url, bytes))
            });
            asked.push((at as u64, request));
        }
        let Some(direct) = &mut self.desk.direct else {
            return Err(Refusal::Missing);
        };
        match direct.submit(asked)? {
            Ok(ticket) => Err(Refusal::Later(ticket)),
            Err(failures) => Ok(failures),
        }
    }

    fn preferences_submitted(&mut self, ticket: u64) -> Result<Vec<(u64, String)>, Refusal> {
        let Some(direct) = &mut self.desk.direct else {
            return Err(Refusal::Missing);
        };
        match direct.submitted(ticket)? {
            Some(failures) => {
                let count = failures.len();
                if count > 0 {
                    log(&format!("Builders didn't take {count} of the preferences"));
                }
                Ok(failures)
            }
            None => Err(Refusal::Later(ticket)),
        }
    }

    /// Keeps the registrations of validators that are known and haven't left, and hands the
    /// new ones to the builder.
    fn register(&mut self, registrations: &[SignedValidatorRegistration]) -> Result<(), Refusal> {
        self.desk.open();
        if self.desk.builders.is_none() {
            return Ok(());
        }
        let s = self.node.settings.spec.clone();
        let known = answered(self.gate().at_head(|step| {
            let epoch = step.current_epoch();
            let mut pubkeys = Vec::with_capacity(registrations.len());
            for signed in registrations {
                pubkeys.push(signed.message.pubkey);
            }
            step.look_for(&pubkeys);
            let mut known = Vec::with_capacity(pubkeys.len());
            for pubkey in &pubkeys {
                let place = step.find(pubkey);
                let validator = place.and_then(|place| step.state.validators.get(place));
                known.push(validator.is_some_and(|validator| validator.exit_epoch > epoch));
            }
            Ok((epoch, known))
        }))?;
        let (epoch, known) = known;
        let mut given = Vec::new();
        for (signed, is_known) in registrations.iter().zip(known) {
            if is_known && is_registration_signed(&s, signed) {
                given.push(*signed);
            }
        }
        let Some(builders) = &mut self.desk.builders else {
            return Ok(());
        };
        let due = builders.registry.take(epoch, &given);
        builders.register(&s, &due);
        if given.len() < registrations.len() {
            return Err(bad(
                "some registrations are of unknown validators, or wrongly signed",
            ));
        }
        Ok(())
    }

    fn take_block(&mut self, contents: SignedContents, level: Level) -> Result<bool, Refusal> {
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
        if self
            .desk
            .builders
            .as_ref()
            .is_some_and(|builders| builders.has_signed_other(slot, Some(&root)))
        {
            return Err(bad(
                "a blinded block of this slot is signed, and a second block would be slashable",
            ));
        }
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
        let cells = if self.desk.made == Some(root) {
            None
        } else {
            self.cells_of_handed(&bundle)?
        };
        if self.desk.published == Some(root)
            || self.node.store.find(&root).is_some()
            || self.held.block(&root).is_some()
        {
            // A client can ask again if it got no answer. The operators of a distributed
            // validator each hand in the same block, through nodes of their own, so it may also
            // have come by gossip, and wait for its columns.
            return Ok(true);
        }
        // These come first, since what gossip has accepted counts as seen.
        if level != Level::Gossip {
            valid(self.node.store.check_block(&signed))?;
        }
        self.expect_only_block(level, slot, signed.message.proposer_index, &root)?;
        accepted(self.gate().block(&signed))?;
        let epoch = self.epoch_of(slot);
        let ssz = encode(&s, &signed);
        // The block goes first, since the columns take longer.
        self.publish(Topic::Block, epoch, ssz.clone());
        self.teller.block_gossip(slot, || root);
        // From Gloas on, the columns come with the payload.
        let place = Place { slot, root };
        let has_columns = s.has(Fork::Fulu) && !s.has(Fork::Gloas);
        let kept = if has_columns && !bundle.blobs.is_empty() {
            self.publish_columns(Split {
                s,
                epoch,
                place,
                signed: Some(signed.clone()),
                bundle,
                cells,
                kept: self.columns.to_vec(),
            })?
        } else {
            Vec::new()
        };
        self.desk.published = Some(root);
        self.desk.blocks.push(Own {
            block: Block { place, signed, ssz },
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
                self.teller.single_attestation(&s, &vote);
                let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
                self.desk.keep_vote(&mut gate, &vote, None);
                self.votes.add_single(&vote, &mut self.node.store);
            }
            Handed::Aggregate(signed) => {
                if !is_new(self.gate().aggregate(&signed))? {
                    return Ok(());
                }
                let aggregate = &signed.message.aggregate;
                let s = self.node.spec_at(aggregate.data.slot);
                let epoch = aggregate.data.target.epoch;
                self.publish(Topic::Aggregate, epoch, encode(&s, &signed));
                self.teller.attestation(&s, aggregate);
                let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
                self.desk.keep_aggregate(&mut gate, aggregate, None);
                self.votes
                    .add(signed.message.aggregate, &mut self.node.store);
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
                    self.desk.keep_sync(&mut gate, &message, subnet, None);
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
                self.teller.contribution(&s, &signed);
                self.desk.keep_contribution(&s, contribution, None);
            }
            Handed::Exit(signed) => {
                if !is_new(self.gate().voluntary_exit(&signed))? {
                    return Ok(());
                }
                let epoch = self.node.store.current_epoch();
                let s = self.node.settings.spec;
                self.publish(Topic::Exit, epoch, encode(s, &signed));
                self.teller.exit(s, &signed);
                self.desk.pools.operations.add_exit(&signed);
            }
            Handed::PayloadVote(message) => {
                if !is_new(self.gate().payload_attestation(&message))? {
                    return Ok(());
                }
                let slot = message.data.slot;
                let (s, epoch) = (self.node.spec_at(slot), self.epoch_of(slot));
                self.publish(Topic::PayloadVote, epoch, encode(&s, &message));
                self.teller.payload_vote(&s, &message);
                // It was checked, so it counts.
                let _ = self.node.store.on_checked_payload_vote(&message);
                let mut gate = Gate::new(&mut self.node.store, self.seen, milliseconds());
                self.desk.keep_payload_vote(&mut gate, &message, None);
            }
            Handed::Bid(signed) => {
                if !is_new(self.gate().bid(&signed))? {
                    return Ok(());
                }
                self.desk.keep_bid(&signed);
                let slot = signed.message.slot;
                let (s, epoch) = (self.node.spec_at(slot), self.epoch_of(slot));
                self.publish(Topic::Bid, epoch, encode(&s, &signed));
                self.teller.bid(&s, &signed);
            }
            Handed::Preferences(signed) => {
                let is_new = is_new(self.gate().proposer_preferences(&signed))?;
                let epoch = self.node.store.current_epoch();
                self.desk.note_own_preferences(&signed, epoch);
                if !is_new {
                    return Ok(());
                }
                self.desk.keep_preferences(&signed);
                let s = self.node.spec_at(signed.message.proposal_slot);
                let epoch = self.node.store.current_epoch();
                self.publish(Topic::Preferences, epoch, encode(&s, &signed));
                self.teller.preferences(&s, &signed);
            }
        }
        Ok(())
    }

    fn join_committees(&mut self, wishes: &[CommitteeWish]) -> Result<(), Refusal> {
        self.desk.open();
        let s = self.node.settings.spec;
        let count = self.validator_count();
        for wish in wishes {
            let epoch = wish.slot.checked_div(s.slots_per_epoch).unwrap_or(0);
            if wish.validator_index < count {
                self.desk.attach(wish.validator_index, epoch);
            }
            // The others only need nodes to send their votes to.
            if wish.is_aggregator {
                let place = remainder(wish.slot, s.slots_per_epoch);
                let before = wish.committees_at_slot.saturating_mul(place);
                let subnet = remainder(
                    before.saturating_add(wish.committee_index),
                    self.node.spec_at(wish.slot).attestation_subnets(),
                );
                self.desk.need_votes(wish.slot, subnet);
            }
        }
        Ok(())
    }

    fn join_sync_committees(&mut self, wishes: &[SyncWish]) -> Result<(), Refusal> {
        self.desk.open();
        let epoch = self.node.store.current_epoch();
        let count = self.validator_count();
        for wish in wishes {
            if wish.validator_index < count {
                self.desk.attach(wish.validator_index, epoch);
            }
            self.desk.need_sync(self.node.settings.spec, wish);
        }
        Ok(())
    }

    fn prepare(&mut self, recipients: &[(u64, Address)]) -> Result<(), Refusal> {
        self.desk.open();
        let epoch = self.node.store.current_epoch();
        let count = self.validator_count();
        for (validator, recipient) in recipients {
            if *validator < count {
                self.desk.attach(*validator, epoch);
                self.desk.pay(*validator, *recipient, epoch);
            }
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
