// All pools together, and what they give a block.

use crate::attestations::Attestations;
use crate::bids::Bids;
use crate::operations::Operations;
use crate::payloads::PayloadAttestations;
use crate::signed_votes::SignedVotes;
use crate::sync::{SyncSignatures, none};
use bls::Signature;
use transition::constants::{DOMAIN_BEACON_ATTESTER, DOMAIN_SYNC_COMMITTEE};
use transition::{Outcome, Step, slashing_signatures};
use types::network::SingleAttestation;
use types::{
    Attestation, AttesterSlashing, Fork, PayloadAttestation, ProposerSlashing,
    SignedBlsToExecutionChange, SignedVoluntaryExit, Spec, SyncAggregate,
};

#[derive(Default)]
pub struct Pools {
    /// Until Izar.
    pub attestations: Attestations,
    /// From Izar on.
    pub votes: SignedVotes,
    pub operations: Operations,
    pub sync: SyncSignatures,
    /// From Gloas on.
    pub payloads: PayloadAttestations,
    /// The bids of builders, from Gloas on.
    pub bids: Bids,
}

/// The part of a block's body that comes from the pools.
#[derive(Clone, PartialEq)]
pub struct Contents {
    pub proposer_slashings: Vec<ProposerSlashing>,
    pub attester_slashings: Vec<AttesterSlashing>,
    pub attestations: Vec<Attestation>,
    pub voluntary_exits: Vec<SignedVoluntaryExit>,
    pub sync_aggregate: SyncAggregate,
    pub bls_to_execution_changes: Vec<SignedBlsToExecutionChange>,
    /// From Gloas on.
    pub payload_attestations: Vec<PayloadAttestation>,
}

impl Contents {
    /// Nothing at all, which is always valid.
    pub fn empty(s: &Spec) -> Contents {
        Contents {
            proposer_slashings: Vec::new(),
            attester_slashings: Vec::new(),
            attestations: Vec::new(),
            voluntary_exits: Vec::new(),
            sync_aggregate: none(s),
            bls_to_execution_changes: Vec::new(),
            payload_attestations: Vec::new(),
        }
    }

    /// Takes out what has a wrong signature, by checking each one alone. It is
    /// slow, and only for when a check of all together has failed.
    pub fn keep_signed(&mut self, step: &mut Step) {
        let mut kept = Vec::new();
        for slashing in &self.proposer_slashings {
            let outcome = step.check_proposer_slashing(slashing);
            if outcome.is_ok() & step.settle().is_ok() {
                kept.push(slashing.clone());
            }
        }
        self.proposer_slashings = kept;
        let mut kept = Vec::new();
        for slashing in &self.attester_slashings {
            let outcome = step.check_attester_slashing(slashing);
            if outcome.is_ok() & step.settle().is_ok() {
                kept.push(slashing.clone());
            }
        }
        self.attester_slashings = kept;
        let mut kept = Vec::new();
        for attestation in &self.attestations {
            let outcome = expect_attestation(step, attestation);
            if outcome.is_ok() & step.settle().is_ok() {
                kept.push(attestation.clone());
            }
        }
        self.attestations = kept;
        let mut kept = Vec::new();
        for signed in &self.voluntary_exits {
            let outcome = step.check_voluntary_exit(signed);
            if outcome.is_ok() & step.settle().is_ok() {
                kept.push(signed.clone());
            }
        }
        self.voluntary_exits = kept;
        let mut kept = Vec::new();
        for signed in &self.bls_to_execution_changes {
            let outcome = step.check_credentials_change(signed);
            if outcome.is_ok() & step.settle().is_ok() {
                kept.push(signed.clone());
            }
        }
        self.bls_to_execution_changes = kept;
        let mut kept = Vec::new();
        for attestation in &self.payload_attestations {
            let outcome = expect_payload_attestation(step, attestation);
            if outcome.is_ok() & step.settle().is_ok() {
                kept.push(attestation.clone());
            }
        }
        self.payload_attestations = kept;
        if step.s.has(Fork::Altair) && !step.s.has(Fork::Izar) {
            let outcome = expect_sync_aggregate(step, &self.sync_aggregate);
            if outcome.is_err() | step.settle().is_err() {
                self.sync_aggregate = none(&step.s);
            }
        }
    }
}

/// Notes that everyone with a bit has to have signed the block before.
fn expect_sync_aggregate(step: &mut Step, aggregate: &SyncAggregate) -> Outcome {
    let slot = step.state.slot.saturating_sub(1);
    let root = step.block_root_at(slot)?;
    let mut pubkeys = Vec::new();
    let mut place = 0usize;
    for pubkey in step.state.current_sync_committee.pubkeys.iter() {
        if aggregate.sync_committee_bits.get(place) {
            pubkeys.push(*pubkey);
        }
        place = place.saturating_add(1);
    }
    let message = step.message(&root, DOMAIN_SYNC_COMMITTEE, step.epoch_of(slot));
    step.expect_signature_of_any(&pubkeys, &message, &aggregate.sync_committee_signature)
}

/// Notes that everyone with a bit has to have signed the attestation.
fn expect_attestation(step: &mut Step, attestation: &Attestation) -> Outcome {
    let attesters = step.attesters(attestation)?;
    if step.s.has(Fork::Izar) {
        let signatures = &attestation.pq_signatures;
        return step.expect_pq_attesters(&attesters, &attestation.data, signatures);
    }
    let pubkeys = step.pubkeys(&attesters)?;
    let data = &attestation.data;
    let message = step.message(data, DOMAIN_BEACON_ATTESTER, data.target.epoch);
    step.expect_signature(&pubkeys, &message, &attestation.signature)
}

/// The same for what the payload committee says.
fn expect_payload_attestation(step: &mut Step, attestation: &PayloadAttestation) -> Outcome {
    let attesters = step.payload_attesters(attestation)?;
    step.expect_payload_attesters(&attesters, &attestation.data, &attestation.signature)
}

impl Pools {
    pub fn new() -> Pools {
        Pools::default()
    }

    /// The best contents of a block for the state's slot. The state is that of
    /// the block's parent, moved on to the slot. From Gloas on it also has to know the
    /// parent's payload, if the block builds on that: what the payload requested can make
    /// a voluntary exit invalid. No signature is checked here.
    pub fn choose(&self, step: &mut Step) -> Outcome<Contents> {
        let mut s = step.s.clone();
        s.checks_signatures = false;
        let mut contents = Contents::empty(&s);
        let slot = step.state.slot;
        // From Izar on, neither sync committees nor payload votes are in blocks.
        if s.has(Fork::Altair) && !s.has(Fork::Izar) && slot > 0 {
            let root = step.block_root_at(slot - 1)?;
            contents.sync_aggregate = self.sync.choose(&s, slot - 1, &root);
            if s.has(Fork::Gloas) && step.state.latest_block_header.slot == slot - 1 {
                contents.payload_attestations = self.payloads.choose(&s, slot - 1, &root);
            }
        }
        let mut look = Step::new(&s, step.state, step.shared);
        self.operations.choose(&mut look, &mut contents)?;
        contents.attestations = if s.has(Fork::Izar) {
            // What the slashings leave.
            let mut room = s.max_attestation_signatures_per_block;
            for slashing in &contents.attester_slashings {
                room = room.saturating_sub(slashing_signatures(slashing));
            }
            self.votes.choose(&mut look, room)?
        } else {
            self.attestations.choose(&mut look)?
        };
        Ok(contents)
    }

    /// Adds the vote of one validator, from Electra on. `step` has a state after the block that
    /// it votes for, which knows the committees of its epoch. `known` is its signature if it is
    /// decoded already. Says whether the vote is new.
    pub fn add_vote(
        &mut self,
        step: &mut Step,
        vote: &SingleAttestation,
        known: Option<Signature>,
    ) -> Outcome<bool> {
        if step.s.has(Fork::Izar) {
            self.votes.add(step, vote)
        } else {
            self.attestations.add_single(step, vote, known)
        }
    }

    /// The votes for a slot or of a committee, or all of them.
    pub fn list_votes(
        &self,
        s: &Spec,
        slot: Option<u64>,
        committee: Option<u64>,
    ) -> Vec<Attestation> {
        if s.has(Fork::Izar) {
            self.votes.list(s, slot, committee)
        } else {
            self.attestations.list(s, slot, committee)
        }
    }

    /// Forgets what is of no use to blocks from a slot on.
    pub fn on_slot(&mut self, s: &Spec, slot: u64) {
        self.attestations.prune(slot, s.slots_per_epoch);
        self.votes.prune(slot, s.slots_per_epoch);
        self.sync.prune(slot);
        self.payloads.prune(slot);
        self.bids.prune(slot);
    }

    /// Forgets what the last finalized state has done.
    pub fn on_finalized(&mut self, finalized: &Step) {
        self.operations.prune(finalized);
    }
}
