// What has to hold of a node's answer before anyone signs it.
//
// A node can be wrong or hostile. The worst that it could do is to have a vote signed for an
// epoch that is far ahead: slashing protection would then refuse every later vote.

use crate::answers::BlockDuty;
use crate::signing::Seal;
use slashing_protection::Root;
use transition::constants::SELF_BUILD;
use types::builder::BlindedBeaconBlock;
use types::network::SyncCommitteeContribution;
use types::{
    Address, Attestation, AttestationData, BeaconBlock, ExecutionPayloadEnvelope, Fork,
    PayloadAttestationData, Reveal, Signature, Spec, Ssz,
};

/// How long an offset in SSZ is.
const OFFSET: usize = 4;

/// Whether a vote is for this slot, and has the form that all votes have since Electra. From
/// Gloas on, the index says whether the block's payload is in the chain.
pub fn check_vote(
    s: &Spec,
    data: &AttestationData,
    slot: u64,
    epoch: u64,
) -> Result<(), &'static str> {
    if data.slot != slot {
        return Err("the vote is for another slot");
    }
    if data.index > s.has(Fork::Gloas) as u64 {
        return Err("the vote has a wrong index");
    }
    if data.target.epoch != epoch {
        return Err("the vote's target isn't the slot's epoch");
    }
    // Only the first epoch can be both.
    if data.source.epoch >= data.target.epoch && data.target.epoch != 0 {
        return Err("the vote's source isn't before its target");
    }
    if data.source.epoch > data.target.epoch {
        return Err("the vote's source is after its target");
    }
    Ok(())
}

/// Whether what a payload committee is asked to sign is about this slot. Of the rest, only the
/// node can know.
pub fn check_payload_vote(data: &PayloadAttestationData, slot: u64) -> Result<(), &'static str> {
    if data.slot != slot {
        return Err("it is about the payload of another slot");
    }
    Ok(())
}

/// Whether an aggregate is the one that was asked for: of this vote and this committee alone.
pub fn check_aggregate(
    aggregate: &Attestation,
    data: &AttestationData,
    committee: u64,
) -> Result<(), &'static str> {
    if aggregate.data != *data {
        return Err("the aggregate is of another vote");
    }
    if aggregate.committee_bits.count() != 1 || !aggregate.committee_bits.get(committee as usize) {
        return Err("the aggregate is of another committee");
    }
    if aggregate.aggregation_bits.count() == 0 {
        return Err("nobody signed the aggregate");
    }
    Ok(())
}

pub fn check_contribution(
    contribution: &SyncCommitteeContribution,
    slot: u64,
    subcommittee: u64,
    head: &Root,
) -> Result<(), &'static str> {
    if contribution.slot != slot
        || contribution.subcommittee_index != subcommittee
        || contribution.beacon_block_root != *head
    {
        return Err("the contribution is another one than was asked for");
    }
    if contribution.aggregation_bits.count() == 0 {
        return Err("nobody signed the contribution");
    }
    Ok(())
}

/// A block that a node has made, as it came.
pub struct Contents<'a> {
    pub block: BeaconBlock,
    block_bytes: &'a [u8],
    /// The payload, which is signed on its own from Gloas on.
    pub envelope: Option<ExecutionPayloadEnvelope>,
    envelope_bytes: &'a [u8],
    proofs: &'a [u8],
    blobs: &'a [u8],
}

const CUT: &str = "the node's block is cut short";

fn offset(bytes: &[u8], i: usize) -> Option<usize> {
    let start = i.checked_mul(OFFSET)?;
    let bytes = bytes.get(start..start.checked_add(OFFSET)?)?;
    let bytes = <[u8; OFFSET]>::try_from(bytes).ok()?;
    Some(u32::from_le_bytes(bytes) as usize)
}

/// Something signed in SSZ, of which the bytes are known. It starts with its place, and the
/// signature.
fn signed(message: &[u8], seal: &Seal) -> Vec<u8> {
    let signature = seal.bytes();
    let head = OFFSET.saturating_add(signature.len());
    let mut out = Vec::with_capacity(head.saturating_add(message.len()));
    out.extend_from_slice(&(head as u32).to_le_bytes());
    out.extend_from_slice(signature);
    out.extend_from_slice(message);
    out
}

impl<'a> Contents<'a> {
    /// Reads a block, from Gloas on its payload, the proofs for its blobs, and the blobs, as
    /// they are since Deneb. The proofs and the blobs aren't looked at, since the node just
    /// wants them back.
    pub fn read(s: &Spec, bytes: &'a [u8]) -> Result<Contents<'a>, &'static str> {
        let is_late = s.has(Fork::Gloas);
        let count = if is_late { 4 } else { 3 };
        let block = offset(bytes, 0).ok_or(CUT)?;
        if block != OFFSET.saturating_mul(count) {
            return Err("the node's block starts at a wrong place");
        }
        let blobs = offset(bytes, count.saturating_sub(1)).ok_or(CUT)?;
        let proofs = offset(bytes, count.saturating_sub(2)).ok_or(CUT)?;
        let after = if is_late {
            offset(bytes, 1).ok_or(CUT)?
        } else {
            proofs
        };
        let block_bytes = bytes.get(block..after).ok_or(CUT)?;
        let envelope_bytes = bytes.get(after..proofs).ok_or(CUT)?;
        let block = BeaconBlock::read(s, block_bytes).map_err(|fault| fault.name())?;
        let envelope = if is_late {
            let read = ExecutionPayloadEnvelope::read(s, envelope_bytes);
            Some(read.map_err(|fault| fault.name())?)
        } else {
            None
        };
        Ok(Contents {
            block,
            block_bytes,
            envelope,
            envelope_bytes,
            proofs: bytes.get(proofs..blobs).ok_or(CUT)?,
            blobs: bytes.get(blobs..).ok_or(CUT)?,
        })
    }

    /// Something signed with the proofs and the blobs after it, as it is published.
    fn with_blobs(&self, signed: &[u8]) -> Vec<u8> {
        let start = OFFSET.saturating_mul(3);
        let proofs = start.saturating_add(signed.len());
        let blobs = proofs.saturating_add(self.proofs.len());
        let mut out = Vec::with_capacity(blobs.saturating_add(self.blobs.len()));
        for place in [start, proofs, blobs] {
            out.extend_from_slice(&(place as u32).to_le_bytes());
        }
        out.extend_from_slice(signed);
        out.extend_from_slice(self.proofs);
        out.extend_from_slice(self.blobs);
        out
    }

    /// The block with its signature, as it is published. Its blobs go with it, or from Gloas
    /// on with the payload.
    pub fn signed(&self, seal: &Seal) -> Vec<u8> {
        let signed = signed(self.block_bytes, seal);
        if self.envelope.is_some() {
            signed
        } else {
            self.with_blobs(&signed)
        }
    }

    /// The payload with its signature and its blobs, as it is published from Gloas on.
    pub fn signed_payload(&self, seal: &Seal) -> Vec<u8> {
        self.with_blobs(&signed(self.envelope_bytes, seal))
    }
}

/// Whether a block reveals what its proposer wants to.
fn reveals(block: &BeaconBlock, reveal: &Reveal) -> bool {
    match reveal {
        Reveal::Signature(signature) => block.body.randao_reveal == *signature,
        Reveal::Secret(proof) => block.body.vrf_reveal == *proof,
    }
}

/// Whether the payload is the one that a block promises, and pays whom it should. It has to be
/// the node's own: that of a builder is for the builder to publish.
fn check_payload(
    s: &Spec,
    block: &BeaconBlock,
    envelope: &ExecutionPayloadEnvelope,
    fee_recipient: &Address,
) -> Result<(), &'static str> {
    let bid = &block.body.signed_execution_payload_bid.message;
    if bid.builder_index != SELF_BUILD || envelope.builder_index != SELF_BUILD {
        return Err("the block's payload is a builder's");
    }
    if bid.value != 0 {
        return Err("the block pays for its own payload");
    }
    let payload = &envelope.payload;
    if payload.fee_recipient != *fee_recipient {
        return Err("the block's fees go to someone else");
    }
    if envelope.beacon_block_root != block.root(s)
        || envelope.parent_beacon_block_root != block.parent_root
        || payload.slot_number != block.slot
        || payload.block_hash != bid.block_hash
        || envelope.execution_requests.root(s) != bid.execution_requests_root
    {
        return Err("the payload isn't the block's");
    }
    Ok(())
}

/// Whether a block is the one that was asked for, and pays whom it should.
pub fn check_block(
    s: &Spec,
    contents: &Contents,
    duty: &BlockDuty,
    reveal: &Reveal,
    fee_recipient: &Address,
) -> Result<(), &'static str> {
    let block = &contents.block;
    if block.slot != duty.slot {
        return Err("the block is for another slot");
    }
    if block.proposer_index != duty.validator_index {
        return Err("the block is another validator's");
    }
    if !reveals(block, reveal) {
        return Err("the block has another randao reveal");
    }
    if s.has(Fork::Gloas) {
        return match &contents.envelope {
            Some(envelope) => check_payload(s, block, envelope, fee_recipient),
            None => Err("the block came without its payload"),
        };
    }
    if s.has(Fork::Bellatrix) && block.body.execution_payload.fee_recipient != *fee_recipient {
        return Err("the block's fees go to someone else");
    }
    Ok(())
}

/// Whether a block with a builder's payload is the one that was asked for. What the builder
/// pays, and to whom, only the builder knows, up to Fulu.
pub fn check_blinded(
    s: &Spec,
    block: &BlindedBeaconBlock,
    duty: &BlockDuty,
    randao: &Signature,
) -> Result<(), &'static str> {
    if !s.has(Fork::Bellatrix) || s.has(Fork::Gloas) {
        return Err("blocks are blinded only from Bellatrix until Fulu");
    }
    if block.slot != duty.slot {
        return Err("the block is for another slot");
    }
    if block.proposer_index != duty.validator_index {
        return Err("the block is another validator's");
    }
    if block.body.randao_reveal != *randao {
        return Err("the block has another randao reveal");
    }
    if block.body.execution_payload_header.block_hash == [0; 32] {
        return Err("the block's payload has no hash");
    }
    Ok(())
}

/// Whether a block that takes a builder's bid is the one that was asked for, and pays whom it
/// should, from Gloas on. The builder publishes the payload.
pub fn check_bid_block(
    s: &Spec,
    block: &BeaconBlock,
    duty: &BlockDuty,
    reveal: &Reveal,
    fee_recipient: &Address,
) -> Result<(), &'static str> {
    if !s.has(Fork::Gloas) {
        return Err("builders bid on the chain only from Gloas on");
    }
    if block.slot != duty.slot {
        return Err("the block is for another slot");
    }
    if block.proposer_index != duty.validator_index {
        return Err("the block is another validator's");
    }
    if !reveals(block, reveal) {
        return Err("the block has another randao reveal");
    }
    let bid = &block.body.signed_execution_payload_bid.message;
    if bid.builder_index == SELF_BUILD {
        return Err("the block came without its payload");
    }
    if bid.slot != block.slot || bid.parent_block_root != block.parent_root {
        return Err("the block's bid is for another block");
    }
    if bid.fee_recipient != *fee_recipient {
        return Err("the block's fees go to someone else");
    }
    Ok(())
}
