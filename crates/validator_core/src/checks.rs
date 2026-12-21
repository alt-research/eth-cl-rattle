// What has to hold of a node's answer before anyone signs it.
//
// A node can be wrong or hostile. The worst that it could do is to have a vote signed for an
// epoch that is far ahead: slashing protection would then refuse every later vote.

use crate::answers::BlockDuty;
use slashing_protection::Root;
use types::network::SyncCommitteeContribution;
use types::{Address, Attestation, AttestationData, BeaconBlock, Fork, Signature, Spec, Ssz};

/// Where an offset in SSZ ends, and three of them.
const OFFSET: usize = 4;
const OFFSETS: usize = 3 * OFFSET;
/// A signed block in SSZ starts with the place of the block, and the signature.
const SIGNED_HEAD: usize = OFFSET + 96;

/// Whether a vote is for this slot, and has the form that all votes have since Electra.
pub fn check_vote(data: &AttestationData, slot: u64, epoch: u64) -> Result<(), &'static str> {
    if data.slot != slot {
        return Err("the vote is for another slot");
    }
    if data.index != 0 {
        return Err("the vote names a committee");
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
    proofs: &'a [u8],
    blobs: &'a [u8],
}

fn offset(bytes: &[u8], i: usize) -> Option<usize> {
    let start = i.checked_mul(OFFSET)?;
    let bytes = bytes.get(start..start.checked_add(OFFSET)?)?;
    let bytes = <[u8; OFFSET]>::try_from(bytes).ok()?;
    Some(u32::from_le_bytes(bytes) as usize)
}

impl<'a> Contents<'a> {
    /// Reads a block, the proofs for its blobs, and the blobs, as they are since Deneb. The
    /// proofs and the blobs aren't looked at, since the node just wants them back.
    pub fn read(s: &Spec, bytes: &'a [u8]) -> Result<Contents<'a>, &'static str> {
        const CUT: &str = "the node's block is cut short";
        let block = offset(bytes, 0).ok_or(CUT)?;
        let proofs = offset(bytes, 1).ok_or(CUT)?;
        let blobs = offset(bytes, 2).ok_or(CUT)?;
        if block != OFFSETS {
            return Err("the node's block starts at a wrong place");
        }
        let block_bytes = bytes.get(block..proofs).ok_or(CUT)?;
        let block = BeaconBlock::read(s, block_bytes).map_err(|fault| fault.name())?;
        Ok(Contents {
            block,
            block_bytes,
            proofs: bytes.get(proofs..blobs).ok_or(CUT)?,
            blobs: bytes.get(blobs..).ok_or(CUT)?,
        })
    }

    /// The same with the signature, as it is published.
    pub fn signed(&self, signature: &Signature) -> Vec<u8> {
        let proofs = OFFSETS
            .saturating_add(SIGNED_HEAD)
            .saturating_add(self.block_bytes.len());
        let blobs = proofs.saturating_add(self.proofs.len());
        let mut out = Vec::with_capacity(blobs.saturating_add(self.blobs.len()));
        for place in [OFFSETS, proofs, blobs] {
            out.extend_from_slice(&(place as u32).to_le_bytes());
        }
        out.extend_from_slice(&(SIGNED_HEAD as u32).to_le_bytes());
        out.extend_from_slice(signature);
        out.extend_from_slice(self.block_bytes);
        out.extend_from_slice(self.proofs);
        out.extend_from_slice(self.blobs);
        out
    }
}

/// Whether a block is the one that was asked for, and pays whom it should.
pub fn check_block(
    s: &Spec,
    block: &BeaconBlock,
    duty: &BlockDuty,
    randao: &Signature,
    fee_recipient: &Address,
) -> Result<(), &'static str> {
    if block.slot != duty.slot {
        return Err("the block is for another slot");
    }
    if block.proposer_index != duty.validator_index {
        return Err("the block is another validator's");
    }
    if block.body.randao_reveal != *randao {
        return Err("the block has another randao reveal");
    }
    if s.has(Fork::Bellatrix) && block.body.execution_payload.fee_recipient != *fee_recipient {
        return Err("the block's fees go to someone else");
    }
    Ok(())
}
