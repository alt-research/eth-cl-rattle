// Where what a light client has to know sits in the hash trees of states and
// blocks, and how the same data looks under the rules of a later fork.

use ssz::merkle::number_chunk;
use ssz::proof::{depth_of, join, progressive_index, root_from_branch, root_from_padded_branch};
use transition::math::divide;
use types::light::{LightClientBootstrap, LightClientHeader, LightClientUpdate};
use types::{
    BeaconBlock, BeaconBlockHeader, BeaconState, ExecutionPayload, ExecutionPayloadHeader, Fork,
    Root, Seq, Spec, Ssz,
};

/// Places of fields in a state. They are the same in all forks.
pub const FINALIZED_CHECKPOINT: usize = 20;
pub const CURRENT_COMMITTEE: usize = 22;
pub const NEXT_COMMITTEE: usize = 23;

/// Where a block's body has its payload until Fulu, as an index.
const PAYLOAD_INDEX: u128 = 16 + 9;
const PAYLOAD_DEPTH: usize = 4;
/// Places of fields.
const PAYLOAD: usize = 9;
const BLOCK_HASH: usize = 12;
const PAYLOAD_BID: usize = 10;
const PARENT_BLOCK_HASH: usize = 0;

pub(crate) fn epoch_of(s: &Spec, slot: u64) -> u64 {
    divide(slot, s.slots_per_epoch)
}

/// The fork whose rules a slot has.
pub(crate) fn fork_of(s: &Spec, slot: u64) -> Fork {
    s.fork_at(epoch_of(s, slot))
}

/// The index of a node's child, the left one for 0 and the right one for 1.
fn child(index: u128, side: u128) -> u128 {
    index.saturating_mul(2).saturating_add(side)
}

/// The index of a field among `count` places next to each other.
fn among(count: u128, place: usize) -> u128 {
    count.saturating_add(place as u128)
}

/// The index of a state's field under the rules of a slot.
pub fn index_of_field(s: &Spec, slot: u64, place: usize) -> u128 {
    let fork = fork_of(s, slot);
    if fork >= Fork::Gloas {
        index_in_progressive(place)
    } else if fork >= Fork::Electra {
        among(64, place)
    } else {
        among(32, place)
    }
}

/// The index of a field of a progressive container. The roots of all fields
/// are on the left, and on the right it says which ones there are.
fn index_in_progressive(place: usize) -> u128 {
    join(2, progressive_index(place as u64)).unwrap_or(2)
}

/// The index of the root of the last final block.
pub fn finalized_index(s: &Spec, slot: u64) -> u128 {
    child(index_of_field(s, slot, FINALIZED_CHECKPOINT), 1)
}

/// The proof of a state's field, from the leaf upward.
pub fn branch_of_field(s: &Spec, state: &BeaconState, place: usize) -> Vec<Root> {
    state.leaves(s).branch(place)
}

/// The proof of the root of the last final block.
pub fn branch_of_finalized_root(s: &Spec, state: &BeaconState) -> Vec<Root> {
    let mut branch = vec![number_chunk(state.finalized_checkpoint.epoch)];
    branch.extend_from_slice(&branch_of_field(s, state, FINALIZED_CHECKPOINT));
    branch
}

/// A branch with zeros before it, up to what an index needs.
pub(crate) fn pad<C>(branch: &[Root], index: u128) -> Seq<Root, C> {
    let missing = depth_of(index).saturating_sub(branch.len());
    let mut padded = vec![[0; 32]; missing];
    padded.extend_from_slice(branch);
    Seq::new(padded)
}

pub(crate) fn is_proved(leaf: &Root, branch: &[Root], index: u128, root: &Root) -> bool {
    root_from_padded_branch(leaf, branch, index) == Some(*root)
}

fn payload_header(s: &Spec, payload: &ExecutionPayload) -> ExecutionPayloadHeader {
    ExecutionPayloadHeader {
        parent_hash: payload.parent_hash,
        fee_recipient: payload.fee_recipient,
        state_root: payload.state_root,
        receipts_root: payload.receipts_root,
        logs_bloom: payload.logs_bloom,
        prev_randao: payload.prev_randao,
        block_number: payload.block_number,
        gas_limit: payload.gas_limit,
        gas_used: payload.gas_used,
        timestamp: payload.timestamp,
        extra_data: payload.extra_data.clone(),
        base_fee_per_gas: payload.base_fee_per_gas,
        block_hash: payload.block_hash,
        transactions_root: payload.transactions.root(s),
        withdrawals_root: payload.withdrawals.root(s),
        blob_gas_used: payload.blob_gas_used,
        excess_blob_gas: payload.excess_blob_gas,
    }
}

/// What a light client gets to know of a block. `s` has the block's fork.
pub fn header_of(s: &Spec, block: &BeaconBlock) -> LightClientHeader {
    let body = block.body.leaves(s);
    let mut header = LightClientHeader::zero(s);
    header.beacon = BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body_root: body.root(),
    };
    if s.has(Fork::Gloas) {
        // Only the parent's payload is known for sure (EIP-7732).
        let bid = &block.body.signed_execution_payload_bid;
        header.execution_block_hash = bid.message.parent_block_hash;
        let mut branch = bid.message.leaves(s).branch(PARENT_BLOCK_HASH);
        branch.extend_from_slice(&bid.leaves(s).branch(0));
        branch.extend_from_slice(&body.branch(PAYLOAD_BID));
        header.execution_branch = Seq::new(branch);
    } else if s.has(Fork::Capella) {
        header.execution = payload_header(s, &block.body.execution_payload);
        header.execution_branch = Seq::new(body.branch(PAYLOAD));
    }
    header
}

/// A header as the rules of a later fork have it. `s` has the fork whose rules
/// it follows now, and `to` the later one.
pub fn header_to(s: &Spec, to: &Spec, header: &LightClientHeader) -> LightClientHeader {
    let mut new = LightClientHeader::zero(to);
    if *header == LightClientHeader::zero(s) {
        return new;
    }
    new.beacon = header.beacon;
    if !s.has(Fork::Capella) {
        return new;
    }
    if s.has(Fork::Gloas) || !to.has(Fork::Gloas) {
        return LightClientHeader {
            beacon: header.beacon,
            execution: header.execution.clone(),
            execution_block_hash: header.execution_block_hash,
            execution_branch: Seq::new(header.execution_branch.to_vec()),
        };
    }
    // From Gloas on, just the block hash is there, with a proof through the
    // old header.
    let fork = fork_of(s, header.beacon.slot);
    if fork >= Fork::Capella {
        new.execution_block_hash = header.execution.block_hash;
        let mut branch = header.execution.leaves(&s.at(fork)).branch(BLOCK_HASH);
        branch.extend_from_slice(&header.execution_branch);
        new.execution_branch = pad(&branch, hash_index(Fork::Gloas));
    }
    new
}

/// Where a body has the hash of its payload's block, or from Gloas on that of
/// its parent's.
fn hash_index(fork: Fork) -> u128 {
    if fork >= Fork::Gloas {
        // The bid comes with a signature. Its message is a progressive
        // container.
        let message = child(index_in_progressive(PAYLOAD_BID), 0);
        join(message, index_in_progressive(PARENT_BLOCK_HASH)).unwrap_or(message)
    } else if fork >= Fork::Deneb {
        PAYLOAD_INDEX * 32 + BLOCK_HASH as u128
    } else {
        PAYLOAD_INDEX * 16 + BLOCK_HASH as u128
    }
}

/// Whether the body of a header's block has the payload that the header says.
pub(crate) fn is_valid_header(s: &Spec, header: &LightClientHeader) -> bool {
    if !s.has(Fork::Capella) {
        return true;
    }
    let fork = fork_of(s, header.beacon.slot);
    if fork < Fork::Capella {
        let zero = LightClientHeader::zero(s);
        return header.execution == zero.execution
            && header.execution_block_hash == zero.execution_block_hash
            && header.execution_branch == zero.execution_branch;
    }
    let (branch, body) = (&header.execution_branch, &header.beacon.body_root);
    if s.has(Fork::Gloas) {
        let hash = &header.execution_block_hash;
        return is_proved(hash, branch, hash_index(fork), body);
    }
    // Blobs came with Deneb.
    let execution = &header.execution;
    let has_blob_gas = execution.blob_gas_used != 0 || execution.excess_blob_gas != 0;
    (fork >= Fork::Deneb || !has_blob_gas)
        && branch.len() == PAYLOAD_DEPTH
        && is_proved(&execution_root(s, header), branch, PAYLOAD_INDEX, body)
}

/// What a header says about its payload: the root of the payload's header, or
/// from Gloas on the hash of the parent's block.
pub fn execution_root(s: &Spec, header: &LightClientHeader) -> Root {
    let fork = fork_of(s, header.beacon.slot);
    if fork < Fork::Capella || !s.has(Fork::Capella) {
        return [0; 32];
    }
    if fork >= Fork::Gloas {
        return header.execution_block_hash;
    }
    let old = s.at(fork);
    if !s.has(Fork::Gloas) {
        return header.execution.root(&old);
    }
    if *header == LightClientHeader::zero(s) {
        return ExecutionPayloadHeader::zero(&old).root(&old);
    }
    // The old header's root is on the way up from the block hash.
    let depth = if fork >= Fork::Deneb { 5 } else { 4 };
    let branch = &header.execution_branch;
    let hash = header.execution_block_hash;
    let end = branch.len().saturating_sub(PAYLOAD_DEPTH);
    let Some(branch) = branch.get(end.saturating_sub(depth)..end) else {
        return hash;
    };
    root_from_branch(&hash, branch, among(1 << depth, BLOCK_HASH)).unwrap_or(hash)
}

/// The deepest place that a fork's rules allow for a state's field.
fn format_index(s: &Spec, place: usize) -> u128 {
    if s.has(Fork::Gloas) {
        index_in_progressive(place)
    } else if s.has(Fork::Electra) {
        among(64, place)
    } else {
        among(32, place)
    }
}

/// A bootstrap as the rules of a later fork have it.
pub fn bootstrap_to(s: &Spec, to: &Spec, old: &LightClientBootstrap) -> LightClientBootstrap {
    LightClientBootstrap {
        header: header_to(s, to, &old.header),
        current_sync_committee: old.current_sync_committee.clone(),
        current_sync_committee_branch: pad(
            &old.current_sync_committee_branch,
            format_index(to, CURRENT_COMMITTEE),
        ),
    }
}

/// An update as the rules of a later fork have it.
pub fn update_to(s: &Spec, to: &Spec, old: &LightClientUpdate) -> LightClientUpdate {
    LightClientUpdate {
        attested_header: header_to(s, to, &old.attested_header),
        next_sync_committee: old.next_sync_committee.clone(),
        next_sync_committee_branch: pad(
            &old.next_sync_committee_branch,
            format_index(to, NEXT_COMMITTEE),
        ),
        finalized_header: header_to(s, to, &old.finalized_header),
        finality_branch: pad(
            &old.finality_branch,
            child(format_index(to, FINALIZED_CHECKPOINT), 1),
        ),
        sync_aggregate: old.sync_aggregate.clone(),
        signature_slot: old.signature_slot,
    }
}
