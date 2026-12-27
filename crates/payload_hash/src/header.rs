// The header of an execution block, whose hash is the hash of the block.

use crate::rlp::{put_bytes, put_list, put_number, put_wide_number};
use crate::trie::ordered_root;
use hashes::{keccak256, sha256};
use transition::requests_list;
use types::{ExecutionPayload, ExecutionRequests, Fork, Root, Spec};

/// The hash of an empty list of uncles, which blocks no longer have.
const NO_UNCLES: Root = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

fn withdrawals_root(payload: &ExecutionPayload) -> Root {
    let mut items = Vec::with_capacity(payload.withdrawals.len());
    for withdrawal in payload.withdrawals.iter() {
        let mut fields = Vec::new();
        put_number(withdrawal.index, &mut fields);
        put_number(withdrawal.validator_index, &mut fields);
        put_bytes(&withdrawal.address, &mut fields);
        put_number(withdrawal.amount, &mut fields);
        let mut item = Vec::new();
        put_list(&fields, &mut item);
        items.push(item);
    }
    let mut values: Vec<&[u8]> = Vec::with_capacity(items.len());
    for item in items.iter() {
        values.push(item);
    }
    ordered_root(&values)
}

/// Names all requests of a block (EIP-7685).
fn requests_hash(s: &Spec, requests: &ExecutionRequests) -> Root {
    let mut hashes = Vec::new();
    for request in requests_list(s, requests) {
        hashes.extend_from_slice(&sha256(&request));
    }
    sha256(&hashes)
}

/// The hash of the execution block that a payload belongs to. `s` has the rules
/// of its fork, which say what else counts: the root of the beacon block's
/// parent from Deneb on, and the requests from Electra on.
pub fn block_hash(
    s: &Spec,
    payload: &ExecutionPayload,
    parent_beacon_block_root: &Root,
    requests: &ExecutionRequests,
) -> Root {
    checked_block_hash(s, payload, parent_beacon_block_root, requests).unwrap_or_default()
}

/// Like block_hash, but refuses a transaction with unreadable EIP-8288 dependencies.
/// Use this for comparisons so a decoding failure cannot match even a zero hash.
pub fn checked_block_hash(
    s: &Spec,
    payload: &ExecutionPayload,
    parent_beacon_block_root: &Root,
    requests: &ExecutionRequests,
) -> Option<Root> {
    if payload.dependency_proof.len() as u64 > types::shape::MAX_DEPENDENCY_PROOF_BYTES
        || (!s.has_8288() && !payload.dependency_proof.is_empty())
    {
        return None;
    }
    let mut transactions: Vec<&[u8]> = Vec::with_capacity(payload.transactions.len());
    for transaction in payload.transactions.iter() {
        transactions.push(transaction);
    }
    let mut fields = Vec::new();
    put_bytes(&payload.parent_hash, &mut fields);
    put_bytes(&NO_UNCLES, &mut fields);
    put_bytes(&payload.fee_recipient, &mut fields);
    put_bytes(&payload.state_root, &mut fields);
    put_bytes(&ordered_root(&transactions), &mut fields);
    put_bytes(&payload.receipts_root, &mut fields);
    put_bytes(&payload.logs_bloom, &mut fields);
    // The difficulty.
    put_number(0, &mut fields);
    put_number(payload.block_number, &mut fields);
    put_number(payload.gas_limit, &mut fields);
    put_number(payload.gas_used, &mut fields);
    put_number(payload.timestamp, &mut fields);
    put_bytes(&payload.extra_data, &mut fields);
    put_bytes(&payload.prev_randao, &mut fields);
    // The nonce.
    put_bytes(&[0; 8], &mut fields);
    put_wide_number(&payload.base_fee_per_gas, &mut fields);
    if s.has(Fork::Capella) {
        put_bytes(&withdrawals_root(payload), &mut fields);
    }
    if s.has(Fork::Deneb) {
        put_number(payload.blob_gas_used, &mut fields);
        put_number(payload.excess_blob_gas, &mut fields);
        put_bytes(parent_beacon_block_root, &mut fields);
    }
    if s.has(Fork::Electra) {
        put_bytes(&requests_hash(s, requests), &mut fields);
    }
    if s.has(Fork::Gloas) {
        put_bytes(&keccak256(&payload.block_access_list), &mut fields);
        put_number(payload.slot_number, &mut fields);
    }
    if s.has_8288() {
        put_bytes(&keccak256(&payload.dependency_proof), &mut fields);
        put_bytes(&crate::block_deps_hash(payload)?, &mut fields);
    }
    let mut header = Vec::new();
    put_list(&fields, &mut header);
    Some(keccak256(&header))
}
