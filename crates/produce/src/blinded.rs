// Blocks whose payload a builder has, up to Fulu. The proposer signs a block with only
// the payload's header in it, and the builder then gives the payload. Both blocks have the
// same root, since the header's root is the payload's, so one signature is good for both.

use crate::block::{Produced, Wish, make};
use engine::{BlobsBundle, BuiltPayload};
use pools::Contents;
use transition::{Outcome, Shared, Step, ensure};
use types::builder::{BlindedBeaconBlock, SignedBlindedBeaconBlock, blind, header_of};
use types::{
    BeaconBlock, BeaconState, ExecutionPayload, ExecutionPayloadHeader, ExecutionRequests, Fork,
    Pubkey, Seq, SignedBeaconBlock, Spec, Ssz,
};

/// What a builder offers to put into a block.
#[derive(Clone)]
pub struct Offer {
    pub header: ExecutionPayloadHeader,
    pub commitments: Vec<Pubkey>,
    /// From Electra on.
    pub requests: ExecutionRequests,
}

/// The signed block with the payload that a builder gave. `None` unless that is the payload
/// of the header, so that the signature is good for it too.
pub fn unblind(
    s: &Spec,
    signed: &SignedBlindedBeaconBlock,
    payload: &ExecutionPayload,
) -> Option<SignedBeaconBlock> {
    let blinded = &signed.message;
    if header_of(s, payload).root(s) != blinded.body.execution_payload_header.root(s) {
        return None;
    }
    let body = &blinded.body;
    let mut block = BeaconBlock::zero(s);
    block.slot = blinded.slot;
    block.proposer_index = blinded.proposer_index;
    block.parent_root = blinded.parent_root;
    block.state_root = blinded.state_root;
    let full = &mut block.body;
    full.randao_reveal = body.randao_reveal;
    full.eth1_data = body.eth1_data;
    full.graffiti = body.graffiti;
    full.proposer_slashings = body.proposer_slashings.clone();
    full.attester_slashings = body.attester_slashings.clone();
    full.attestations = body.attestations.clone();
    full.deposits = body.deposits.clone();
    full.voluntary_exits = body.voluntary_exits.clone();
    full.sync_aggregate = body.sync_aggregate.clone();
    full.execution_payload = payload.clone();
    full.bls_to_execution_changes = body.bls_to_execution_changes.clone();
    full.blob_kzg_commitments = body.blob_kzg_commitments.clone();
    full.execution_requests = body.execution_requests.clone();
    Some(SignedBeaconBlock {
        message: block,
        signature: signed.signature,
        pq_signature: Seq::new(Vec::new()),
    })
}

/// A payload that has the header's parts and the withdrawals that the state expects, but no
/// transactions. It lets the state transition check the header.
fn stand_in(header: &ExecutionPayloadHeader, step: &Step) -> Outcome<ExecutionPayload> {
    let mut payload = ExecutionPayload::zero(&step.s);
    payload.parent_hash = header.parent_hash;
    payload.fee_recipient = header.fee_recipient;
    payload.state_root = header.state_root;
    payload.receipts_root = header.receipts_root;
    payload.logs_bloom = header.logs_bloom;
    payload.prev_randao = header.prev_randao;
    payload.block_number = header.block_number;
    payload.gas_limit = header.gas_limit;
    payload.gas_used = header.gas_used;
    payload.timestamp = header.timestamp;
    payload.extra_data = header.extra_data.clone();
    payload.base_fee_per_gas = header.base_fee_per_gas;
    payload.block_hash = header.block_hash;
    payload.blob_gas_used = header.blob_gas_used;
    payload.excess_blob_gas = header.excess_blob_gas;
    if step.s.has(Fork::Capella) {
        payload.withdrawals = Seq::new(step.withdrawals()?);
        ensure(
            payload.withdrawals.root(&step.s) == header.withdrawals_root,
            "a builder's payload has the wrong withdrawals",
        )?;
    }
    Ok(payload)
}

/// Makes a block whose payload a builder has, from Bellatrix until Fulu, as `make_block`
/// does. Gives it blinded, and `Produced` with the state after it, whose block has a
/// payload that only stands in for the builder's and must never be signed.
pub fn make_blinded_block(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    wish: &Wish,
    contents: Contents,
    offer: &Offer,
) -> Outcome<(BlindedBeaconBlock, Produced)> {
    ensure(
        s.has(Fork::Bellatrix) && !s.has(Fork::Gloas),
        "builders' blocks are blinded only from Bellatrix until Fulu",
    )?;
    let mut looked_at = state.clone();
    let step = Step::new(s, &mut looked_at, shared);
    let payload = stand_in(&offer.header, &step)?;
    let built = BuiltPayload {
        payload,
        value: [0; 32],
        blobs: BlobsBundle {
            commitments: offer.commitments.clone(),
            proofs: Vec::new(),
            blobs: Vec::new(),
        },
        requests: offer.requests.clone(),
        should_override_builder: false,
    };
    let produced = make(
        s,
        state,
        step.shared,
        wish,
        contents,
        Some(&built),
        Some(&offer.header),
        None,
    )?;
    let blinded = blind(s, &produced.block, &offer.header);
    Ok((blinded, produced))
}
