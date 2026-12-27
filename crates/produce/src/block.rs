// A block from its parts. From Gloas on, its payload comes apart from it (EIP-7732): the
// block only has a bid for it, here always the proposer's own one.

use engine::{BuiltPayload, PayloadAttributes};
use pools::Contents;
use transition::constants::{DOMAIN_RANDAO, INFINITY_SIGNATURE, SELF_BUILD};
use transition::{Outcome, Shared, Step, ensure, has_whole_transactions, is_vrf_proof};
use types::builder::blind;
use types::{
    Address, BeaconBlock, BeaconState, Deposit, Eth1Data, ExecutionPayloadBid,
    ExecutionPayloadEnvelope, ExecutionPayloadHeader, ExecutionRequests, Fork, PqSignature, Reveal,
    Root, Seq, SignedExecutionPayloadBid, Spec, Ssz,
};

/// What the proposer has to say, and what isn't in the pools.
#[derive(Clone)]
pub struct Wish {
    /// With the signature at infinity, the block is made without a check of this. Nobody would
    /// accept it, but it shows what a block would be like. From Izar on, nothing stands for
    /// that.
    pub reveal: Reveal,
    pub graffiti: Root,
    /// The vote on the deposit contract. `None` repeats what the state has, which is
    /// all that is needed once deposits come from the execution layer (EIP-6110).
    pub eth1_data: Option<Eth1Data>,
    /// The deposits that the state still waits for, with their proofs.
    pub deposits: Vec<Deposit>,
    /// What the parent's payload requested, from Gloas on, if the block builds on that
    /// payload. `None` if it builds on the one before.
    pub parent_requests: Option<ExecutionRequests>,
}

/// Which of the contents a block has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kept {
    All,
    /// Those with a wrong signature are left out.
    Signed,
    /// None of them, since they didn't go together.
    Nothing,
}

/// A block that isn't signed yet.
pub struct Produced {
    pub block: BeaconBlock,
    /// The state after it.
    pub state: BeaconState,
    pub kept: Kept,
    /// The payload, which the proposer signs and publishes after the block. From Gloas
    /// on.
    pub envelope: Option<ExecutionPayloadEnvelope>,
}

/// The payload that the next one builds on. The state is as `payload_attributes` needs it.
pub fn parent_hash(step: &Step) -> Root {
    if step.s.has(Fork::Gloas) {
        step.state.latest_block_hash
    } else {
        step.state.latest_execution_payload_header.block_hash
    }
}

/// What an execution client has to know to build the payload of a block for the state's
/// slot. The state is that of the block's parent, moved on to the slot. From Gloas on, it
/// also has to know the parent's payload if the block builds on that, by
/// `Step::apply_parent_execution_payload`.
///
/// `target_gas_limit` is only used from Gloas on.
pub fn payload_attributes(
    step: &Step,
    fee_recipient: &Address,
    target_gas_limit: u64,
) -> Outcome<PayloadAttributes> {
    let state = &step.state;
    let is_missing = step.s.has(Fork::Gloas)
        && state.latest_block_hash != state.latest_execution_payload_bid.block_hash;
    let withdrawals = if is_missing {
        // The balances don't have these any more, but no payload has paid them out.
        state.payload_expected_withdrawals.to_vec()
    } else if step.s.has(Fork::Capella) {
        step.withdrawals()?
    } else {
        Vec::new()
    };
    Ok(PayloadAttributes {
        timestamp: step.time_at(step.state.slot)?,
        prev_randao: step.randao_mix(step.current_epoch())?,
        suggested_fee_recipient: *fee_recipient,
        withdrawals,
        parent_beacon_block_root: step.state.latest_block_header.root(&step.s),
        slot_number: step.state.slot,
        target_gas_limit,
    })
}

/// The bid of a proposer who builds the payload itself. It pays nothing, and nobody has to
/// sign it.
fn own_bid(s: &Spec, slot: u64, parent_root: &Root, built: &BuiltPayload) -> ExecutionPayloadBid {
    let payload = &built.payload;
    ExecutionPayloadBid {
        parent_block_hash: payload.parent_hash,
        parent_block_root: *parent_root,
        block_hash: payload.block_hash,
        prev_randao: payload.prev_randao,
        fee_recipient: payload.fee_recipient,
        gas_limit: payload.gas_limit,
        builder_index: SELF_BUILD,
        slot,
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: Seq::new(built.blobs.commitments.clone()),
        execution_requests_root: built.requests.root(s),
    }
}

/// The payload of a block, for its proposer to sign. The state is the one after the block.
/// Fails if others would refuse the payload, though not for what only an execution client
/// can see: it's better to have no block than one whose payload can't come.
fn own_envelope(
    step: &Step,
    block: &BeaconBlock,
    built: &BuiltPayload,
) -> Outcome<ExecutionPayloadEnvelope> {
    let payload = &built.payload;
    ensure(
        payload.slot_number == block.slot,
        "a payload is for another slot",
    )?;
    ensure(
        payload.timestamp == step.time_at(block.slot)?,
        "a payload has the wrong time",
    )?;
    ensure(
        payload.withdrawals.root(&step.s) == step.state.payload_expected_withdrawals.root(&step.s),
        "a payload has the wrong withdrawals",
    )?;
    ensure(
        has_whole_transactions(payload),
        "a payload has an empty transaction",
    )?;
    Ok(ExecutionPayloadEnvelope {
        payload: payload.clone(),
        execution_requests: built.requests.clone(),
        builder_index: SELF_BUILD,
        beacon_block_root: block.root(&step.s),
        parent_beacon_block_root: block.parent_root,
    })
}

/// The block without its state root.
fn assemble(
    s: &Spec,
    state: &BeaconState,
    proposer: u64,
    wish: &Wish,
    contents: Contents,
    built: Option<&BuiltPayload>,
    bid: Option<&SignedExecutionPayloadBid>,
) -> BeaconBlock {
    let mut block = BeaconBlock::zero(s);
    block.slot = state.slot;
    block.proposer_index = proposer;
    block.parent_root = state.latest_block_header.root(s);
    let body = &mut block.body;
    match &wish.reveal {
        Reveal::Signature(signature) => body.randao_reveal = *signature,
        Reveal::Secret(proof) => body.vrf_reveal = proof.clone(),
    }
    body.eth1_data = match wish.eth1_data {
        Some(vote) => vote,
        None => state.eth1_data,
    };
    body.graffiti = wish.graffiti;
    body.proposer_slashings = Seq::new(contents.proposer_slashings);
    body.attester_slashings = Seq::new(contents.attester_slashings);
    body.attestations = Seq::new(contents.attestations);
    body.deposits = Seq::new(wish.deposits.clone());
    body.voluntary_exits = Seq::new(contents.voluntary_exits);
    body.sync_aggregate = contents.sync_aggregate;
    body.bls_to_execution_changes = Seq::new(contents.bls_to_execution_changes);
    if s.has(Fork::Gloas) {
        body.payload_attestations = Seq::new(contents.payload_attestations);
        if let Some(requests) = &wish.parent_requests {
            body.parent_execution_requests = requests.clone();
        }
        if let Some(bid) = bid {
            body.signed_execution_payload_bid = bid.clone();
        } else if let Some(built) = built {
            body.signed_execution_payload_bid = SignedExecutionPayloadBid {
                message: own_bid(s, block.slot, &block.parent_root, built),
                signature: if s.has(Fork::Izar) {
                    [0; 96]
                } else {
                    INFINITY_SIGNATURE
                },
                // Zeros, from Izar on.
                pq_signature: PqSignature::zero(s),
            };
        }
    } else if let Some(built) = built {
        body.execution_payload = built.payload.clone();
        body.blob_kzg_commitments = Seq::new(built.blobs.commitments.clone());
        body.execution_requests = built.requests.clone();
    }
    block
}

/// Applies the block to a copy of the state, and fills in the root of the result. With a
/// header, the block's payload only stands in for the one that the header is of, and the
/// state is made what that one would give.
fn finish(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    mut block: BeaconBlock,
    kept: Kept,
    built: Option<&BuiltPayload>,
    header: Option<&ExecutionPayloadHeader>,
) -> Outcome<Produced> {
    let mut state = state.clone();
    let mut step = Step::new(s, &mut state, shared);
    step.process_block(&block)?;
    if let Some(header) = header {
        step.state.latest_execution_payload_header = header.clone();
        step.state.latest_block_header.body_root = blind(s, &block, header).body.root(s);
    }
    step.settle()?;
    block.state_root = step.state_root();
    let envelope = match built {
        Some(built) if s.has(Fork::Gloas) => Some(own_envelope(&step, &block, built)?),
        _ => None,
    };
    Ok(Produced {
        block,
        state,
        kept,
        envelope,
    })
}

/// Makes a block for the state's slot. The state is that of the block's parent, moved on
/// to the slot, and `s` has the rules of its fork. There is no payload before the merge.
///
/// The block goes through the whole state transition, so nobody can refuse it for
/// anything but its payload's transactions and blobs. If something from the pools is
/// wrong, a block without it is better than none. With `s.checks_signatures` off, wrong
/// signatures aren't found.
pub fn make_block(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    wish: &Wish,
    contents: Contents,
    built: Option<&BuiltPayload>,
) -> Outcome<Produced> {
    make(s, state, shared, wish, contents, built, None, None)
}

/// Makes a block whose payload a builder has promised by its bid, from Gloas on. The builder
/// publishes the payload after the block, so there is no envelope to sign.
pub fn make_block_with_bid(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    wish: &Wish,
    contents: Contents,
    bid: &SignedExecutionPayloadBid,
) -> Outcome<Produced> {
    ensure(
        s.has(Fork::Gloas),
        "builders bid on the chain only from Gloas on",
    )?;
    ensure(
        bid.message.slot == state.slot && bid.message.builder_index != SELF_BUILD,
        "the bid is for another slot, or isn't a builder's",
    )?;
    make(s, state, shared, wish, contents, None, None, Some(bid))
}

/// The same, where `header` is of the payload that `built` stands in for, or the block takes
/// the bid of a builder.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    wish: &Wish,
    contents: Contents,
    built: Option<&BuiltPayload>,
    header: Option<&ExecutionPayloadHeader>,
    bid: Option<&SignedExecutionPayloadBid>,
) -> Outcome<Produced> {
    // These steps only look, but need a state that they could change.
    let mut looked_at = state.clone();
    let mut step = Step::new(s, &mut looked_at, shared);
    let proposer = step.proposer()?;
    // Nothing is left to try if this is wrong, so it's better to say it at once.
    let is_sample = !s.has(Fork::Izar)
        && matches!(&wish.reveal, Reveal::Signature(signature) if *signature == INFINITY_SIGNATURE);
    expect_revealed(&mut step, &wish.reveal)?;
    if s.has(Fork::Gloas)
        && let Some(requests) = &wish.parent_requests
    {
        // What the pools have is judged after this.
        step.apply_parent_execution_payload(requests)?;
    }

    let mut contents = contents;
    let mut rules = s.clone();
    if is_sample {
        // The block itself would fail for its reveal, so what it has is checked before.
        contents.keep_signed(&mut step);
        rules.checks_signatures = false;
    }
    let s = &rules;
    let block = assemble(s, state, proposer, wish, contents.clone(), built, bid);
    if let Ok(produced) = finish(s, state, step.shared, block, Kept::All, built, header) {
        return Ok(produced);
    }
    let empty = Contents::empty(s);
    if s.checks_signatures && contents != empty {
        let mut signed = contents;
        signed.keep_signed(&mut step);
        let block = assemble(s, state, proposer, wish, signed, built, bid);
        if let Ok(produced) = finish(s, state, step.shared, block, Kept::Signed, built, header) {
            return Ok(produced);
        }
    }
    let block = assemble(s, state, proposer, wish, empty, built, bid);
    finish(s, state, step.shared, block, Kept::Nothing, built, header)
}

/// Refuses a reveal that the proposer of the state's slot didn't make. The signature that
/// stands for none, in a block that only shows what it would be, passes.
fn expect_revealed(step: &mut Step, reveal: &Reveal) -> Outcome<()> {
    let proposer = step.proposer()?;
    let is_revealed = match reveal {
        Reveal::Signature(_) if step.s.has(Fork::Izar) => false,
        Reveal::Signature(signature) => {
            let pubkey = step.validator(proposer)?.pubkey;
            let epoch = step.current_epoch();
            let message = step.message(&epoch, DOMAIN_RANDAO, epoch);
            *signature == INFINITY_SIGNATURE
                || step
                    .expect_signature(&[pubkey], &message, signature)
                    .is_ok()
                    && step.settle().is_ok()
        }
        Reveal::Secret(proof) => {
            step.s.has(Fork::Izar)
                && is_vrf_proof(
                    &step.validator(proposer)?.aside.get().vrf_root,
                    step.state.slot,
                    proof,
                )
        }
    };
    ensure(is_revealed, "the RANDAO reveal is wrong")
}

/// The same check before anything is done for a block, for the state at its slot.
pub fn check_reveal(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    reveal: &Reveal,
) -> Outcome<()> {
    // The step only looks, but needs a state that it could change.
    let mut looked_at = state.clone();
    expect_revealed(&mut Step::new(s, &mut looked_at, shared), reveal)
}
