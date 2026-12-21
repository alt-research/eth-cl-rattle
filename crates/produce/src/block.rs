// A block from its parts.

use engine::{BuiltPayload, PayloadAttributes};
use pools::Contents;
use transition::constants::DOMAIN_RANDAO;
use transition::{Outcome, Shared, Step, ensure};
use types::{
    Address, BeaconBlock, BeaconState, Deposit, Eth1Data, Fork, Root, Seq, Signature, Spec, Ssz,
};

/// What the proposer has to say, and what isn't in the pools.
#[derive(Clone)]
pub struct Wish {
    pub randao_reveal: Signature,
    pub graffiti: Root,
    /// The vote on the deposit contract. `None` repeats what the state has, which is
    /// all that is needed once deposits come from the execution layer (EIP-6110).
    pub eth1_data: Option<Eth1Data>,
    /// The deposits that the state still waits for, with their proofs.
    pub deposits: Vec<Deposit>,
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
}

/// What an execution client has to know to build the payload of a block for the state's
/// slot. The state is that of the block's parent, moved on to the slot.
pub fn payload_attributes(step: &Step, fee_recipient: &Address) -> Outcome<PayloadAttributes> {
    let withdrawals = if step.s.has(Fork::Capella) {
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
) -> BeaconBlock {
    let mut block = BeaconBlock::zero(s);
    block.slot = state.slot;
    block.proposer_index = proposer;
    block.parent_root = state.latest_block_header.root(s);
    let body = &mut block.body;
    body.randao_reveal = wish.randao_reveal;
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
    if let Some(built) = built {
        body.execution_payload = built.payload.clone();
        body.blob_kzg_commitments = Seq::new(built.blobs.commitments.clone());
        body.execution_requests = built.requests.clone();
    }
    block
}

/// Applies the block to a copy of the state, and fills in the root of the result.
fn finish(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    mut block: BeaconBlock,
    kept: Kept,
) -> Outcome<Produced> {
    let mut state = state.clone();
    let mut step = Step::new(s, &mut state, shared);
    step.process_block(&block)?;
    step.settle()?;
    block.state_root = step.state_root();
    Ok(Produced { block, state, kept })
}

/// Makes a block for the state's slot, up to Fulu. The state is that of the block's
/// parent, moved on to the slot, and `s` has the rules of its fork. There is no payload
/// before the merge.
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
    ensure(!s.has(Fork::Gloas), "blocks from Gloas on aren't made here")?;
    // These steps only look, but need a state that they could change.
    let mut looked_at = state.clone();
    let mut step = Step::new(s, &mut looked_at, shared);
    let proposer = step.proposer()?;
    // Nothing is left to try if this is wrong, so it's better to say it at once.
    let pubkey = step.validator(proposer)?.pubkey;
    let epoch = step.current_epoch();
    let message = step.message(&epoch, DOMAIN_RANDAO, epoch);
    let is_revealed = step
        .expect_signature(&[pubkey], &message, &wish.randao_reveal)
        .is_ok()
        && step.settle().is_ok();
    ensure(is_revealed, "the RANDAO reveal is wrong")?;

    let block = assemble(s, state, proposer, wish, contents.clone(), built);
    if let Ok(produced) = finish(s, state, step.shared, block, Kept::All) {
        return Ok(produced);
    }
    let empty = Contents::empty(s);
    if s.checks_signatures && contents != empty {
        let mut signed = contents;
        signed.keep_signed(&mut step);
        let block = assemble(s, state, proposer, wish, signed, built);
        if let Ok(produced) = finish(s, state, step.shared, block, Kept::Signed) {
            return Ok(produced);
        }
    }
    let block = assemble(s, state, proposer, wish, empty, built);
    finish(s, state, step.shared, block, Kept::Nothing)
}
