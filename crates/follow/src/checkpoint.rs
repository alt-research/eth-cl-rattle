// The state and the block to start from.

use transition::{Outcome, check_state, ensure};
use types::{BeaconBlock, BeaconState, Fork, Root, SignedBeaconBlock, Spec, Ssz};

/// The root of the last block in a state.
pub fn last_block(s: &Spec, state: &BeaconState) -> Root {
    let mut header = state.latest_block_header;
    // The next slot would fill this in.
    if header.state_root == [0; 32] {
        header.state_root = state.root(s);
    }
    header.root(s)
}

/// The block of a network's genesis, which nobody signed: it is empty but for the root of
/// its state, and from Gloas on for the bid that the state has.
pub fn genesis_block(s: &Spec, state: &BeaconState) -> Outcome<SignedBeaconBlock> {
    ensure(state.slot == 0, "the state isn't that of the genesis")?;
    let mut signed = SignedBeaconBlock::zero(s);
    signed.message = BeaconBlock {
        state_root: state.root(s),
        ..BeaconBlock::zero(s)
    };
    if s.has(Fork::Gloas) {
        let bid = &mut signed.message.body.signed_execution_payload_bid;
        bid.message = state.latest_execution_payload_bid.clone();
    }
    ensure(
        signed.message.root(s) == last_block(s, state),
        "the genesis isn't that of a block",
    )?;
    Ok(signed)
}

/// Whether a state can be the start of a network's chain. Only the user can know whether
/// the node that it came from is right.
pub fn check_checkpoint(
    s: &Spec,
    state: &BeaconState,
    genesis_time: u64,
    genesis_validators_root: &Root,
) -> Outcome {
    check_state(s, state)?;
    ensure(
        state.genesis_time == genesis_time
            && state.genesis_validators_root == *genesis_validators_root,
        "the state is of another network",
    )?;
    ensure(!state.validators.is_empty(), "the state has no validators")
}
