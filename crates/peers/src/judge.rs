// Whether another node is on the same chain, by what it says when it is met.

use reqresp::{StatusV2, goodbye};
use types::Root;

const NO_ROOT: Root = [0; 32];

/// How many slots another node's clock may be ahead.
const SKEW: u64 = 1;

/// Gives the reason for a goodbye if the other node is of no use. `slot` is the one that
/// it is now.
pub fn judge(
    ours: &StatusV2,
    theirs: &StatusV2,
    slot: u64,
    slots_per_epoch: u64,
) -> Result<(), u64> {
    let latest = slot.saturating_add(SKEW);
    let epoch = latest.checked_div(slots_per_epoch).unwrap_or(0);
    if theirs.fork_digest != ours.fork_digest
        || theirs.head_slot > latest
        || theirs.finalized_epoch > epoch
    {
        return Err(goodbye::OTHER_NETWORK);
    }
    // Before anything is final, some nodes send zeros and some the root of the genesis.
    let is_comparable = theirs.finalized_epoch == ours.finalized_epoch
        && ours.finalized_epoch > 0
        && ours.finalized_root != NO_ROOT;
    if is_comparable && theirs.finalized_root != ours.finalized_root {
        return Err(goodbye::OTHER_NETWORK);
    }
    Ok(())
}

/// Whether another node knows of more than this one.
pub fn is_ahead(ours: &StatusV2, theirs: &StatusV2) -> bool {
    theirs.finalized_epoch > ours.finalized_epoch || theirs.head_slot > ours.head_slot
}
