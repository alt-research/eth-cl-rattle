// The fork choice: which of the blocks that a node knows is the head of the
// chain.
//
// Votes count for a block and all that it builds on (LMD GHOST), but only
// blocks that agree with what is justified and final can win (Casper FFG).
// From Gloas on, a block and its payload come apart, so the choice is also
// whether the payload was there.

mod ahead;
mod attestations;
mod blocks;
mod checkpoints;
mod confirmation;
mod execution;
mod head;
mod payloads;
mod proposer;
mod prune;
mod resting;
mod store;
#[cfg(test)]
mod tests;
mod tree;

pub use blocks::Begun;
pub use confirmation::FastConfirmation;
pub use execution::{Execution, Verdict};
pub use head::Leaf;
pub use payloads::verify_envelope;
pub use resting::{RESTING, Wanted};
pub use store::{CheckpointState, Entry, Store};
pub use tree::{Node, PayloadStatus};
