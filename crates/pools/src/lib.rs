// What came over the network and can go into a block, and the best choice of it
// for one block.
//
// The pools take messages that `gossip` has accepted, so they don't check
// signatures. They have no clock: the caller says when to prune.

mod attestations;
mod bids;
mod contents;
mod operations;
mod payloads;
mod signed_votes;
mod sync;
mod votes;

pub use attestations::Attestations;
pub use bids::Bids;
pub use contents::{Contents, Pools};
pub use operations::{Operations, parts_of};
pub use payloads::PayloadAttestations;
pub use signed_votes::SignedVotes;
pub use sync::SyncSignatures;
pub use votes::{Choice, Group};

#[cfg(test)]
mod tests;
