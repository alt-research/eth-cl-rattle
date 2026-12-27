// Making blocks: from the state before one, what the pools have for it and a payload
// from an execution client, to a block that only its proposer still has to sign, and
// then the blobs that are sent with it.
//
// Nothing here has a clock or opens a connection. `Errand` says when to ask the
// execution client for what, and the program that uses this crate does it.

mod blinded;
mod blobs;
mod block;
mod errand;

pub use blinded::{Offer, make_blinded_block, unblind};
pub use blobs::{
    blob_sidecars, column_sidecars, is_bundle_proved, late_column_sidecars, proved_cells,
    signed_header,
};
pub use block::{
    Kept, Produced, Wish, check_reveal, make_block, make_block_with_bid, parent_hash,
    payload_attributes,
};
pub use errand::{Errand, Next};

#[cfg(test)]
mod tests;
