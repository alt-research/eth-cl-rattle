// The light client: follows the chain by the signatures of a small committee
// that changes about once a day, without any state of its own. And what a full
// node collects to serve such clients.

mod client;
mod collector;
mod places;

pub use client::{Client, is_better};
pub use collector::Collector;
pub use places::{
    CURRENT_COMMITTEE, FINALIZED_CHECKPOINT, NEXT_COMMITTEE, bootstrap_to, branch_of_field,
    branch_of_finalized_root, execution_root, finalized_index, header_of, header_to,
    index_of_field, update_to,
};
