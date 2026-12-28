// The state transition: what a slot, an epoch, and a block do to the state.
//
// The rules are those of the consensus specifications. Where a fork changed
// one, the function branches on the fork, so each rule is in one place.

pub mod constants;
pub mod edit;
pub mod math;
pub mod shared;
pub mod shuffle;
pub mod signing;

mod attestations;
mod block;
mod builders;
mod committees;
mod deposits;
mod draws;
mod epoch;
mod exits;
mod genesis;
mod income;
mod izar;
mod justification;
mod orbit;
mod payload;
mod post_quantum;
mod registrations;
mod registry;
mod requests;
mod rewards;
mod rooted;
mod slashings;
mod slots;
mod step;
mod sync_committee;
mod totals;
mod trust;
mod upgrade;
mod validators;
mod votes;
mod weights;
mod withdrawals;

pub use attestations::with_attesters;
pub use block::{has_each_signature, has_few_signatures, slashing_signatures};
pub use committees::Committees;
pub use draws::{Draw, Duties};
pub use genesis::{genesis_state, is_valid_genesis_state};
pub use income::BlockRewards;
pub use math::{Invalid, Outcome, ensure};
pub use payload::{has_whole_transactions, requests_list, versioned_hash};
pub use post_quantum::{PqCheck, is_vrf_proof, legacy_key, legacy_vrf_root};
pub use rewards::{AttestationRewards, Deltas, IdealReward};
pub use rooted::Rooted;
pub use shared::{KeyBatch, Shared};
pub use step::{Step, Unchecked, WRONG_SIGNATURE};
pub use totals::Totals;
pub use trust::check_state;
pub use validators::{is_active, is_slashable_data};
pub use votes::VoteCheck;

#[cfg(test)]
mod tests;
