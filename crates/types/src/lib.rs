// The containers of the consensus layer, for every fork.
//
// A container has one Rust type, which holds the fields of all forks. `Spec`
// says which of them exist, so that the rest of the client has one code path
// and not one per fork.

pub mod codec;
pub mod compare;
pub mod lists;
pub mod spec;

pub mod beacon;
pub mod builder;
pub mod light;
pub mod network;
pub mod shape;

pub use beacon::*;
pub use codec::{Fault, Ssz, encode};
pub use compare::Difference;
pub use lists::{Bits, Capacity, Memo, Seq, Shape, Tracked};
pub use spec::{FORKS, Fork, Presence, Spec};

pub type Root = [u8; 32];
pub type Pubkey = [u8; 48];
pub type Signature = [u8; 96];
pub type Address = [u8; 20];

/// An epoch that never comes.
pub const FAR_FUTURE: u64 = u64::MAX;

#[cfg(test)]
mod tests;
