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
pub mod validator;

pub use beacon::*;
pub use codec::{Fault, Ssz, encode};
pub use compare::Difference;
pub use lists::{Bits, Capacity, Memo, Seq, Shape, Tracked};
pub use spec::{FORKS, Fork, Presence, Spec};
pub use validator::{Aside, EarlyValidator, Extra, PqValidator, Validator};

pub type Root = [u8; 32];
pub type Pubkey = [u8; 48];
pub type Signature = [u8; 96];
/// A leanXMSS key: its public parameter and the root of its tree. From Izar on.
pub type PqPubkey = [u8; 40];
/// A leanXMSS signature, of 2,264 bytes. From Izar on, and empty before.
pub type PqSignature = Seq<u8, shape::PqSignatureSize>;
/// The secret of a slot, and the way from its leaf up to the root of a validator's tree of
/// secrets. From Izar on, and empty before.
pub type VrfProof = Seq<[u8; 40], shape::VrfProofLength>;
pub type Address = [u8; 20];

/// An epoch that never comes.
pub const FAR_FUTURE: u64 = u64::MAX;

#[cfg(test)]
mod tests;
