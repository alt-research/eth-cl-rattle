// leanXMSS, the signatures of validators and builders from Izar on (EIP-8530).
//
// A key is a Merkle tree over 2^32 one-time keys, and each of those may sign only one
// message. Everything is made of Keccak-256, cut to 20 bytes, and the secrets of SHAKE256.
// The rules are those of `formal/Scheme/Spec.lean` in https://github.com/ethereum/lean-xmss.

mod hash;
mod keys;
mod sign;
mod verify;

pub use keys::{Key, PART, part, parts};
pub use sign::TRIES;
pub use verify::{Signed, leaf_of, verify, which_are_right};

/// The bytes of a hash.
pub const NODE: usize = 20;
/// A public key: a number that makes the key's hashes its own, and the root of the tree.
pub const PUBLIC_KEY: usize = 2 * NODE;
/// What is signed.
pub const MESSAGE: usize = 40;
/// A secret seed, which a key is made from.
pub const SEED: usize = 32;
/// How many levels the tree has above its leaves.
pub const HEIGHT: usize = 32;
/// How many chains of hashes a one-time key has.
pub const CHAINS: usize = 80;
/// The leaf's number, a random number, a value from each chain, and the leaf's path to the
/// root.
pub const SIGNATURE: usize = 4 + NODE + CHAINS * NODE + HEIGHT * NODE;

pub(crate) type Node = [u8; NODE];

#[cfg(test)]
mod tests;
