// The hash functions of the consensus layer, and the one of the execution
// layer, which names its blocks.

pub mod keccak;
pub mod sha256;

pub use keccak::keccak256;
pub use sha256::{Hasher, low_word, sha256, sha256_pair};

#[cfg(test)]
mod tests;
