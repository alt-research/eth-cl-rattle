// The hash functions of the consensus layer, and the one of the execution
// layer, which names its blocks.

pub mod keccak;
// Only Cargo builds this one: see the file.
#[cfg(not(feature = "simd"))]
mod lanes;
pub mod sha256;
// And this one is only in the builds with proofs.
#[cfg(feature = "simd")]
mod vectors;
pub mod wide;
pub mod wide_keccak;

pub use keccak::{keccak256, shake256, shake256_into};
pub use sha256::{Hasher, hmac_sha256, low_word, sha256, sha256_pair};
pub use wide::{sha256_blocks, sha256_level, sha256_pairs};
pub use wide_keccak::keccak256_each;

#[cfg(test)]
mod tests;
