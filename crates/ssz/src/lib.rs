// Simple Serialize (SSZ), the encoding and the hash trees of the consensus
// layer, as far as it doesn't depend on a concrete type.

pub mod merkle;
pub mod pages;
pub mod parts;
pub mod proof;
pub mod tree;

pub use merkle::{
    Root, ZERO_ROOT, merkleize, merkleize_progressive, mix_in_length, next_power_of_two,
};
pub use pages::Pages;
pub use proof::{branch_of, is_valid_branch};
pub use ssz_read::Fault;
pub use tree::Tree;

#[cfg(test)]
mod tests;
