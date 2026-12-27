// The hash of an execution block, from its payload. A node can check with it
// that a payload is what its block promised, without the execution layer.

mod dependencies;
mod header;
mod rlp;
mod trie;

pub use dependencies::block_deps_hash;
pub use header::{block_hash, checked_block_hash};
pub use trie::ordered_root;

#[cfg(test)]
mod tests;
