// The hash of an execution block, from its payload. A node can check with it
// that a payload is what its block promised, without the execution layer.

mod header;
mod rlp;
mod trie;

pub use header::block_hash;
pub use trie::ordered_root;
