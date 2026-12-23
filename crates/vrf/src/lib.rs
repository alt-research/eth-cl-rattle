// The tree of a validator's secrets for RANDAO, one for each slot, from Izar on (EIP-8530).
//
// A validator registers the tree's root with its deposit. When it proposes a block, it reveals
// the secret of the block's slot, with the leaf's path to the root: that is its proof. The tree
// is made of SHAKE256 from a seed, as the validator guide of Izar says.

mod tree;

pub use tree::{Tree, leaf, node, parent, part, parts, secret};

/// How many levels the tree has, `VRF_TREE_DEPTH`: one leaf for each slot.
pub const DEPTH: u32 = 32;
/// The height of the parts that a tree is made of, and of its lowest level that is kept.
pub const PART: u32 = 16;
/// The bytes of a secret, a leaf or a node.
pub const NODE: usize = 40;
/// The bytes of a seed, which is secret.
pub const SEED: usize = 32;

pub type Node = [u8; NODE];

#[cfg(test)]
mod tests;
