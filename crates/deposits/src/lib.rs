// The tree of all deposits, and the snapshots of it (EIP-4881).

mod tree;

pub use tree::{DEPTH, DepositTree, Snapshot};

#[cfg(test)]
mod tests;
