// Following the chain of another node through its Beacon API: what to ask it for, and how
// to start from a checkpoint. Nothing here opens a connection, applies a block or knows
// the time: the program that uses this crate does that.

mod answers;
mod checkpoint;
mod planner;

pub use answers::{Genesis, read_genesis, read_head};
pub use checkpoint::{check_checkpoint, genesis_block, last_block};
pub use planner::{Ask, Block, Place, Planner};

#[cfg(test)]
mod tests;
