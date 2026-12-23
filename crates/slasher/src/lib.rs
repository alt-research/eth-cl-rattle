// A slasher. It finds validators that signed two blocks for one slot, two votes for one
// target, or a vote that surrounds another, and makes the slashings that prove it. The
// node gives it what it checked, and does what it says on the disk. README.md says why it
// works as it does.

mod cells;
mod config;
mod files;
mod slasher;

pub use config::{Config, MOST_CELLS, MOST_HISTORY};
pub use slasher::{Counts, Finding, MOST_CHUNKS, Outcome, Slasher, Way};

#[cfg(test)]
mod tests;
