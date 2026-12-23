// What a validator does, without a clock, sockets, files or keys: when something is due, what
// is signed for it, what has to be on the disk before that, and what a node is asked and told
// over the standard Beacon API. `bin/validator` is the program around it.

pub mod answers;
pub mod bodies;
pub mod builders;
pub mod checks;
pub mod clock;
pub mod doppelganger;
pub mod duties;
pub mod events;
pub mod exits;
mod frames;
pub mod health;
pub mod journal;
pub mod keymanager;
pub mod leaves;
pub mod per_key;
pub mod post_quantum;
mod read;
pub mod remote;
pub mod selections;
pub mod signing;

#[cfg(test)]
mod exit_tests;
#[cfg(test)]
mod leaf_tests;
#[cfg(test)]
mod pq_tests;
#[cfg(test)]
mod tests;
