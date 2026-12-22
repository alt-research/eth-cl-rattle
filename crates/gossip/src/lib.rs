// Which messages of the gossip network to pass on.
//
// Each kind of message has a method of `Gate` that checks it against what the
// node knows. A message is accepted, ignored if it's of no use now, or rejected
// if whoever sent it broke the rules. The checks that only say whether a
// message is of use come first, and signatures come last, since they cost the
// most.

mod attestations;
mod blocks;
mod clock;
mod gate;
mod light;
mod operations;
mod payloads;
mod seen;
mod sidecars;
mod signed;
mod sync;
mod topics;

pub use gate::{Gate, Refusal, Verdict};
pub use light::{LightSent, has_most_signers};
pub use seen::{Seen, Signed};
pub use signed::{Unsettled, which_are_signed};
pub use topics::Topic;

#[cfg(test)]
mod tests;
