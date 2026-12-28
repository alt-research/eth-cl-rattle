// A connection with one other beacon node: the streams on it, and what they are for.
//
// Bytes come in and go out as they do on the socket, and `News` says what they meant. The
// crate has no socket and no clock, so whoever uses it has to give up on requests and on
// nodes that take too long.

mod link;
mod progress;

pub use link::{LONGEST_RPC, Link, MOST_WAITING, News, RPC_PATIENCE, Reason, Side};
pub use progress::{LEAST, PATIENCE, Progress};

#[cfg(test)]
mod tests;
