// What a node knows of the others: whom to call and whom to leave alone (`Book`), which
// of them are on the same chain (`judge`), and what to ask them for (`Pool`).
//
// There is no clock and no socket here. All times are in milliseconds.

mod backfill;
mod book;
mod judge;
mod pool;
mod search;
mod shelf;

pub use backfill::{Backfill, Bid, DataKind, Done, Link, Needs, Windows};
pub use book::{Book, Contact, Elsewhere, Fault};
pub use judge::{is_ahead, judge};
pub use pool::{Ask, Blame, Flaw, Pool, Ready};
pub use search::{LOOKUPS, Search};
pub use shelf::{PayloadColumns, ReadyPayload, WholePayload};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_backfill;
