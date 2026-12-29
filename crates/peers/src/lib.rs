// What a node knows of the others: whom to call and whom to leave alone (`Book`), which
// of them are on the same chain (`judge`), and what to ask them for (`Pool`).
//
// There is no clock and no socket here. All times are in milliseconds.

mod area;
mod backfill;
mod book;
mod calls;
mod judge;
mod lines;
mod pace;
mod pool;
mod search;
mod shares;
mod shelf;
mod turns;

pub use area::{Area, is_loopback, is_of_internet};
pub use backfill::{Backfill, Bid, DataKind, Done, Link, Needs, Windows};
pub use book::{Book, Contact, Elsewhere, Fault};
pub use calls::{CallLimits, Calls, Rate};
pub use judge::{is_ahead, judge};
pub use lines::{About, Lines};
pub use pool::{Ask, Blame, Flaw, Pool, Ready};
pub use search::{LOOKUPS, Search};
pub use shares::{OWN, Room, Waiting, without};
pub use shelf::{ReadyPayload, WholePayload};
pub use turns::Turns;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_backfill;
