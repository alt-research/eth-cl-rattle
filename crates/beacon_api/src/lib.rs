// The server side of the Beacon API, without sockets or a clock.
//
// `Connection` takes the bytes of one client, and gives those to send. What it
// answers comes from a `Node`.

mod accept;
mod answers;
mod connection;
#[macro_use]
mod values;
mod containers;
mod events;
mod ids;
mod node;
mod request;
mod response;
mod settings;
mod text;
mod uri;
mod validating;

pub use connection::Connection;
pub use events::{Event, HeadChange, Reorg, Topic, Topics};
pub use ids::Id;
pub use node::{BlockPlace, Genesis, Identity, MetaData, Node, Peer, StatePlace, Stored, Syncing};
pub use request::{Parsed, Request, parse_request};
pub use response::{Kind, Response};
pub use validating::{
    BlockDuty, CommitteeWish, Duties, Handed, NewBlock, Refusal, SignedContents, SyncDuty,
    SyncWish, Validating, VoteDuty,
};
pub use values::{ToJson, to_json};

#[cfg(test)]
mod tests;
