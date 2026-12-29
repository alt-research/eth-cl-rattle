// The server side of the Beacon API, without sockets or a clock.
//
// `Connection` takes the bytes of one client, and gives those to send. What it
// answers comes from a `Node`.

mod about;
mod accept;
mod answers;
mod choice;
mod chunks;
mod connection;
#[macro_use]
mod values;
mod blinded;
mod containers;
mod contents;
mod duties;
mod events;
mod explorer;
mod exploring;
mod hosts;
mod ids;
mod light;
mod node;
mod parts;
mod pools;
mod posts;
mod reading;
mod registry;
mod request;
mod response;
mod rewards;
mod settings;
mod state_parts;
mod text;
mod uri;
mod validating;

pub use about::{About, Length, Taken};
pub use answers::{header_of, respond};
pub use connection::{Connection, Passed};
pub use contents::new_block_in_ssz;
pub use events::{Event, HeadChange, NextPayload, Reorg, Topic, Topics};
pub use exploring::{
    AttestationReward, AttestationRewards, BlockRewards, ChoiceNode, Committee, Exploring,
    ForkChoice, IdealReward, Leaf, LightUpdate, Operation, PayloadState, Validity,
};
pub use hosts::{host_names, refuses};
pub use ids::Id;
pub use node::{
    Absence, BlockPlace, ClientVersion, Genesis, Identity, MetaData, Node, Peer, StatePlace,
    Stored, Syncing,
};
pub use parts::Parts;
pub use reading::{FromJson, Misread};
pub use request::{Parsed, Request, parse_request};
pub use response::{Kind, Response};
pub use validating::{
    BlockDuty, CommitteeWish, Duties, Handed, Level, NewBlock, PayloadDuty, Refusal, SignedBlinded,
    SignedContents, SignedEnvelope, SyncDuty, SyncWish, Validating, VoteDuty, Wishes,
};
pub use values::{ToJson, to_json};

#[cfg(test)]
mod tests;
