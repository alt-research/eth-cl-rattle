// What the thread with the network and the thread with the chain tell each other. The
// network never waits for the chain, which may wait for the execution client.

use super::Share;
use beacon_api::{MetaData, Peer};
use gossip::Topic;
use gossipsub::{MessageId, Verdict};
use peers::{Ask, Fault};
use reqresp::{Answer, Request, StatusV2};
use types::Fork;

/// What has happened on the network. Nodes go by numbers, and each connection has a new
/// one.
pub enum Event {
    /// This node's record, whenever it changes.
    Record(String),
    /// What this node says of itself, whenever that changes.
    MetaData(MetaData),
    /// A node that is on the same chain, before its first status.
    Met(u64, Peer),
    /// What a node on the same chain has, and which columns it keeps.
    Status(u64, StatusV2, Vec<u64>),
    Gone(u64),
    /// A message of gossip, which waits for a verdict.
    Message {
        id: MessageId,
        topic: Topic,
        /// The fork that the topic is for.
        fork: Fork,
        /// The number of the node that sent it, or zero if that is gone.
        from: u64,
        data: Vec<u8>,
    },
    /// A part of the answer to a request.
    Part {
        number: u64,
        from: u64,
        answer: Answer,
    },
    /// The end of an answer, and whether it went well.
    End(u64, bool),
    /// A node wants blocks or columns. The stream is where the answer goes. It ends with the chunk
    /// with which it has `most` bytes, since that is what there is room for.
    Asked {
        peer: u64,
        stream: u32,
        request: Request,
        most: usize,
    },
    /// How many nodes here are in each subnet of votes, of the sync committee and of
    /// columns.
    SubnetPeers(Vec<(Topic, usize)>),
    /// The columns that this node checks and keeps now, after it has said that it keeps more
    /// groups.
    Columns(Share),
    /// The network has stopped.
    Failed(String),
}

/// What the network has to do.
pub enum Order {
    /// What this node has. The network fills in the digest of the fork.
    Status(StatusV2),
    /// Whether to join the topics.
    Follow(bool),
    Ask(Ask),
    Verdict(MessageId, Verdict),
    Blame(u64, Fault),
    /// Sends a message of this node's own to the others. `data` is its SSZ, and the epoch
    /// decides about the topic's fork.
    Publish {
        topic: Topic,
        epoch: u64,
        data: Vec<u8>,
    },
    /// The subnets that validators here need now, with one bit for each. Those that every
    /// node keeps come on top.
    Subnets {
        votes: u64,
        sync: u8,
    },
    /// The validators here need so many custody groups, which is more than before.
    Custody(u64),
    /// A whole answer, as chunks.
    Answer {
        peer: u64,
        stream: u32,
        chunks: Vec<Vec<u8>>,
    },
}
