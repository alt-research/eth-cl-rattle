// What the API needs to know from the node.

use crate::about::{About, Length, Taken};
use crate::events::Topics;
use crate::ids::Id;
use crate::request::Request;
use crate::response::Response;
use json::Json;
use types::{
    BeaconState, Root, SignedBeaconBlock, SignedBeaconBlockHeader, SignedExecutionPayloadEnvelope,
    Spec,
};

/// A value that the node has in memory, or its SSZ from a database. SSZ is sent
/// on as it is.
pub enum Stored<'a, T> {
    Value(&'a T),
    /// One that was made for the request, such as the state of an empty slot.
    Made(Box<T>),
    Encoded(Vec<u8>),
}

/// Why `Node::block` doesn't give a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Absence {
    /// The node doesn't have it.
    Unknown,
    /// It is being put together, and the answer waits for it.
    Coming,
    /// The node has it without the transactions of its payload, and its execution client doesn't
    /// give them.
    Unavailable,
}

/// Where a block is, as fork choice sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockPlace {
    pub root: Root,
    pub slot: u64,
    /// Whether it is an ancestor of the head, or the head itself.
    pub is_canonical: bool,
    pub is_finalized: bool,
    /// Whether an execution client still has to check a payload that it builds on.
    pub is_optimistic: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StatePlace {
    pub root: Root,
    pub slot: u64,
    pub is_finalized: bool,
    pub is_optimistic: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Genesis {
    pub time: u64,
    pub validators_root: Root,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Syncing {
    pub head_slot: u64,
    /// How many slots the head is behind the clock.
    pub distance: u64,
    pub is_syncing: bool,
    pub is_optimistic: bool,
    /// Whether the execution client doesn't answer.
    pub is_execution_offline: bool,
}

/// How the node is known in the network.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Identity {
    /// In base 58.
    pub peer_id: String,
    /// `enr:` and base 64.
    pub enr: String,
    /// Such as `/ip4/1.2.3.4/tcp/9000/p2p/PEER_ID`.
    pub p2p_addresses: Vec<String>,
    pub discovery_addresses: Vec<String>,
    pub metadata: MetaData,
}

/// What the node tells its peers about itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MetaData {
    pub sequence_number: u64,
    /// One bit for each subnet of attestations.
    pub attestation_subnets: [u8; 8],
    /// One bit for each of the four subnets of sync committees.
    pub sync_subnets: u8,
    pub custody_group_count: u64,
}

/// Another node that this one is connected with.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Peer {
    /// In base 58.
    pub peer_id: String,
    /// `enr:` and base 64, if it is known.
    pub enr: Option<String>,
    /// Such as `/ip4/1.2.3.4/tcp/9000`.
    pub address: String,
    /// Whether the other node has dialed this one.
    pub is_inbound: bool,
}

/// A program and its version, as the Engine API has them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ClientVersion {
    /// Two letters.
    pub code: String,
    pub name: String,
    pub version: String,
    /// The first four bytes of the commit's hash, in hexadecimal.
    pub commit: String,
}

/// The node behind the API. Whatever it says is taken as it is.
pub trait Node {
    /// The network's settings. Its fork doesn't matter.
    fn spec(&self) -> &Spec;

    /// The network's configuration file.
    fn config(&self) -> &Json;

    /// Name, version and platform.
    fn version(&self) -> &str;

    /// The execution client, if there is one and it has said what it is.
    fn execution_client(&self) -> Option<ClientVersion> {
        None
    }

    fn identity(&self) -> Identity;

    fn syncing(&self) -> Syncing;

    /// The nodes that this one is connected with.
    fn peers(&self) -> &[Peer];

    /// Whether a text can be the id of a peer, which this crate can't read. If it can't, the
    /// answer is that it is wrong, and not that this peer isn't there.
    fn is_peer_id(&self, _text: &str) -> bool {
        true
    }

    /// `None` as long as the chain's start isn't known.
    fn genesis(&self) -> Option<Genesis>;

    /// `Finalized` is the block at slot 0 until another one is final.
    fn find_block(&self, id: &Id) -> Option<BlockPlace>;

    /// The blocks of a slot, with a parent, or both. All that are known count, not
    /// only canonical ones.
    fn find_blocks(&self, slot: Option<u64>, parent: Option<&Root>) -> Vec<BlockPlace>;

    fn block(&self, root: &Root) -> Option<Stored<'_, SignedBeaconBlock>>;

    /// The header of a block, if the node has it already. Else it is made of the block.
    fn header(&self, _root: &Root) -> Option<&SignedBeaconBlockHeader> {
        None
    }

    /// The payload of a block since Gloas, and whether an execution client still
    /// has to check it.
    fn envelope(&self, root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)>;

    /// Passes a request on to the node, if this is only what a server on another thread knows of
    /// it. Gives the number of the answer, or `None` to have it answered here. It isn't called for
    /// questions that need nothing but what the node says of itself, its settings, its genesis,
    /// and the block that is its head, unless `is_fresh` says that this is old. The node's thread
    /// makes a `Passed` of the request.
    fn pass_on(&mut self, _request: &Request) -> Option<u64> {
        None
    }

    /// Whether what this says of the node and its head is as new as it should be.
    fn is_fresh(&self) -> bool {
        true
    }

    /// Whether the answer with a number comes as soon as the node has its turn, and doesn't
    /// wait for something that takes long.
    fn is_soon(&self, _number: u64) -> bool {
        false
    }

    /// A client gets events of these topics from now on.
    fn has_listener(&mut self, _topics: Topics) {}

    /// Takes over a question that needs a state, or doesn't: `None` has it answered here, with
    /// `find_state` and the others. A node that takes one over can hand the state to another
    /// thread, which calls `respond` there with a node that has just that state.
    fn take_over(&mut self, _request: &Request, _about: &About, _length: Length) -> Option<Taken> {
        None
    }

    /// The answer to a question that was taken over, or `None` while it is being made.
    fn taken_over(&mut self, _number: u64) -> Option<Response> {
        None
    }

    /// Says for which of them clients still wait. The others needn't be answered any more.
    fn still_asked(&mut self, _numbers: &[u64]) {}

    /// `Finalized` and `Justified` are the states at the start of these epochs. A node that
    /// takes over all questions about states needs neither this nor `state`.
    fn find_state(&self, _id: &Id) -> Option<StatePlace> {
        None
    }

    /// The state at a place that `find_state` gave.
    fn state(&self, _place: &StatePlace) -> Option<Stored<'_, BeaconState>> {
        None
    }

    /// Whether a state that `find_state` doesn't find is being made, as an archive makes
    /// old ones. Then the answer waits for it.
    fn is_coming(&self, _id: &Id) -> bool {
        false
    }

    /// The same for the payload of a block that `envelope` doesn't give yet, as a node that
    /// keeps old payloads without their bodies gets those from its execution client.
    fn is_envelope_coming(&self, _root: &Root) -> bool {
        false
    }

    /// The same for a block that `block` doesn't give.
    fn why_no_block(&self, _root: &Root) -> Absence {
        Absence::Unknown
    }
}
