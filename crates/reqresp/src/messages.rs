// What requests and answers hold.

use crate::protocol::Protocol;
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate, LightClientUpdate,
};
use types::lists::Shape::{List, Vector};
use types::network::{BlobIdentifier, BlobSidecar, DataColumnSidecar, DataColumnsByRootIdentifier};
use types::{
    Bits, Fault, Fork, Root, Seq, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz,
    container, shape, shapes,
};

/// Why a node says goodbye. Those from 128 on are what clients have agreed on, and there
/// may be others.
pub mod goodbye {
    pub const SHUTDOWN: u64 = 1;
    pub const OTHER_NETWORK: u64 = 2;
    pub const FAULT: u64 = 3;
    pub const CANT_VERIFY_NETWORK: u64 = 128;
    pub const TOO_MANY_PEERS: u64 = 129;
    pub const BAD_SCORE: u64 = 250;
    pub const BANNED: u64 = 251;
    pub const BANNED_ADDRESS: u64 = 252;
}

/// The most blocks that one may ask for at a time.
fn most_blocks(s: &Spec) -> u64 {
    if s.has(Fork::Deneb) {
        s.max_request_blocks_deneb
    } else {
        s.max_request_blocks
    }
}

/// The most blobs in a block, as long as they weren't in columns.
fn blobs_per_block(s: &Spec) -> u64 {
    if s.has(Fork::Electra) {
        s.max_blobs_per_block_electra
    } else {
        s.max_blobs_per_block
    }
}

shapes! {
    /// A bit for each subnet with attestations.
    AttestationSubnets(s) = Vector(s.attestation_subnet_count);
    /// A bit for each subnet of the sync committee.
    SyncSubnets(_s) = Vector(4);
    RequestedBlocks(s) = List(most_blocks(s));
    RequestedBlobs(s) = List(s.max_request_blocks_deneb.saturating_mul(blobs_per_block(s)));
    RequestedColumns(s) = List(s.max_request_blocks_deneb);
    RequestedPayloads(s) = List(s.max_request_payloads);
}

container! {
    /// What a node knows of the chain.
    #[derive(Copy)]
    StatusV1 {
        fork_digest: [u8; 4];
        finalized_root: Root;
        finalized_epoch: u64;
        head_root: Root;
        head_slot: u64;
    }
}

container! {
    #[derive(Copy)]
    StatusV2 {
        fork_digest: [u8; 4];
        finalized_root: Root;
        finalized_epoch: u64;
        head_root: Root;
        head_slot: u64;
        /// Since when it has all blocks, and the blobs or columns that go with them.
        earliest_available_slot: u64;
    }
}

container! {
    /// What a node subscribes to.
    MetaDataV2 {
        seq_number: u64;
        attnets: Bits<AttestationSubnets>;
        syncnets: Bits<SyncSubnets>;
    }
}

container! {
    MetaDataV3 {
        seq_number: u64;
        attnets: Bits<AttestationSubnets>;
        syncnets: Bits<SyncSubnets>;
        custody_group_count: u64;
    }
}

container! {
    MetaDataV4 {
        seq_number: u64;
        attnets: Bits<AttestationSubnets>;
        custody_group_count: u64;
    }
}

container! {
    #[derive(Copy)]
    BlocksByRange {
        start_slot: u64;
        count: u64;
        /// Always 1 by now.
        step: u64;
    }
}

container! {
    /// A block and those before it.
    #[derive(Copy)]
    BlocksByHead {
        beacon_root: Root;
        count: u64;
    }
}

container! {
    /// For blobs and for payloads.
    #[derive(Copy)]
    SlotRange {
        start_slot: u64;
        count: u64;
    }
}

container! {
    /// The periods of sync committees from one on.
    #[derive(Copy)]
    LightUpdatesByRange {
        start_period: u64;
        count: u64;
    }
}

container! {
    ColumnsByRange {
        start_slot: u64;
        count: u64;
        columns: Seq<u64, shape::Columns>;
    }
}

pub type BlocksByRoot = Seq<Root, RequestedBlocks>;
pub type BlobIds = Seq<BlobIdentifier, RequestedBlobs>;
pub type ColumnIds = Seq<DataColumnsByRootIdentifier, RequestedColumns>;
pub type PayloadsByRoot = Seq<Root, RequestedPayloads>;

#[derive(Clone, PartialEq)]
pub enum Request {
    StatusV1(StatusV1),
    StatusV2(StatusV2),
    /// Why, as in `goodbye`.
    Goodbye(u64),
    /// The number of the sender's metadata, which goes up when that changes.
    Ping(u64),
    MetaDataV2,
    MetaDataV3,
    MetaDataV4,
    BlocksByRange(BlocksByRange),
    BlocksByRoot(BlocksByRoot),
    BlocksByHead(BlocksByHead),
    BlobsByRange(SlotRange),
    BlobsByRoot(BlobIds),
    ColumnsByRange(ColumnsByRange),
    ColumnsByRoot(ColumnIds),
    PayloadsByRange(SlotRange),
    PayloadsByRoot(PayloadsByRoot),
    /// The root of a block.
    LightBootstrap(Root),
    LightUpdates(LightUpdatesByRange),
    LightFinality,
    LightOptimistic,
}

/// `MAX_REQUEST_LIGHT_CLIENT_UPDATES` of the consensus specs.
pub const MOST_LIGHT_UPDATES: u64 = 128;

impl Request {
    pub fn protocol(&self) -> Protocol {
        match self {
            Request::StatusV1(_) => Protocol::StatusV1,
            Request::StatusV2(_) => Protocol::StatusV2,
            Request::Goodbye(_) => Protocol::Goodbye,
            Request::Ping(_) => Protocol::Ping,
            Request::MetaDataV2 => Protocol::MetaDataV2,
            Request::MetaDataV3 => Protocol::MetaDataV3,
            Request::MetaDataV4 => Protocol::MetaDataV4,
            Request::BlocksByRange(_) => Protocol::BlocksByRange,
            Request::BlocksByRoot(_) => Protocol::BlocksByRoot,
            Request::BlocksByHead(_) => Protocol::BlocksByHead,
            Request::BlobsByRange(_) => Protocol::BlobsByRange,
            Request::BlobsByRoot(_) => Protocol::BlobsByRoot,
            Request::ColumnsByRange(_) => Protocol::ColumnsByRange,
            Request::ColumnsByRoot(_) => Protocol::ColumnsByRoot,
            Request::PayloadsByRange(_) => Protocol::PayloadsByRange,
            Request::PayloadsByRoot(_) => Protocol::PayloadsByRoot,
            Request::LightBootstrap(_) => Protocol::LightBootstrap,
            Request::LightUpdates(_) => Protocol::LightUpdates,
            Request::LightFinality => Protocol::LightFinality,
            Request::LightOptimistic => Protocol::LightOptimistic,
        }
    }

    /// Its SSZ. Asking for metadata takes none.
    pub fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        match self {
            Request::StatusV1(status) => status.write(s, out),
            Request::StatusV2(status) => status.write(s, out),
            Request::Goodbye(reason) => reason.write(s, out),
            Request::Ping(number) => number.write(s, out),
            Request::MetaDataV2
            | Request::MetaDataV3
            | Request::MetaDataV4
            | Request::LightFinality
            | Request::LightOptimistic => {}
            Request::BlocksByRange(range) => range.write(s, out),
            Request::BlocksByRoot(roots) => roots.write(s, out),
            Request::BlocksByHead(head) => head.write(s, out),
            Request::BlobsByRange(range) => range.write(s, out),
            Request::BlobsByRoot(ids) => ids.write(s, out),
            Request::ColumnsByRange(range) => range.write(s, out),
            Request::ColumnsByRoot(ids) => ids.write(s, out),
            Request::PayloadsByRange(range) => range.write(s, out),
            Request::PayloadsByRoot(roots) => roots.write(s, out),
            Request::LightBootstrap(root) => root.write(s, out),
            Request::LightUpdates(range) => range.write(s, out),
        }
    }

    pub fn read(s: &Spec, protocol: Protocol, ssz: &[u8]) -> Result<Request, Fault> {
        Ok(match protocol {
            Protocol::StatusV1 => Request::StatusV1(Ssz::read(s, ssz)?),
            Protocol::StatusV2 => Request::StatusV2(Ssz::read(s, ssz)?),
            Protocol::Goodbye => Request::Goodbye(Ssz::read(s, ssz)?),
            Protocol::Ping => Request::Ping(Ssz::read(s, ssz)?),
            Protocol::MetaDataV2
            | Protocol::MetaDataV3
            | Protocol::MetaDataV4
            | Protocol::LightFinality
            | Protocol::LightOptimistic
                if !ssz.is_empty() =>
            {
                return Err(Fault::Scope);
            }
            Protocol::MetaDataV2 => Request::MetaDataV2,
            Protocol::MetaDataV3 => Request::MetaDataV3,
            Protocol::MetaDataV4 => Request::MetaDataV4,
            Protocol::BlocksByRange => Request::BlocksByRange(Ssz::read(s, ssz)?),
            Protocol::BlocksByRoot => Request::BlocksByRoot(Ssz::read(s, ssz)?),
            Protocol::BlocksByHead => Request::BlocksByHead(Ssz::read(s, ssz)?),
            Protocol::BlobsByRange => Request::BlobsByRange(Ssz::read(s, ssz)?),
            Protocol::BlobsByRoot => Request::BlobsByRoot(Ssz::read(s, ssz)?),
            Protocol::ColumnsByRange => Request::ColumnsByRange(Ssz::read(s, ssz)?),
            Protocol::ColumnsByRoot => Request::ColumnsByRoot(Ssz::read(s, ssz)?),
            Protocol::PayloadsByRange => Request::PayloadsByRange(Ssz::read(s, ssz)?),
            Protocol::PayloadsByRoot => Request::PayloadsByRoot(Ssz::read(s, ssz)?),
            Protocol::LightBootstrap => Request::LightBootstrap(Ssz::read(s, ssz)?),
            Protocol::LightUpdates => Request::LightUpdates(Ssz::read(s, ssz)?),
            Protocol::LightFinality => Request::LightFinality,
            Protocol::LightOptimistic => Request::LightOptimistic,
        })
    }

    /// The most chunks that may answer it. Whoever asks for more than is allowed gets as
    /// much as is allowed.
    pub fn most_chunks(&self, s: &Spec) -> u64 {
        match self {
            Request::BlocksByRange(range) if range.step != 1 => range.count.min(1),
            Request::BlocksByRange(range) => range.count.min(most_blocks(s)),
            Request::BlocksByRoot(roots) => roots.len() as u64,
            Request::BlocksByHead(head) => head.count.min(s.max_request_blocks_deneb),
            Request::BlobsByRange(range) => {
                let blocks = range.count.min(s.max_request_blocks_deneb);
                blocks.saturating_mul(blobs_per_block(s))
            }
            Request::BlobsByRoot(ids) => ids.len() as u64,
            Request::ColumnsByRange(range) => {
                let blocks = range.count.min(s.max_request_blocks_deneb);
                blocks.saturating_mul(range.columns.len() as u64)
            }
            Request::ColumnsByRoot(ids) => {
                let mut count = 0u64;
                for id in ids.iter() {
                    count = count.saturating_add(id.columns.len() as u64);
                }
                count
            }
            Request::PayloadsByRange(range) => range.count.min(s.max_request_payloads),
            Request::PayloadsByRoot(roots) => roots.len() as u64,
            Request::LightUpdates(range) => range.count.min(MOST_LIGHT_UPDATES),
            _ => 1,
        }
    }
}

/// The data of one chunk.
#[derive(Clone, PartialEq)]
pub enum Answer {
    StatusV1(StatusV1),
    StatusV2(StatusV2),
    Goodbye(u64),
    Ping(u64),
    MetaDataV2(MetaDataV2),
    MetaDataV3(MetaDataV3),
    MetaDataV4(MetaDataV4),
    Block(SignedBeaconBlock),
    Blob(BlobSidecar),
    Column(DataColumnSidecar),
    Payload(SignedExecutionPayloadEnvelope),
    LightBootstrap(LightClientBootstrap),
    LightUpdate(LightClientUpdate),
    LightFinality(LightClientFinalityUpdate),
    LightOptimistic(LightClientOptimisticUpdate),
}

impl Answer {
    pub fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        match self {
            Answer::StatusV1(status) => status.write(s, out),
            Answer::StatusV2(status) => status.write(s, out),
            Answer::Goodbye(reason) => reason.write(s, out),
            Answer::Ping(number) => number.write(s, out),
            Answer::MetaDataV2(data) => data.write(s, out),
            Answer::MetaDataV3(data) => data.write(s, out),
            Answer::MetaDataV4(data) => data.write(s, out),
            Answer::Block(block) => block.write(s, out),
            Answer::Blob(blob) => blob.write(s, out),
            Answer::Column(column) => column.write(s, out),
            Answer::Payload(payload) => payload.write(s, out),
            Answer::LightBootstrap(bootstrap) => bootstrap.write(s, out),
            Answer::LightUpdate(update) => update.write(s, out),
            Answer::LightFinality(update) => update.write(s, out),
            Answer::LightOptimistic(update) => update.write(s, out),
        }
    }

    /// Reads one under the rules of the fork that `s` has.
    pub fn read(s: &Spec, protocol: Protocol, ssz: &[u8]) -> Result<Answer, Fault> {
        Ok(match protocol {
            Protocol::StatusV1 => Answer::StatusV1(Ssz::read(s, ssz)?),
            Protocol::StatusV2 => Answer::StatusV2(Ssz::read(s, ssz)?),
            Protocol::Goodbye => Answer::Goodbye(Ssz::read(s, ssz)?),
            Protocol::Ping => Answer::Ping(Ssz::read(s, ssz)?),
            Protocol::MetaDataV2 => Answer::MetaDataV2(Ssz::read(s, ssz)?),
            Protocol::MetaDataV3 => Answer::MetaDataV3(Ssz::read(s, ssz)?),
            Protocol::MetaDataV4 => Answer::MetaDataV4(Ssz::read(s, ssz)?),
            Protocol::BlocksByRange | Protocol::BlocksByRoot | Protocol::BlocksByHead => {
                Answer::Block(Ssz::read(s, ssz)?)
            }
            Protocol::BlobsByRange | Protocol::BlobsByRoot => Answer::Blob(Ssz::read(s, ssz)?),
            Protocol::ColumnsByRange | Protocol::ColumnsByRoot => {
                Answer::Column(Ssz::read(s, ssz)?)
            }
            Protocol::PayloadsByRange | Protocol::PayloadsByRoot => {
                Answer::Payload(Ssz::read(s, ssz)?)
            }
            Protocol::LightBootstrap => Answer::LightBootstrap(Ssz::read(s, ssz)?),
            Protocol::LightUpdates => Answer::LightUpdate(Ssz::read(s, ssz)?),
            Protocol::LightFinality => Answer::LightFinality(Ssz::read(s, ssz)?),
            Protocol::LightOptimistic => Answer::LightOptimistic(Ssz::read(s, ssz)?),
        })
    }

    /// Whether it can answer a request of some kind.
    pub fn is_for(&self, protocol: Protocol) -> bool {
        match self {
            Answer::StatusV1(_) => protocol == Protocol::StatusV1,
            Answer::StatusV2(_) => protocol == Protocol::StatusV2,
            Answer::Goodbye(_) => protocol == Protocol::Goodbye,
            Answer::Ping(_) => protocol == Protocol::Ping,
            Answer::MetaDataV2(_) => protocol == Protocol::MetaDataV2,
            Answer::MetaDataV3(_) => protocol == Protocol::MetaDataV3,
            Answer::MetaDataV4(_) => protocol == Protocol::MetaDataV4,
            Answer::Block(_) => matches!(
                protocol,
                Protocol::BlocksByRange | Protocol::BlocksByRoot | Protocol::BlocksByHead
            ),
            Answer::Blob(_) => {
                matches!(protocol, Protocol::BlobsByRange | Protocol::BlobsByRoot)
            }
            Answer::Column(_) => {
                matches!(protocol, Protocol::ColumnsByRange | Protocol::ColumnsByRoot)
            }
            Answer::Payload(_) => {
                matches!(
                    protocol,
                    Protocol::PayloadsByRange | Protocol::PayloadsByRoot
                )
            }
            Answer::LightBootstrap(_) => protocol == Protocol::LightBootstrap,
            Answer::LightUpdate(_) => protocol == Protocol::LightUpdates,
            Answer::LightFinality(_) => protocol == Protocol::LightFinality,
            Answer::LightOptimistic(_) => protocol == Protocol::LightOptimistic,
        }
    }

    /// The slot that its fork goes by, if that matters.
    pub fn slot(&self) -> Option<u64> {
        match self {
            Answer::Block(block) => Some(block.message.slot),
            Answer::Blob(blob) => Some(blob.signed_block_header.message.slot),
            // The slot has moved in Gloas, and the place where it isn't is zero.
            Answer::Column(column) => {
                Some(column.slot.max(column.signed_block_header.message.slot))
            }
            Answer::Payload(payload) => Some(payload.message.payload.slot_number),
            // Their fork is that of the header that they are about, which may be older than
            // that of the signatures.
            Answer::LightBootstrap(bootstrap) => Some(bootstrap.header.beacon.slot),
            Answer::LightUpdate(update) => Some(update.attested_header.beacon.slot),
            Answer::LightFinality(update) => Some(update.attested_header.beacon.slot),
            Answer::LightOptimistic(update) => Some(update.attested_header.beacon.slot),
            _ => None,
        }
    }
}
