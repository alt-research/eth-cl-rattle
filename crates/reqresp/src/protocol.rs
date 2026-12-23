// What can be asked for, and what it's called on the network.

use types::Fork;

/// A method and its version.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    StatusV1,
    StatusV2,
    Goodbye,
    Ping,
    MetaDataV2,
    MetaDataV3,
    /// From Izar on, without the subnets of the sync committee.
    MetaDataV4,
    BlocksByRange,
    BlocksByRoot,
    BlocksByHead,
    BlobsByRange,
    BlobsByRoot,
    ColumnsByRange,
    ColumnsByRoot,
    PayloadsByRange,
    PayloadsByRoot,
    /// What a light client starts from, by the root of a block.
    LightBootstrap,
    /// The best update of each period in a range.
    LightUpdates,
    LightFinality,
    LightOptimistic,
}

/// How many there are.
pub const COUNT: usize = 20;

pub const PROTOCOLS: [Protocol; COUNT] = [
    Protocol::StatusV1,
    Protocol::StatusV2,
    Protocol::Goodbye,
    Protocol::Ping,
    Protocol::MetaDataV2,
    Protocol::MetaDataV3,
    Protocol::MetaDataV4,
    Protocol::BlocksByRange,
    Protocol::BlocksByRoot,
    Protocol::BlocksByHead,
    Protocol::BlobsByRange,
    Protocol::BlobsByRoot,
    Protocol::ColumnsByRange,
    Protocol::ColumnsByRoot,
    Protocol::PayloadsByRange,
    Protocol::PayloadsByRoot,
    Protocol::LightBootstrap,
    Protocol::LightUpdates,
    Protocol::LightFinality,
    Protocol::LightOptimistic,
];

impl Protocol {
    /// Its place in `PROTOCOLS`.
    pub fn index(self) -> usize {
        self as usize
    }

    /// The name that nodes agree on when they open a stream.
    pub fn id(self) -> &'static str {
        match self {
            Protocol::StatusV1 => "/eth2/beacon_chain/req/status/1/ssz_snappy",
            Protocol::StatusV2 => "/eth2/beacon_chain/req/status/2/ssz_snappy",
            Protocol::Goodbye => "/eth2/beacon_chain/req/goodbye/1/ssz_snappy",
            Protocol::Ping => "/eth2/beacon_chain/req/ping/1/ssz_snappy",
            Protocol::MetaDataV2 => "/eth2/beacon_chain/req/metadata/2/ssz_snappy",
            Protocol::MetaDataV3 => "/eth2/beacon_chain/req/metadata/3/ssz_snappy",
            Protocol::MetaDataV4 => "/eth2/beacon_chain/req/metadata/4/ssz_snappy",
            Protocol::BlocksByRange => "/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy",
            Protocol::BlocksByRoot => "/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy",
            Protocol::BlocksByHead => "/eth2/beacon_chain/req/beacon_blocks_by_head/1/ssz_snappy",
            Protocol::BlobsByRange => "/eth2/beacon_chain/req/blob_sidecars_by_range/1/ssz_snappy",
            Protocol::BlobsByRoot => "/eth2/beacon_chain/req/blob_sidecars_by_root/1/ssz_snappy",
            Protocol::ColumnsByRange => {
                "/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy"
            }
            Protocol::ColumnsByRoot => {
                "/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy"
            }
            Protocol::PayloadsByRange => {
                "/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy"
            }
            Protocol::PayloadsByRoot => {
                "/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy"
            }
            Protocol::LightBootstrap => {
                "/eth2/beacon_chain/req/light_client_bootstrap/1/ssz_snappy"
            }
            Protocol::LightUpdates => {
                "/eth2/beacon_chain/req/light_client_updates_by_range/1/ssz_snappy"
            }
            Protocol::LightFinality => {
                "/eth2/beacon_chain/req/light_client_finality_update/1/ssz_snappy"
            }
            Protocol::LightOptimistic => {
                "/eth2/beacon_chain/req/light_client_optimistic_update/1/ssz_snappy"
            }
        }
    }

    pub fn from_id(id: &str) -> Option<Protocol> {
        let mut i = 0;
        while i < PROTOCOLS.len() {
            if PROTOCOLS[i].id() == id {
                return Some(PROTOCOLS[i]);
            }
            i += 1;
        }
        None
    }

    /// Whether a node offers this method while a fork's rules apply.
    pub fn is_served(self, fork: Fork) -> bool {
        match self {
            Protocol::Goodbye
            | Protocol::Ping
            | Protocol::BlocksByRange
            | Protocol::BlocksByRoot => true,
            // Both are new in Fulu. But Nimbus asks for no others in the forks before, and
            // leaves a node that doesn't have them.
            Protocol::StatusV2 | Protocol::MetaDataV3 => true,
            // Nor does it harm to have the next one early, or the last one for longer.
            Protocol::MetaDataV4 => true,
            Protocol::StatusV1 => fork < Fork::Gloas,
            Protocol::MetaDataV2 => fork >= Fork::Altair && fork < Fork::Gloas,
            Protocol::BlobsByRange | Protocol::BlobsByRoot => {
                fork >= Fork::Deneb && fork < Fork::Gloas
            }
            Protocol::BlocksByHead | Protocol::ColumnsByRange | Protocol::ColumnsByRoot => {
                fork >= Fork::Fulu
            }
            Protocol::PayloadsByRange | Protocol::PayloadsByRoot => fork >= Fork::Gloas,
            Protocol::LightBootstrap
            | Protocol::LightUpdates
            | Protocol::LightFinality
            | Protocol::LightOptimistic => fork >= Fork::Altair && fork < Fork::Izar,
        }
    }

    /// Whether each answer says which fork it is from.
    pub fn has_context(self) -> bool {
        !matches!(
            self,
            Protocol::StatusV1
                | Protocol::StatusV2
                | Protocol::Goodbye
                | Protocol::Ping
                | Protocol::MetaDataV2
                | Protocol::MetaDataV3
                | Protocol::MetaDataV4
        )
    }
}
