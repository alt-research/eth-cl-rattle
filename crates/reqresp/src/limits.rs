// How long requests and answers can be, so that nobody waits for more, or for less.

use crate::messages::{
    BlocksByHead, BlocksByRange, ColumnsByRange, LightUpdatesByRange, MetaDataV2, MetaDataV3,
    MetaDataV4, RequestedBlobs, RequestedBlocks, RequestedColumns, RequestedPayloads, SlotRange,
    StatusV1, StatusV2,
};
use crate::protocol::Protocol;
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate, LightClientUpdate,
};
use types::network::{
    BlobIdentifier, BlobSidecar, Cell, DataColumnSidecar, DataColumnsByRootIdentifier,
};
use types::{
    Attestation, AttesterSlashing, Capacity, Deposit, Fork, ProposerSlashing, Root,
    SignedBeaconBlock, SignedExecutionPayloadEnvelope, SignedVoluntaryExit, Spec, Ssz, encode,
};

/// The offset of a value without a fixed size.
const OFFSET: u64 = 4;

/// The shortest and the longest SSZ that there can be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub least: u64,
    pub most: u64,
}

impl Limits {
    fn exactly(length: u64) -> Limits {
        Limits {
            least: length,
            most: length,
        }
    }

    pub fn allow(&self, length: u64) -> bool {
        self.least <= length && length <= self.most
    }
}

/// The length of a value with nothing in its lists, which is the shortest.
fn shortest<T: Ssz>(s: &Spec) -> u64 {
    match T::fixed_size(s) {
        Some(size) => size as u64,
        None => encode(s, &T::zero(s)).len() as u64,
    }
}

fn fixed<T: Ssz>(s: &Spec) -> Limits {
    Limits::exactly(shortest::<T>(s))
}

/// The most elements of a list.
fn most<C: Capacity>(s: &Spec) -> u64 {
    C::shape(s).limit().unwrap_or(u64::MAX)
}

/// A list with up to `count` elements of a size.
fn list(count: u64, size: u64) -> Limits {
    Limits {
        least: 0,
        most: count.saturating_mul(size),
    }
}

/// The limits of a request. `s` has the fork whose rules apply now.
pub fn request_limits(s: &Spec, protocol: Protocol) -> Limits {
    let root = shortest::<Root>(s);
    let limits = match protocol {
        Protocol::StatusV1 => fixed::<StatusV1>(s),
        Protocol::StatusV2 => fixed::<StatusV2>(s),
        Protocol::Goodbye | Protocol::Ping => fixed::<u64>(s),
        Protocol::MetaDataV2
        | Protocol::MetaDataV3
        | Protocol::MetaDataV4
        | Protocol::LightFinality
        | Protocol::LightOptimistic => Limits::exactly(0),
        Protocol::LightBootstrap => Limits::exactly(root),
        Protocol::LightUpdates => fixed::<LightUpdatesByRange>(s),
        Protocol::BlocksByRange => fixed::<BlocksByRange>(s),
        Protocol::BlocksByHead => fixed::<BlocksByHead>(s),
        Protocol::BlobsByRange | Protocol::PayloadsByRange => fixed::<SlotRange>(s),
        Protocol::BlocksByRoot => list(most::<RequestedBlocks>(s), root),
        Protocol::PayloadsByRoot => list(most::<RequestedPayloads>(s), root),
        Protocol::BlobsByRoot => list(most::<RequestedBlobs>(s), shortest::<BlobIdentifier>(s)),
        Protocol::ColumnsByRange => {
            let least = shortest::<ColumnsByRange>(s);
            Limits {
                least,
                most: s.number_of_columns.saturating_mul(8).saturating_add(least),
            }
        }
        Protocol::ColumnsByRoot => {
            let columns = s.number_of_columns.saturating_mul(8);
            let id = shortest::<DataColumnsByRootIdentifier>(s);
            let id = id.saturating_add(columns).saturating_add(OFFSET);
            list(most::<RequestedColumns>(s), id)
        }
    };
    capped(s, limits)
}

/// The limits of one answer from the fork that `s` has, or `None` if that fork has no such
/// data.
pub fn answer_limits(s: &Spec, protocol: Protocol) -> Option<Limits> {
    let limits = match protocol {
        Protocol::StatusV1 => fixed::<StatusV1>(s),
        Protocol::StatusV2 => fixed::<StatusV2>(s),
        Protocol::Goodbye | Protocol::Ping => fixed::<u64>(s),
        Protocol::MetaDataV2 => fixed::<MetaDataV2>(s),
        Protocol::MetaDataV3 => fixed::<MetaDataV3>(s),
        Protocol::MetaDataV4 => fixed::<MetaDataV4>(s),
        Protocol::BlocksByRange | Protocol::BlocksByRoot | Protocol::BlocksByHead => Limits {
            least: shortest::<SignedBeaconBlock>(s),
            most: longest_block(s),
        },
        Protocol::BlobsByRange | Protocol::BlobsByRoot => {
            if s.fork != Fork::Deneb && s.fork != Fork::Electra {
                return None;
            }
            fixed::<BlobSidecar>(s)
        }
        Protocol::ColumnsByRange | Protocol::ColumnsByRoot => {
            if !s.has(Fork::Fulu) {
                return None;
            }
            columns(s)
        }
        Protocol::PayloadsByRange | Protocol::PayloadsByRoot => {
            if !s.has(Fork::Gloas) {
                return None;
            }
            Limits {
                least: shortest::<SignedExecutionPayloadEnvelope>(s),
                most: s.max_payload_size,
            }
        }
        Protocol::LightBootstrap => light::<LightClientBootstrap>(s)?,
        Protocol::LightUpdates => light::<LightClientUpdate>(s)?,
        Protocol::LightFinality => light::<LightClientFinalityUpdate>(s)?,
        Protocol::LightOptimistic => light::<LightClientOptimisticUpdate>(s)?,
    };
    Some(capped(s, limits))
}

/// What light clients get. Its headers have the extra data of a payload, which can be as
/// long as the Engine API lets it be, from Capella on until Gloas.
fn light<T: Ssz>(s: &Spec) -> Option<Limits> {
    if !s.has(Fork::Altair) || s.has(Fork::Izar) {
        return None;
    }
    let least = shortest::<T>(s);
    let most = if s.has(Fork::Capella) && !s.has(Fork::Gloas) {
        least.saturating_add(s.max_extra_data_bytes.saturating_mul(2))
    } else {
        least
    };
    Some(Limits { least, most })
}

fn capped(s: &Spec, limits: Limits) -> Limits {
    Limits {
        least: limits.least,
        most: limits.most.min(s.max_payload_size),
    }
}

/// A block with full lists. From Bellatrix on it can hold any payload.
fn longest_block(s: &Spec) -> u64 {
    if s.has(Fork::Bellatrix) {
        return s.max_payload_size;
    }
    let signers = s.max_validators_per_committee;
    // Each attestation has a bit for each signer, and one more to end the list.
    let attestation = shortest::<Attestation>(s)
        .saturating_sub(1)
        .saturating_add(signers / 8 + 1)
        .saturating_add(OFFSET);
    let slashing = shortest::<AttesterSlashing>(s)
        .saturating_add(signers.saturating_mul(16))
        .saturating_add(OFFSET);
    shortest::<SignedBeaconBlock>(s)
        .saturating_add(full::<ProposerSlashing>(s, s.max_proposer_slashings))
        .saturating_add(s.max_attester_slashings.saturating_mul(slashing))
        .saturating_add(s.max_attestations.saturating_mul(attestation))
        .saturating_add(full::<Deposit>(s, s.max_deposits))
        .saturating_add(full::<SignedVoluntaryExit>(s, s.max_voluntary_exits))
}

fn full<T: Ssz>(s: &Spec, count: u64) -> u64 {
    shortest::<T>(s).saturating_mul(count)
}

/// A column has a cell, a proof and, until Gloas, a commitment for each blob.
fn columns(s: &Spec) -> Limits {
    let mut blobs = s.max_blobs_per_block_electra;
    for (_, most) in s.blob_schedule.iter() {
        blobs = blobs.max(*most);
    }
    let least = shortest::<DataColumnSidecar>(s);
    let cell = shortest::<Cell>(s);
    let points = if s.has(Fork::Gloas) { 48 } else { 96 };
    Limits {
        least,
        most: cell
            .saturating_add(points)
            .saturating_mul(blobs)
            .saturating_add(least),
    }
}
