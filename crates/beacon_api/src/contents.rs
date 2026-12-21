// Blocks with their blobs, as validators and nodes exchange them.

use crate::reading::{FromJson, Misread, number};
use crate::validating::{NewBlock, SignedContents};
use json::Json;
use types::Shape::List;
use types::{BeaconBlock, Fork, Pubkey, Seq, SignedBeaconBlock, Spec, Ssz};
use types::{container, shape, shapes};

shapes! {
    /// One proof for each blob, and since Fulu for each cell.
    ContentsProofs(s) = List(if s.has(Fork::Fulu) {
        s.cells_per_ext_blob.saturating_mul(s.max_blob_commitments_per_block)
    } else {
        s.max_blob_commitments_per_block
    });
    ContentsBlobs(s) = List(s.max_blob_commitments_per_block);
}

type Blob = Seq<u8, shape::Blob>;

container! {
    /// A block to sign.
    BlockContents {
        block: BeaconBlock;
        kzg_proofs: Seq<Pubkey, ContentsProofs>;
        blobs: Seq<Blob, ContentsBlobs>;
    }
}

container! {
    /// A block to publish.
    SignedBlockContents {
        signed_block: SignedBeaconBlock;
        kzg_proofs: Seq<Pubkey, ContentsProofs>;
        blobs: Seq<Blob, ContentsBlobs>;
    }
}

/// Whether the blobs come with the block. Before Deneb there are none, and from Gloas on
/// they go with the payload.
pub(crate) fn has_blobs(fork: Fork) -> bool {
    fork >= Fork::Deneb && fork < Fork::Gloas
}

impl BlockContents {
    pub(crate) fn of(new: NewBlock) -> BlockContents {
        let mut blobs = Vec::with_capacity(new.blobs.len());
        for blob in new.blobs {
            blobs.push(Seq::new(blob));
        }
        BlockContents {
            block: new.block,
            kzg_proofs: Seq::new(new.proofs),
            blobs: Seq::new(blobs),
        }
    }
}

fn signed_contents(s: &Spec, contents: SignedBlockContents) -> SignedContents {
    let mut blobs = Vec::with_capacity(contents.blobs.len());
    for blob in contents.blobs.into_vec() {
        blobs.push(blob.into_vec());
    }
    SignedContents {
        fork: s.fork,
        signed: contents.signed_block,
        proofs: contents.kzg_proofs.into_vec(),
        blobs,
    }
}

fn without_blobs(s: &Spec, signed: SignedBeaconBlock) -> SignedContents {
    SignedContents {
        fork: s.fork,
        signed,
        proofs: Vec::new(),
        blobs: Vec::new(),
    }
}

/// The slot of the block in some JSON, whether blobs come with it or not.
pub(crate) fn slot_in_json(value: &Json) -> Option<u64> {
    let signed = value.get("signed_block").unwrap_or(value);
    number(signed.get("message")?.get("slot")?)
}

/// Reads what is published, with the settings of its fork.
pub(crate) fn contents_from_json(s: &Spec, value: &Json) -> Result<SignedContents, Misread> {
    if has_blobs(s.fork) {
        Ok(signed_contents(
            s,
            SignedBlockContents::from_json(s, value)?,
        ))
    } else {
        Ok(without_blobs(s, SignedBeaconBlock::from_json(s, value)?))
    }
}

fn offset(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(<[u8; 4]>::try_from(bytes).ok()?) as usize)
}

/// The slot of the block in some SSZ, whether blobs come with it or not. A signed block
/// starts with the place of the block and a signature of 96 bytes, and contents with three
/// places.
pub(crate) fn slot_in_ssz(bytes: &[u8]) -> Option<u64> {
    let signed = match offset(bytes, 0)? {
        12 => bytes.get(12..)?,
        _ => bytes,
    };
    let start = offset(signed, 0)?;
    let slot = signed.get(start..start.checked_add(8)?)?;
    Some(u64::from_le_bytes(<[u8; 8]>::try_from(slot).ok()?))
}

/// Reads what is published, with the settings of its fork. `None` if it's something else.
pub(crate) fn contents_from_ssz(s: &Spec, bytes: &[u8]) -> Option<SignedContents> {
    if has_blobs(s.fork) {
        Some(signed_contents(
            s,
            SignedBlockContents::read(s, bytes).ok()?,
        ))
    } else {
        Some(without_blobs(s, SignedBeaconBlock::read(s, bytes).ok()?))
    }
}
