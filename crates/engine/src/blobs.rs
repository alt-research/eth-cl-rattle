// The blobs that an execution client has in its pool of transactions. With them, a node needn't
// wait until all columns of a block have come from other nodes.

use crate::answers::{EngineError, result};
use crate::built::{BlobsBundle, points};
use crate::calls::call;
use crate::payloads::data;
use json::{Json, to_hex};
use transition::versioned_hash;
use types::{Pubkey, Spec};

/// The method that gives whole blobs with the proofs of their cells, so from Fulu on.
pub const GET_BLOBS: &str = "engine_getBlobsV2";

/// Asks for the blobs with these commitments.
pub fn get_blobs(commitments: &[Pubkey], id: u64) -> String {
    let mut hashes = Vec::with_capacity(commitments.len());
    for commitment in commitments {
        hashes.push(Json::Text(to_hex(&versioned_hash(commitment))));
    }
    call(id, GET_BLOBS.to_string(), vec![Json::List(hashes)])
}

/// Reads the answer, for a slot with the rules of `s`. `None` if the client lacks one of the
/// blobs. Whether they are those of the commitments isn't checked.
pub fn read_blobs(
    s: &Spec,
    commitments: &[Pubkey],
    answer: &[u8],
) -> Result<Option<BlobsBundle>, EngineError> {
    const UNREADABLE: EngineError = EngineError::Answer("the blobs aren't whole");
    let list = result(answer)?;
    if list.is_null() {
        return Ok(None);
    }
    let Json::List(items) = &list else {
        return Err(UNREADABLE);
    };
    if items.len() != commitments.len() {
        return Err(EngineError::Answer("there aren't as many blobs as asked"));
    }
    let size = s.field_elements_per_blob.checked_mul(32);
    let mut bundle = BlobsBundle {
        commitments: commitments.to_vec(),
        proofs: Vec::new(),
        blobs: Vec::with_capacity(items.len()),
    };
    for item in items {
        // Version 3 has these in the list, and version 2 none.
        if item.is_null() {
            return Ok(None);
        }
        let blob = item.get("blob").and_then(data);
        let proofs = item.get("proofs").and_then(points);
        let (Some(blob), Some(proofs)) = (blob, proofs) else {
            return Err(UNREADABLE);
        };
        if Some(blob.len() as u64) != size || proofs.len() as u64 != s.cells_per_ext_blob {
            return Err(UNREADABLE);
        }
        bundle.blobs.push(blob);
        bundle.proofs.extend_from_slice(&proofs);
    }
    Ok(Some(bundle))
}
