// A payload that an execution client built for a block, and what goes with it.

use crate::answers::{EngineError, result};
use crate::payloads::{big_quantity, data, fixed, read_open_payload, read_requests};
use json::Json;
use types::{ExecutionPayload, ExecutionRequests, Fork, Pubkey, Spec, Ssz};

/// The blobs of a payload.
#[derive(Clone, PartialEq, Default)]
pub struct BlobsBundle {
    pub commitments: Vec<Pubkey>,
    /// One for each blob until Electra. From Fulu on, one for each cell of the
    /// first blob, then those of the second, and so on.
    pub proofs: Vec<Pubkey>,
    pub blobs: Vec<Vec<u8>>,
}

/// The answer to `engine_getPayload`.
#[derive(Clone, PartialEq)]
pub struct BuiltPayload {
    pub payload: ExecutionPayload,
    /// What the fee recipient gets, in wei, with the highest byte first. Zero in
    /// Bellatrix, whose version doesn't say it.
    pub value: [u8; 32],
    /// From Deneb on.
    pub blobs: BlobsBundle,
    /// From Electra on.
    pub requests: ExecutionRequests,
    /// Whether the execution client advises against a builder's payload, since
    /// builders seem to leave some transactions out.
    pub should_override_builder: bool,
}

impl BlobsBundle {
    /// Whether there are as many commitments and proofs as the blobs need.
    pub fn has_right_counts(&self, s: &Spec) -> bool {
        let count = self.blobs.len();
        let per_blob = if s.has(Fork::Fulu) {
            s.cells_per_ext_blob as usize
        } else {
            1
        };
        self.commitments.len() == count && Some(self.proofs.len()) == count.checked_mul(per_blob)
    }
}

pub(crate) fn points(value: &Json) -> Option<Vec<Pubkey>> {
    let Json::List(items) = value else {
        return None;
    };
    let mut list = Vec::with_capacity(items.len());
    for item in items {
        list.push(fixed::<48>(item)?);
    }
    Some(list)
}

fn read_bundle(s: &Spec, value: &Json) -> Option<BlobsBundle> {
    let Json::List(items) = value.get("blobs")? else {
        return None;
    };
    let size = s.field_elements_per_blob.checked_mul(32)?;
    let mut blobs = Vec::with_capacity(items.len());
    for item in items {
        let blob = data(item)?;
        if blob.len() as u64 != size {
            return None;
        }
        blobs.push(blob);
    }
    let bundle = BlobsBundle {
        commitments: points(value.get("commitments")?)?,
        proofs: points(value.get("proofs")?)?,
        blobs,
    };
    if bundle.has_right_counts(s) {
        Some(bundle)
    } else {
        None
    }
}

/// A number of up to 256 bits, with the highest byte first.
fn wide(value: &Json) -> Option<[u8; 32]> {
    let mut number = [0; 32];
    for (byte, place) in big_quantity(value)?
        .iter()
        .rev()
        .zip(number.iter_mut().rev())
    {
        *place = *byte;
    }
    Some(number)
}

/// Reads the answer to `engine_getPayload` in the version for the fork of `s`,
/// which has to be that of the payload's slot.
pub fn read_built_payload(s: &Spec, text: &[u8]) -> Result<BuiltPayload, EngineError> {
    let result = result(text)?;
    let version = match crate::get_payload_version(s.fork) {
        Some(version) => version,
        None => return Err(EngineError::Answer("the fork has no such payloads")),
    };
    let payload = if version == 1 {
        read_open_payload(s, &result)
    } else {
        match result.get("executionPayload") {
            Some(value) => read_open_payload(s, value),
            None => None,
        }
    };
    let Some(payload) = payload else {
        return Err(EngineError::Answer("its payload can't be read"));
    };
    let mut built = BuiltPayload {
        payload,
        value: [0; 32],
        blobs: BlobsBundle::default(),
        requests: ExecutionRequests::zero(s),
        should_override_builder: false,
    };
    if version >= 2 {
        let value = match result.get("blockValue") {
            Some(value) => wide(value),
            None => None,
        };
        built.value = match value {
            Some(value) => value,
            None => return Err(EngineError::Answer("its blockValue can't be read")),
        };
    }
    if version >= 3 {
        let bundle = match result.get("blobsBundle") {
            Some(value) => read_bundle(s, value),
            None => None,
        };
        built.blobs = match bundle {
            Some(bundle) => bundle,
            None => return Err(EngineError::Answer("its blobsBundle can't be read")),
        };
        // It's only advice, so a payload without it is still good.
        built.should_override_builder = match result.get("shouldOverrideBuilder") {
            Some(value) => value.is_true(),
            None => false,
        };
    }
    if version >= 4 {
        let requests = match result.get("executionRequests") {
            Some(Json::List(items)) => read_requests(s, items),
            _ => None,
        };
        built.requests = match requests {
            Some(requests) => requests,
            None => return Err(EngineError::Answer("its executionRequests can't be read")),
        };
    }
    Ok(built)
}
