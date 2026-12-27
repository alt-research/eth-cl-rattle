// The bodies of payloads that an execution client keeps: their transactions, withdrawals and
// block access list. A node that keeps a final payload without its transactions and
// withdrawals asks for them again when another node wants the payload.

use crate::answers::{EngineError, result};
use crate::calls::call;
use crate::payloads::{data, proof, withdrawal};
use json::{Json, to_hex};
use types::shape::{BlockAccessList, Transactions, Withdrawals};
use types::{ExecutionPayload, Root, Seq, Spec, Ssz, Transaction, Withdrawal, encode};

/// The version that has the block access list too, which payloads have from Gloas on
/// (EIP-7928).
pub const GET_BODIES: &str = "engine_getPayloadBodiesByHashV2";

pub const GET_BODIES_V3: &str = "engine_getPayloadBodiesByHashV3";
pub const GET_RANGE: &str = "engine_getPayloadBodiesByRangeV2";
pub const GET_RANGE_V3: &str = "engine_getPayloadBodiesByRangeV3";

pub fn bodies_method(s: &Spec) -> &'static str {
    if s.has_8288() {
        GET_BODIES_V3
    } else {
        GET_BODIES
    }
}

/// The most hashes in one call that every execution client has to take.
pub const MOST_BODIES: usize = 32;

/// What a payload has beside its header.
#[derive(Clone, PartialEq)]
pub struct Body {
    pub transactions: Seq<Transaction, Transactions>,
    pub withdrawals: Seq<Withdrawal, Withdrawals>,
    pub block_access_list: Seq<u8, BlockAccessList>,
    /// None before activation or after pruning. An available empty proof is Some(empty).
    pub dependency_proof: Option<Seq<u8, types::shape::DependencyProof>>,
}

impl Body {
    /// A payload's own.
    pub fn of(payload: &ExecutionPayload) -> Body {
        Body {
            transactions: payload.transactions.clone(),
            withdrawals: payload.withdrawals.clone(),
            block_access_list: payload.block_access_list.clone(),
            dependency_proof: (!payload.dependency_proof.is_empty())
                .then(|| payload.dependency_proof.clone()),
        }
    }

    /// With a known fork even a zero-length V3 proof is available.
    pub fn of_for(s: &Spec, payload: &ExecutionPayload) -> Body {
        let mut body = Self::of(payload);
        if s.has_8288() && body.dependency_proof.is_none() {
            body.dependency_proof = Some(Seq::new(Vec::new()));
        }
        body
    }

    /// Puts it into a payload, in place of the transactions and withdrawals that this had. A
    /// block access list that the payload has stays: execution clients only keep those of
    /// blocks that they ran themselves, and not for long.
    pub fn fill(self, payload: &mut ExecutionPayload) {
        payload.transactions = self.transactions;
        payload.withdrawals = self.withdrawals;
        if payload.dependency_proof.is_empty()
            && let Some(proof) = self.dependency_proof
        {
            payload.dependency_proof = proof;
        }
        if payload.block_access_list.is_empty() {
            payload.block_access_list = self.block_access_list;
        }
    }
}

/// Asks for the bodies of payloads by their hashes. A client may refuse more than
/// `MOST_BODIES` of them.
pub fn get_bodies(hashes: &[Root], id: u64) -> String {
    by_hash(GET_BODIES, hashes, id)
}

pub fn get_bodies_for(s: &Spec, hashes: &[Root], id: u64) -> String {
    by_hash(bodies_method(s), hashes, id)
}

fn by_hash(method: &str, hashes: &[Root], id: u64) -> String {
    let mut list = Vec::with_capacity(hashes.len());
    for hash in hashes {
        list.push(Json::Text(to_hex(hash)));
    }
    call(id, method.to_string(), vec![Json::List(list)])
}

/// A range may end before the requested count at the execution chain head.
pub fn get_bodies_by_range(s: &Spec, start: u64, count: usize, id: u64) -> Option<String> {
    if start == 0 || count == 0 || count > MOST_BODIES {
        return None;
    }
    start.checked_add(count as u64 - 1)?;
    let method = if s.has_8288() {
        GET_RANGE_V3
    } else {
        GET_RANGE
    };
    Some(call(
        id,
        method.to_string(),
        vec![
            Json::Text(format!("{start:#x}")),
            Json::Text(format!("{count:#x}")),
        ],
    ))
}

pub fn read_bodies_by_range(
    s: &Spec,
    count: usize,
    answer: &[u8],
) -> Result<Vec<Option<Body>>, EngineError> {
    if count == 0 || count > MOST_BODIES {
        return Err(EngineError::Answer("invalid body range"));
    }
    read_batch(s, count, answer, true)
}

/// Reads the answer to a call for `count` hashes, with the rules of `s`. The body of a payload
/// that the client doesn't have is `None`. Whether a body is that of its payload isn't checked.
pub fn read_bodies(
    s: &Spec,
    count: usize,
    answer: &[u8],
) -> Result<Vec<Option<Body>>, EngineError> {
    read_batch(s, count, answer, false)
}

fn read_batch(
    s: &Spec,
    count: usize,
    answer: &[u8],
    range: bool,
) -> Result<Vec<Option<Body>>, EngineError> {
    let Json::List(items) = result(answer)? else {
        return Err(EngineError::Answer("the bodies aren't a list"));
    };
    if items.len() > count || (!range && items.len() != count) {
        return Err(EngineError::Answer("there aren't as many bodies as asked"));
    }
    let mut bodies = Vec::with_capacity(items.len());
    for item in &items {
        if item.is_null() {
            bodies.push(None);
        } else {
            match body(s, item) {
                Some(body) => bodies.push(Some(body)),
                None => return Err(EngineError::Answer("a body isn't whole")),
            }
        }
    }
    Ok(bodies)
}

fn body(s: &Spec, value: &Json) -> Option<Body> {
    let Json::List(transactions) = value.get("transactions")? else {
        return None;
    };
    let mut payload = ExecutionPayload::zero(s);
    for transaction in transactions {
        payload
            .transactions
            .push(Transaction::new(data(transaction)?));
    }
    // It is null before Shanghai.
    if let Some(Json::List(withdrawals)) = value.get("withdrawals") {
        for item in withdrawals {
            payload.withdrawals.push(withdrawal(item)?);
        }
    }
    // It is null before Amsterdam, and once the client has pruned it.
    if let Some(list) = value.get("blockAccessList")
        && !list.is_null()
    {
        payload.block_access_list = Seq::new(data(list)?);
    }
    // Reading its bytes again checks every limit on a list.
    let payload = ExecutionPayload::read(s, &encode(s, &payload)).ok()?;
    let mut body = Body::of(&payload);
    body.dependency_proof = if s.has_8288() {
        match value.get("dependencyProof")? {
            Json::Null => None,
            value => Some(Seq::new(proof(value)?)),
        }
    } else {
        None
    };
    Some(body)
}
