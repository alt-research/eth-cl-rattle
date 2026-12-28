// The bodies of payloads that an execution client keeps: their transactions, withdrawals and
// block access list. A node that keeps a final payload without its transactions and
// withdrawals asks for them again when another node wants the payload.

use crate::answers::{EngineError, result};
use crate::calls::call;
use crate::payloads::{data, withdrawal};
use json::{Json, to_hex};
use types::shape::{BlockAccessList, Transactions, Withdrawals};
use types::{ExecutionPayload, Root, Seq, Spec, Ssz, Transaction, Withdrawal, encode};

/// The version that has the block access list too, which payloads have from Gloas on
/// (EIP-7928).
pub const GET_BODIES: &str = "engine_getPayloadBodiesByHashV2";

/// The version for the payloads in blocks from before Gloas, which more clients have.
pub const GET_OLD_BODIES: &str = "engine_getPayloadBodiesByHashV1";

/// The most hashes in one call that every execution client has to take.
pub const MOST_BODIES: usize = 32;

/// What a payload has beside its header.
#[derive(Clone, PartialEq)]
pub struct Body {
    pub transactions: Seq<Transaction, Transactions>,
    pub withdrawals: Seq<Withdrawal, Withdrawals>,
    pub block_access_list: Seq<u8, BlockAccessList>,
}

impl Body {
    /// A payload's own.
    pub fn of(payload: &ExecutionPayload) -> Body {
        Body {
            transactions: payload.transactions.clone(),
            withdrawals: payload.withdrawals.clone(),
            block_access_list: payload.block_access_list.clone(),
        }
    }

    /// Puts it into a payload, in place of the transactions and withdrawals that this had. A
    /// block access list that the payload has stays: execution clients only keep those of
    /// blocks that they ran themselves, and not for long.
    pub fn fill(self, payload: &mut ExecutionPayload) {
        payload.transactions = self.transactions;
        payload.withdrawals = self.withdrawals;
        if payload.block_access_list.is_empty() {
            payload.block_access_list = self.block_access_list;
        }
    }
}

/// Asks for the bodies of payloads by their hashes, with one of the methods above. A client may
/// refuse more than `MOST_BODIES` of them.
pub fn get_bodies(method: &str, hashes: &[Root], id: u64) -> String {
    let mut list = Vec::with_capacity(hashes.len());
    for hash in hashes {
        list.push(Json::Text(to_hex(hash)));
    }
    call(id, method.to_string(), vec![Json::List(list)])
}

/// Reads the answer to a call for `count` hashes, with the rules of `s`. The body of a payload
/// that the client doesn't have is `None`. Whether a body is that of its payload isn't checked.
pub fn read_bodies(
    s: &Spec,
    count: usize,
    answer: &[u8],
) -> Result<Vec<Option<Body>>, EngineError> {
    let Json::List(items) = result(answer)? else {
        return Err(EngineError::Answer("the bodies aren't a list"));
    };
    if items.len() != count {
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
    Some(Body::of(&payload))
}
