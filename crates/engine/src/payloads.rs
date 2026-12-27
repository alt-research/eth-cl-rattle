// Payloads and requests read from the JSON of the Engine API, as an execution
// client gives them, or as a test writes its calls.

use json::{Json, hex};
use types::{
    ExecutionPayload, ExecutionRequests, Fork, NewPayloadRequest, Root, Seq, Spec, Ssz,
    Transaction, Withdrawal, encode,
};

/// A number written as `0x` and its digits, with no zeros in front but for
/// zero itself.
fn quantity(value: &Json) -> Option<u64> {
    let digits = big_quantity(value)?;
    if digits.len() > 8 {
        return None;
    }
    let mut number: u64 = 0;
    for byte in digits {
        number = number << 8 | byte as u64;
    }
    Some(number)
}

/// The bytes of a number of any size, with the highest first and none of
/// them zero in front.
pub(crate) fn big_quantity(value: &Json) -> Option<Vec<u8>> {
    let digits = value.text()?.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 64 || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    // An odd count starts with half a byte.
    let mut even = String::from("0x");
    if digits.len() % 2 == 1 {
        even.push('0');
    }
    even.push_str(digits);
    let mut kept = Vec::new();
    for byte in hex(&even)? {
        if !kept.is_empty() || byte != 0 {
            kept.push(byte);
        }
    }
    Some(kept)
}

pub(crate) fn data(value: &Json) -> Option<Vec<u8>> {
    hex(value.text()?)
}

/// Engine DATA is prefixed and byte-aligned. Check the bound before allocating.
pub(crate) fn proof(value: &Json) -> Option<Vec<u8>> {
    let digits = value.text()?.strip_prefix("0x")?;
    if !digits.len().is_multiple_of(2)
        || digits.len() / 2 > types::shape::MAX_DEPENDENCY_PROOF_BYTES as usize
    {
        return None;
    }
    data(value)
}

pub(crate) fn fixed<const N: usize>(value: &Json) -> Option<[u8; N]> {
    <[u8; N]>::try_from(data(value)?.as_slice()).ok()
}

fn field<'a>(value: &'a Json, name: &str) -> Option<&'a Json> {
    value.get(name)
}

pub(crate) fn withdrawal(value: &Json) -> Option<Withdrawal> {
    Some(Withdrawal {
        index: quantity(field(value, "index")?)?,
        validator_index: quantity(field(value, "validatorIndex")?)?,
        address: fixed::<20>(field(value, "address")?)?,
        amount: quantity(field(value, "amount")?)?,
    })
}

/// How many members a payload has in its version of the Engine API.
fn member_count(s: &Spec) -> usize {
    if s.has_8288() {
        20
    } else if s.has(Fork::Gloas) {
        19
    } else if s.has(Fork::Deneb) {
        17
    } else if s.has(Fork::Capella) {
        15
    } else {
        14
    }
}

/// A payload of the fork of `s`, with the members that its version of the
/// Engine API has and no others. Lists longer than the fork allows are refused.
pub fn read_payload(s: &Spec, value: &Json) -> Option<ExecutionPayload> {
    if value.members().len() != member_count(s) {
        return None;
    }
    read_open_payload(s, value)
}

/// The same, but other members are left out. Some execution clients give those
/// of later forks as `null`.
pub(crate) fn read_open_payload(s: &Spec, value: &Json) -> Option<ExecutionPayload> {
    let mut payload = ExecutionPayload::zero(s);
    payload.parent_hash = fixed::<32>(field(value, "parentHash")?)?;
    payload.fee_recipient = fixed::<20>(field(value, "feeRecipient")?)?;
    payload.state_root = fixed::<32>(field(value, "stateRoot")?)?;
    payload.receipts_root = fixed::<32>(field(value, "receiptsRoot")?)?;
    payload.logs_bloom = fixed::<256>(field(value, "logsBloom")?)?;
    payload.prev_randao = fixed::<32>(field(value, "prevRandao")?)?;
    payload.block_number = quantity(field(value, "blockNumber")?)?;
    payload.gas_limit = quantity(field(value, "gasLimit")?)?;
    payload.gas_used = quantity(field(value, "gasUsed")?)?;
    payload.timestamp = quantity(field(value, "timestamp")?)?;
    payload.extra_data = Seq::new(data(field(value, "extraData")?)?);
    // The consensus layer keeps it with the lowest byte first.
    let base_fee = big_quantity(field(value, "baseFeePerGas")?)?;
    for (place, byte) in base_fee.iter().rev().enumerate() {
        *payload.base_fee_per_gas.get_mut(place)? = *byte;
    }
    payload.block_hash = fixed::<32>(field(value, "blockHash")?)?;
    let Json::List(transactions) = field(value, "transactions")? else {
        return None;
    };
    for transaction in transactions {
        payload
            .transactions
            .push(Transaction::new(data(transaction)?));
    }
    if s.has(Fork::Capella) {
        let Json::List(withdrawals) = field(value, "withdrawals")? else {
            return None;
        };
        for item in withdrawals {
            payload.withdrawals.push(withdrawal(item)?);
        }
    }
    if s.has(Fork::Deneb) {
        payload.blob_gas_used = quantity(field(value, "blobGasUsed")?)?;
        payload.excess_blob_gas = quantity(field(value, "excessBlobGas")?)?;
    }
    if s.has(Fork::Gloas) {
        payload.block_access_list = Seq::new(data(field(value, "blockAccessList")?)?);
        payload.slot_number = quantity(field(value, "slotNumber")?)?;
    }
    if s.has_8288() {
        payload.dependency_proof = Seq::new(proof(field(value, "dependencyProof")?)?);
    } else if value.get("dependencyProof").is_some_and(|v| !v.is_null()) {
        return None;
    }
    // Reading its bytes again checks every limit on a list.
    ExecutionPayload::read(s, &encode(s, &payload)).ok()
}

fn read_list<T: Ssz, C: types::Capacity>(
    s: &Spec,
    bytes: &[u8],
    list: &mut Seq<T, C>,
) -> Option<()> {
    let read = Seq::<T, C>::read(s, bytes).ok()?;
    if read.is_empty() {
        return None;
    }
    *list = read;
    Some(())
}

/// Requests as the execution layer lists them: a byte for their kind and
/// then their SSZ, for each kind that has any, in the order of the kinds.
pub fn read_requests(s: &Spec, values: &[Json]) -> Option<ExecutionRequests> {
    let mut requests = ExecutionRequests::zero(s);
    let kinds: u8 = if s.has(Fork::Heze) {
        7
    } else if s.has(Fork::Gloas) {
        5
    } else {
        3
    };
    let mut next: u8 = 0;
    for value in values {
        let bytes = data(value)?;
        let (kind, rest) = bytes.split_first()?;
        if *kind < next || *kind >= kinds {
            return None;
        }
        next = kind.saturating_add(1);
        match kind {
            0 => read_list(s, rest, &mut requests.deposits)?,
            1 => read_list(s, rest, &mut requests.withdrawals)?,
            2 => read_list(s, rest, &mut requests.consolidations)?,
            3 => read_list(s, rest, &mut requests.builder_deposits)?,
            4 => read_list(s, rest, &mut requests.builder_exits)?,
            5 => read_list(s, rest, &mut requests.validator_pq_registrations)?,
            _ => read_list(s, rest, &mut requests.builder_pq_registrations)?,
        }
    }
    Some(requests)
}

/// The parameters of a call of `engine_newPayload`, as the version for the
/// fork of `s` takes them.
pub fn read_new_payload(s: &Spec, parameters: &[Json]) -> Option<NewPayloadRequest> {
    let version = crate::new_payload_version_for(s)?;
    let count = match version {
        1 | 2 => 1,
        3 => 3,
        _ => 4,
    };
    if parameters.len() != count {
        return None;
    }
    let mut request = NewPayloadRequest::zero(s);
    request.execution_payload = read_payload(s, parameters.first()?)?;
    if version >= 3 {
        let Json::List(hashes) = parameters.get(1)? else {
            return None;
        };
        for hash in hashes {
            request.versioned_hashes.push(fixed::<32>(hash)?);
        }
        let root: Root = fixed::<32>(parameters.get(2)?)?;
        request.parent_beacon_block_root = root;
    }
    if version >= 4 {
        let Json::List(requests) = parameters.get(3)? else {
            return None;
        };
        request.execution_requests = read_requests(s, requests)?;
    }
    NewPayloadRequest::read(s, &encode(s, &request)).ok()
}
