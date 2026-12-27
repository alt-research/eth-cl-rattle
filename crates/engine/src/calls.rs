// The calls that the consensus layer makes, as JSON-RPC requests.

use crate::blobs::GET_BLOBS;
use crate::bodies::{GET_BODIES, GET_BODIES_V3, GET_RANGE, GET_RANGE_V3};
use json::{Json, to_hex, write};
use transition::requests_list;
use types::{Address, ExecutionPayload, Fork, NewPayloadRequest, Root, Spec, Withdrawal};

/// What an execution client needs to know to build a payload.
#[derive(Clone, PartialEq)]
pub struct PayloadAttributes {
    /// When the slot of the payload starts, in seconds.
    pub timestamp: u64,
    pub prev_randao: Root,
    pub suggested_fee_recipient: Address,
    /// From Capella on.
    pub withdrawals: Vec<Withdrawal>,
    /// From Deneb on.
    pub parent_beacon_block_root: Root,
    /// From Gloas on (EIP-7843).
    pub slot_number: u64,
    /// The gas limit that the payload should come closer to, from Gloas on.
    pub target_gas_limit: u64,
}

/// How an execution client names a payload that it builds.
pub type PayloadId = [u8; 8];

/// The columns of blobs that this side keeps, with one bit for each.
pub type CustodyColumns = [u8; 16];

/// Puts the numbers of columns together. The lowest bit of the first byte is the
/// first column, as in the lists of bits of the consensus layer.
pub fn custody_columns(columns: &[u64]) -> CustodyColumns {
    let mut bits = [0; 16];
    for column in columns {
        if let Some(byte) = bits.get_mut((*column / 8) as usize) {
            *byte |= 1u8.wrapping_shl((*column % 8) as u32);
        }
    }
    bits
}

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A number as the Engine API writes it: `0x` and its digits, with no zeros in
/// front, but for zero itself.
fn quantity(number: u64) -> Json {
    big_quantity(&number.to_be_bytes())
}

/// A number of any size, from its bytes with the highest first.
fn big_quantity(bytes: &[u8]) -> Json {
    let mut text = String::from("0x");
    let mut has_begun = false;
    for byte in bytes {
        for digit in [*byte >> 4, *byte & 15] {
            has_begun = has_begun || digit != 0;
            if has_begun && let Some(letter) = DIGITS.get(digit as usize) {
                text.push(*letter as char);
            }
        }
    }
    if !has_begun {
        text.push('0');
    }
    Json::Text(text)
}

fn data(bytes: &[u8]) -> Json {
    Json::Text(to_hex(bytes))
}

pub(crate) fn member(name: &str, value: Json) -> (String, Json) {
    (name.to_string(), value)
}

/// The version of `engine_newPayload` for a fork, or none before Bellatrix.
pub fn new_payload_version(fork: Fork) -> Option<u64> {
    match fork {
        Fork::Phase0 | Fork::Altair => None,
        Fork::Bellatrix => Some(1),
        Fork::Capella => Some(2),
        Fork::Deneb => Some(3),
        Fork::Electra | Fork::Fulu => Some(4),
        Fork::Gloas | Fork::Heze | Fork::Izar => Some(5),
        Fork::Eip8288 => Some(7),
    }
}

/// The version of `engine_getPayload` for a fork, or none before Bellatrix.
pub fn get_payload_version(fork: Fork) -> Option<u64> {
    match fork {
        Fork::Phase0 | Fork::Altair => None,
        Fork::Bellatrix => Some(1),
        Fork::Capella => Some(2),
        Fork::Deneb => Some(3),
        Fork::Electra => Some(4),
        Fork::Fulu => Some(5),
        Fork::Gloas | Fork::Heze | Fork::Izar => Some(6),
        Fork::Eip8288 => Some(8),
    }
}

/// EIP-8288 is a network option, independent of the other Heze changes.
pub fn new_payload_version_for(s: &Spec) -> Option<u64> {
    if s.has_8288() {
        Some(7)
    } else {
        new_payload_version(s.fork)
    }
}

pub fn get_payload_version_for(s: &Spec) -> Option<u64> {
    if s.has_8288() {
        Some(8)
    } else {
        get_payload_version(s.fork)
    }
}

/// The version of `engine_forkchoiceUpdated` for a fork.
fn forkchoice_version(fork: Fork) -> u64 {
    match fork {
        Fork::Phase0 | Fork::Altair | Fork::Bellatrix => 1,
        Fork::Capella => 2,
        Fork::Deneb | Fork::Electra | Fork::Fulu => 3,
        Fork::Gloas | Fork::Heze | Fork::Eip8288 | Fork::Izar => 4,
    }
}

fn withdrawals_json(withdrawals: &[Withdrawal]) -> Json {
    let mut list = Vec::new();
    for withdrawal in withdrawals {
        list.push(Json::Object(vec![
            member("index", quantity(withdrawal.index)),
            member("validatorIndex", quantity(withdrawal.validator_index)),
            member("address", data(&withdrawal.address)),
            member("amount", quantity(withdrawal.amount)),
        ]));
    }
    Json::List(list)
}

/// A payload as the version of `engine_newPayload` for its fork takes it.
fn payload_json(s: &Spec, payload: &ExecutionPayload) -> Json {
    let mut members = vec![
        member("parentHash", data(&payload.parent_hash)),
        member("feeRecipient", data(&payload.fee_recipient)),
        member("stateRoot", data(&payload.state_root)),
        member("receiptsRoot", data(&payload.receipts_root)),
        member("logsBloom", data(&payload.logs_bloom)),
        member("prevRandao", data(&payload.prev_randao)),
        member("blockNumber", quantity(payload.block_number)),
        member("gasLimit", quantity(payload.gas_limit)),
        member("gasUsed", quantity(payload.gas_used)),
        member("timestamp", quantity(payload.timestamp)),
        member("extraData", data(&payload.extra_data)),
    ];
    // The consensus layer keeps it with the lowest byte first.
    let mut base_fee = payload.base_fee_per_gas;
    base_fee.reverse();
    members.push(member("baseFeePerGas", big_quantity(&base_fee)));
    members.push(member("blockHash", data(&payload.block_hash)));
    let mut transactions = Vec::new();
    for transaction in payload.transactions.iter() {
        transactions.push(data(transaction));
    }
    members.push(member("transactions", Json::List(transactions)));
    if s.has(Fork::Capella) {
        members.push(member(
            "withdrawals",
            withdrawals_json(&payload.withdrawals),
        ));
    }
    if s.has(Fork::Deneb) {
        members.push(member("blobGasUsed", quantity(payload.blob_gas_used)));
        members.push(member("excessBlobGas", quantity(payload.excess_blob_gas)));
    }
    if s.has(Fork::Gloas) {
        members.push(member("blockAccessList", data(&payload.block_access_list)));
        members.push(member("slotNumber", quantity(payload.slot_number)));
    }
    if s.has_8288() {
        members.push(member("dependencyProof", data(&payload.dependency_proof)));
    }
    Json::Object(members)
}

pub(crate) fn call(id: u64, method: String, parameters: Vec<Json>) -> String {
    write(&Json::Object(vec![
        member("jsonrpc", Json::Text("2.0".to_string())),
        member("id", Json::Number(id.to_string())),
        member("method", Json::Text(method)),
        member("params", Json::List(parameters)),
    ]))
}

/// The call that hands a payload to the execution layer, or none before
/// Bellatrix.
pub fn new_payload(s: &Spec, request: &NewPayloadRequest, id: u64) -> Option<String> {
    let version = new_payload_version_for(s)?;
    let proof = &request.execution_payload.dependency_proof;
    if proof.len() as u64 > types::shape::MAX_DEPENDENCY_PROOF_BYTES
        || (!s.has_8288() && !proof.is_empty())
    {
        return None;
    }
    let mut parameters = vec![payload_json(s, &request.execution_payload)];
    if version >= 3 {
        let mut hashes = Vec::new();
        for hash in request.versioned_hashes.iter() {
            hashes.push(data(hash));
        }
        parameters.push(Json::List(hashes));
        parameters.push(data(&request.parent_beacon_block_root));
    }
    if version >= 4 {
        let mut requests = Vec::new();
        for bytes in requests_list(s, &request.execution_requests) {
            requests.push(data(&bytes));
        }
        parameters.push(Json::List(requests));
    }
    Some(call(id, format!("engine_newPayloadV{version}"), parameters))
}

fn attributes_json(s: &Spec, attributes: &PayloadAttributes) -> Json {
    let mut members = vec![
        member("timestamp", quantity(attributes.timestamp)),
        member("prevRandao", data(&attributes.prev_randao)),
        member(
            "suggestedFeeRecipient",
            data(&attributes.suggested_fee_recipient),
        ),
    ];
    if s.has(Fork::Capella) {
        members.push(member(
            "withdrawals",
            withdrawals_json(&attributes.withdrawals),
        ));
    }
    if s.has(Fork::Deneb) {
        members.push(member(
            "parentBeaconBlockRoot",
            data(&attributes.parent_beacon_block_root),
        ));
    }
    if s.has(Fork::Gloas) {
        members.push(member("slotNumber", quantity(attributes.slot_number)));
        members.push(member(
            "targetGasLimit",
            quantity(attributes.target_gas_limit),
        ));
    }
    Json::Object(members)
}

/// Which payloads are the head, safe and finalized. A hash of zeros stands for none yet.
#[derive(Clone, Copy, PartialEq)]
pub struct Forkchoice {
    pub head: Root,
    pub safe: Root,
    pub finalized: Root,
}

/// The call that says which payloads are the head, safe and finalized. With
/// `attributes` it also asks for a payload that builds on the head. `s` has the rules of
/// the new payload's slot, which may be of a later fork than the head. `None` if it asks
/// for a payload before Bellatrix, when there were none.
///
/// With `columns` it says from Gloas on which columns this side keeps (EIP-8070), so that
/// the execution client can get their cells itself. Without, that parameter is left out,
/// since not every client takes it yet.
pub fn forkchoice_call(
    s: &Spec,
    forkchoice: &Forkchoice,
    attributes: Option<&PayloadAttributes>,
    columns: Option<&CustodyColumns>,
    id: u64,
) -> Option<String> {
    let state = Json::Object(vec![
        member("headBlockHash", data(&forkchoice.head)),
        member("safeBlockHash", data(&forkchoice.safe)),
        member("finalizedBlockHash", data(&forkchoice.finalized)),
    ]);
    let attributes = match attributes {
        Some(attributes) => {
            get_payload_version_for(s)?;
            attributes_json(s, attributes)
        }
        None => Json::Null,
    };
    let mut parameters = vec![state, attributes];
    let version = forkchoice_version(s.fork);
    if version >= 4
        && let Some(columns) = columns
    {
        parameters.push(data(columns));
    }
    let method = format!("engine_forkchoiceUpdatedV{version}");
    Some(call(id, method, parameters))
}

/// The call that only says which payloads are the head, safe and finalized.
pub fn forkchoice_updated(s: &Spec, head: &Root, safe: &Root, finalized: &Root, id: u64) -> String {
    let forkchoice = Forkchoice {
        head: *head,
        safe: *safe,
        finalized: *finalized,
    };
    // There is always such a call.
    forkchoice_call(s, &forkchoice, None, None, id).unwrap_or_default()
}

/// The same, but it also asks for a payload that builds on the head.
pub fn forkchoice_updated_with(
    s: &Spec,
    head: &Root,
    safe: &Root,
    finalized: &Root,
    attributes: &PayloadAttributes,
    id: u64,
) -> Option<String> {
    let forkchoice = Forkchoice {
        head: *head,
        safe: *safe,
        finalized: *finalized,
    };
    forkchoice_call(s, &forkchoice, Some(attributes), None, id)
}

/// The call for a payload that was asked for before, or none if the fork has no
/// version of it.
pub fn get_payload(s: &Spec, payload: &PayloadId, id: u64) -> Option<String> {
    let version = get_payload_version_for(s)?;
    Some(call(
        id,
        format!("engine_getPayloadV{version}"),
        vec![data(payload)],
    ))
}

/// The call that says which methods this side has, and asks which the other
/// side has.
pub fn exchange_capabilities(id: u64) -> String {
    let mut methods = Vec::new();
    for version in 1..=5 {
        methods.push(Json::Text(format!("engine_newPayloadV{version}")));
    }
    for version in 1..=4 {
        methods.push(Json::Text(format!("engine_forkchoiceUpdatedV{version}")));
    }
    for version in 1..=6 {
        methods.push(Json::Text(format!("engine_getPayloadV{version}")));
    }
    for method in [
        "engine_newPayloadV7",
        "engine_getPayloadV8",
        GET_BODIES_V3,
        GET_RANGE,
        GET_RANGE_V3,
    ] {
        methods.push(Json::Text(method.to_string()));
    }
    methods.push(Json::Text(GET_BLOBS.to_string()));
    methods.push(Json::Text(GET_BODIES.to_string()));
    call(
        id,
        "engine_exchangeCapabilities".to_string(),
        vec![Json::List(methods)],
    )
}
