// The calls that the consensus layer makes, as JSON-RPC requests.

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
}

/// How an execution client names a payload that it builds.
pub type PayloadId = [u8; 8];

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

fn member(name: &str, value: Json) -> (String, Json) {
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
        Fork::Gloas | Fork::Heze => Some(5),
    }
}

/// The version of `engine_getPayload` for a fork, or none before Bellatrix. From
/// Gloas on a payload comes apart from its block, which isn't done here yet.
pub fn get_payload_version(fork: Fork) -> Option<u64> {
    match fork {
        Fork::Phase0 | Fork::Altair => None,
        Fork::Bellatrix => Some(1),
        Fork::Capella => Some(2),
        Fork::Deneb => Some(3),
        Fork::Electra => Some(4),
        Fork::Fulu => Some(5),
        Fork::Gloas | Fork::Heze => None,
    }
}

/// The version of `engine_forkchoiceUpdated` for a fork.
fn forkchoice_version(fork: Fork) -> u64 {
    match fork {
        Fork::Phase0 | Fork::Altair | Fork::Bellatrix => 1,
        Fork::Capella => 2,
        Fork::Deneb | Fork::Electra | Fork::Fulu => 3,
        Fork::Gloas | Fork::Heze => 4,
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
    Json::Object(members)
}

fn call(id: u64, method: String, parameters: Vec<Json>) -> String {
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
    let version = new_payload_version(s.fork)?;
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

fn forkchoice(
    s: &Spec,
    head: &Root,
    safe: &Root,
    finalized: &Root,
    attributes: Json,
    id: u64,
) -> String {
    let state = Json::Object(vec![
        member("headBlockHash", data(head)),
        member("safeBlockHash", data(safe)),
        member("finalizedBlockHash", data(finalized)),
    ]);
    let version = forkchoice_version(s.fork);
    call(
        id,
        format!("engine_forkchoiceUpdatedV{version}"),
        vec![state, attributes],
    )
}

/// The call that says which payloads are the head, safe and finalized, and
/// asks for no new payload. A hash of zeros stands for none yet.
pub fn forkchoice_updated(s: &Spec, head: &Root, safe: &Root, finalized: &Root, id: u64) -> String {
    forkchoice(s, head, safe, finalized, Json::Null, id)
}

/// The same, but it also asks for a payload that builds on the head. `s` has the
/// rules of the new payload's slot, which may be of a later fork than the head.
/// None from Gloas on, whose attributes have more members, and before Bellatrix.
pub fn forkchoice_updated_with(
    s: &Spec,
    head: &Root,
    safe: &Root,
    finalized: &Root,
    attributes: &PayloadAttributes,
    id: u64,
) -> Option<String> {
    get_payload_version(s.fork)?;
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
    Some(forkchoice(
        s,
        head,
        safe,
        finalized,
        Json::Object(members),
        id,
    ))
}

/// The call for a payload that was asked for before, or none if the fork has no
/// version of it.
pub fn get_payload(s: &Spec, payload: &PayloadId, id: u64) -> Option<String> {
    let version = get_payload_version(s.fork)?;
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
    for version in 1..=5 {
        methods.push(Json::Text(format!("engine_getPayloadV{version}")));
    }
    call(
        id,
        "engine_exchangeCapabilities".to_string(),
        vec![Json::List(methods)],
    )
}
