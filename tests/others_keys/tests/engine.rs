// What other clients say to an execution client, and the answers that they take or refuse:
//
//     OTHERS=folder cargo test --release -p others_keys --test engine -- --nocapture

use beacon_api::FromJson;
use engine::*;
use hashes::hmac_sha256;
use json::{Json, to_hex};
use others_keys::*;
use types::{ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, Fork};
use types::{NewPayloadRequest, Root, Spec, Ssz, Transaction, Withdrawal, encode};

fn quantity(value: &Json) -> u64 {
    let digits = value.text().unwrap().strip_prefix("0x").unwrap();
    u64::from_str_radix(digits, 16).unwrap()
}

/// The attributes in a call, before Capella.
fn attributes(value: &Json) -> PayloadAttributes {
    PayloadAttributes {
        timestamp: quantity(at(value, "timestamp")),
        prev_randao: fixed(text(value, "prevRandao")),
        suggested_fee_recipient: fixed(text(value, "suggestedFeeRecipient")),
        withdrawals: Vec::new(),
        parent_beacon_block_root: [0; 32],
        slot_number: 0,
        target_gas_limit: 0,
    }
}

/// The same call as another client's from before Capella, made here.
fn same_call(request: &Json) -> Option<Json> {
    let s = Spec::mainnet(Fork::Bellatrix);
    let parameters = at(request, "params").items();
    let call = match text(request, "method") {
        "engine_newPayloadV1" => new_payload(&s, &read_new_payload(&s, parameters)?, 1),
        "engine_getPayloadV1" => get_payload(&s, &fixed(parameters[0].text()?), 1),
        "engine_forkchoiceUpdatedV1" => {
            let forkchoice = Forkchoice {
                head: fixed(text(&parameters[0], "headBlockHash")),
                safe: fixed(text(&parameters[0], "safeBlockHash")),
                finalized: fixed(text(&parameters[0], "finalizedBlockHash")),
            };
            let attributes = match &parameters[1] {
                Json::Null => None,
                value => Some(attributes(value)),
            };
            forkchoice_call(&s, &forkchoice, attributes.as_ref(), None, 1)
        }
        _ => return None,
    };
    json::parse(call?.as_bytes()).ok()
}

/// Whether a payload from before Capella has the hash of its block.
fn has_its_hash(payload: &ExecutionPayload) -> bool {
    let s = Spec::mainnet(Fork::Bellatrix);
    let requests = ExecutionRequests::zero(&s);
    payload_hash::block_hash(&s, payload, &[0; 32], &requests) == payload.block_hash
}

fn answer(result: &Json) -> Vec<u8> {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#,
        json::write(result)
    )
    .into_bytes()
}

#[test]
fn calls_of_lighthouse() {
    let Some(others) = others("Lighthouse's calls") else {
        return;
    };
    let path = "lighthouse/beacon_node/execution_layer/src/engine_api/http.rs";
    let source = others.text(path);
    let tests = from(&source, "#[cfg(test)]");
    let digits = |byte: u8, count: usize| format!("{:?}", to_hex(&vec![byte; count]));
    let values = [
        ("HASH_00", digits(0, 32)),
        ("HASH_01", digits(1, 32)),
        ("ADDRESS_00", digits(0, 20)),
        ("ADDRESS_01", digits(1, 20)),
        ("LOGS_BLOOM_00", digits(0, 256)),
        ("LOGS_BLOOM_01", digits(1, 256)),
        ("JSON_NULL", "null".to_string()),
        ("STATIC_ID", "1".to_string()),
        ("JSONRPC_VERSION", "\"2.0\"".to_string()),
        ("LATEST_TAG", "\"latest\"".to_string()),
        (
            "ETH_GET_BLOCK_BY_NUMBER",
            "\"eth_getBlockByNumber\"".to_string(),
        ),
        (
            "ENGINE_FORKCHOICE_UPDATED_V1",
            "\"engine_forkchoiceUpdatedV1\"".to_string(),
        ),
        (
            "ENGINE_GET_PAYLOAD_V1",
            "\"engine_getPayloadV1\"".to_string(),
        ),
        (
            "ENGINE_NEW_PAYLOAD_V1",
            "\"engine_newPayloadV1\"".to_string(),
        ),
    ];
    let names: Vec<(&str, &str)> = values
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let s = Spec::mainnet(Fork::Bellatrix);
    let mut tally = Tally::new(path);
    for (i, part) in parts(tests, "json!({").iter().enumerate() {
        let source = format!("{{{part}");
        let (value, _) = relaxed(&source, &names).unwrap();
        if value.get("jsonrpc").is_none() {
            continue;
        }
        let bytes = json::write(&value).into_bytes();
        let Some(result) = value.get("result") else {
            let method = text(&value, "method");
            if method == "eth_getBlockByNumber" {
                // The Engine API's own calls suffice here.
                continue;
            }
            let ours = same_call(&value).unwrap();
            tally.compare(
                &format!("call {i}, {method}"),
                difference(&ours, &value, ""),
                None,
            );
            if method == "engine_newPayloadV1" {
                let read = read_new_payload(&s, at(&value, "params").items()).unwrap();
                if text(&at(&value, "params").items()[0], "blockNumber") == "0x1" {
                    let is_right = has_its_hash(&read.execution_payload);
                    tally.check("the hash of geth's payload", is_right);
                }
            }
            continue;
        };
        let valid = |hash: Root| PayloadStatus {
            status: Status::Valid,
            latest_valid_hash: Some(hash),
            error: Some(String::new()),
        };
        if result.get("payloadStatus").is_some() {
            let id = at(result, "payloadId").text().map(fixed);
            let expected = ForkchoiceAnswer {
                status: valid([0; 32]),
                payload_id: id,
            };
            tally.compare("forkchoice", read_forkchoice_answer(&bytes), Ok(expected));
        } else if result.get("status").is_some() {
            let hash = fixed(text(result, "latestValidHash"));
            tally.compare("status", read_payload_status(&bytes), Ok(valid(hash)));
        } else {
            let built = read_built_payload(&s, &bytes).unwrap();
            tally.compare("built, number", built.payload.block_number, 1);
            tally.compare("built, gas limit", built.payload.gas_limit, 0x1c95111);
            tally.compare(
                "built, base fee",
                built.payload.base_fee_per_gas[..2].to_vec(),
                vec![7, 0],
            );
            tally.check("built, hash", has_its_hash(&built.payload));
        }
    }
    tally.end();
}

#[test]
fn calls_of_lodestar() {
    let Some(others) = others("Lodestar's calls") else {
        return;
    };
    let folder = "lodestar/packages/beacon-node/test/unit/executionEngine";
    let path = format!("{folder}/http.test.ts");
    let source = others.text(&path);
    let mut tally = Tally::new(&path);
    let s = Spec::mainnet(Fork::Bellatrix);
    let test = |name: &str| between(&source, &format!("it(\"{name}"), "\n  });\n");
    let value =
        |test: &str, start: &str, names: Names| relaxed(from(test, start), names).unwrap().0;
    let without_id = |call: &Json| with(call, "id", None);
    let bytes = |value: &Json| json::write(value).into_bytes();

    let part = test("getPayload\"");
    let response = value(part, "const response =", &[]);
    let built = read_built_payload(&s, &bytes(&response)).unwrap();
    let mut request = NewPayloadRequest::zero(&s);
    request.execution_payload = built.payload;
    let call = json::parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
    let again = &at(&call, "params").items()[0];
    let found = difference(again, at(&response, "result"), "");
    tally.compare("getPayload, written again", found, None);
    tally.check(
        "getPayload, its hash",
        has_its_hash(&request.execution_payload),
    );

    let part = test("notifyNewPayload\"");
    let request = value(part, "const request =", &[]);
    let ours = without_id(&same_call(&request).unwrap());
    tally.compare("newPayload", difference(&ours, &request, ""), None);
    let status = read_payload_status(&bytes(&value(part, "returnValue =", &[]))).unwrap();
    tally.compare("newPayload, status", status.status, Status::Valid);

    let part = test("notifyForkchoiceUpdate\"");
    let state = json::write(&value(part, "const forkChoiceHeadData =", &[]));
    let request = value(part, "const request =", &[("forkChoiceHeadData", &state)]);
    let ours = without_id(&same_call(&request).unwrap());
    tally.compare("forkchoice", difference(&ours, &request, ""), None);
    let read = read_forkchoice_answer(&bytes(&value(part, "returnValue =", &[])));
    tally.differs(
        "forkchoice with the payload id 0x",
        "the Engine API's ids have 8 bytes",
        read.is_err(),
    );

    let part = test("notifyForkchoiceUpdate returns an INVALID");
    let hash = literal(from(part, "const latestValidHash =")).unwrap().0;
    let name = format!("{hash:?}");
    // It is given by its name alone.
    let part = part.replace(" latestValidHash,", " latestValidHash: HASH,");
    let read = read_forkchoice_answer(&bytes(&value(&part, "returnValue =", &[("HASH", &name)])));
    let expected = ForkchoiceAnswer {
        status: PayloadStatus {
            status: Status::Invalid,
            latest_valid_hash: Some(fixed(&hash)),
            error: Some("HeaderGasUsedMismatch".to_string()),
        },
        payload_id: None,
    };
    tally.compare("an invalid head", read, Ok(expected));

    let part = test("getPayloadBodiesByHashV2");
    let hash = literal(from(part, "const hash =")).unwrap().0;
    let response = value(part, "const response =", &[("hash", &format!("{hash:?}"))]);
    let gloas = Spec::mainnet(Fork::Gloas);
    let bodies = read_bodies(&gloas, 3, &bytes(&response)).unwrap();
    let first = bodies[0].as_ref().unwrap();
    tally.compare("bodies, transactions", first.transactions.len(), 2);
    tally.compare(
        "bodies, a transaction",
        first.transactions[0].to_vec(),
        bytes_of(&hash),
    );
    let withdrawal = &first.withdrawals[0];
    let numbers = (
        withdrawal.index,
        withdrawal.validator_index,
        withdrawal.amount,
    );
    tally.compare("bodies, a withdrawal", numbers, (0, 0xffff, 0x7b));
    tally.compare(
        "bodies, access list",
        first.block_access_list.to_vec(),
        vec![0xc0],
    );
    tally.check("bodies, one that is missing", bodies[1].is_none());
    let third = bodies[2].as_ref().unwrap();
    tally.check("bodies, no access list", third.block_access_list.is_empty());
    let hashes = [fixed(&hash)];
    let call = json::parse(get_bodies(GET_BODIES, &hashes, 1).as_bytes()).unwrap();
    tally.compare(
        "bodies, the method",
        text(&call, "method"),
        "engine_getPayloadBodiesByHashV2",
    );

    let part = test("error - unknown payload");
    let read = read_built_payload(&s, &bytes(&value(part, "const response =", &[])));
    let expected = EngineError::Call("5".to_string(), "unknown payload".to_string());
    tally.compare("an error", read.err(), Some(expected));
    tally.end();
}

/// A payload from Grandine's tests, for the fork of `s`.
fn payload_of_grandine(source: &str, fork: Fork) -> Json {
    let test = |name: &str| from(source, &format!("fn sample_{name}_payload_json()"));
    let mut payload = relaxed(from(test("bellatrix"), "json!("), &[]).unwrap().0;
    if fork >= Fork::Capella {
        let withdrawals = relaxed(from(test("capella"), "json!("), &[]).unwrap().0;
        payload = with(&payload, "withdrawals", Some(withdrawals));
    }
    if fork >= Fork::Deneb {
        for name in ["blobGasUsed", "excessBlobGas"] {
            let value = from(test("deneb"), &format!("json[\"{name}\"]"));
            let value = literal(from(value, "json!(")).unwrap().0;
            payload = with(&payload, name, Some(Json::Text(value)));
        }
    }
    payload
}

#[test]
fn answers_of_grandine() {
    let Some(others) = others("Grandine's answers") else {
        return;
    };
    let path = "grandine/execution_engine/src/types.rs";
    let source = others.text(path);
    let source = from(&source, "#[cfg(test)]");
    let mut tally = Tally::new(path);
    let mut builts = Vec::new();
    for (fork, is_wrapped) in [
        (Fork::Bellatrix, false),
        (Fork::Capella, true),
        (Fork::Deneb, true),
    ] {
        let s = Spec::mainnet(fork);
        let payload = payload_of_grandine(source, fork);
        let result = if is_wrapped {
            let name = fork.name();
            let response = from(source, &format!("fn sample_{name}_response_json()"));
            let mut members = vec![("executionPayload".to_string(), copy(&payload))];
            let value = literal(from(response, "\"blockValue\":").split_once(':').unwrap().1);
            members.push(("blockValue".to_string(), Json::Text(value.unwrap().0)));
            if fork == Fork::Deneb {
                let bundle = relaxed(from(response, "\"blobsBundle\": json!("), &[])
                    .unwrap()
                    .0;
                members.push(("blobsBundle".to_string(), bundle));
                members.push(("shouldOverrideBuilder".to_string(), Json::Bool(false)));
            }
            Json::Object(members)
        } else {
            copy(&payload)
        };
        let read = read_built_payload(&s, &answer(&result));
        let name = format!("{fork:?}, engine_getPayload");
        let built = if fork == Fork::Deneb {
            tally.differs(
                &name,
                "it has a commitment and a proof, but no blob, so no block can come of it",
                read.is_err(),
            );
            let bundle = json::parse(br#"{"commitments":[],"proofs":[],"blobs":[]}"#).unwrap();
            let whole = with(&result, "blobsBundle", Some(bundle));
            read_built_payload(&s, &answer(&whole)).unwrap()
        } else {
            tally.compare(&name, read.as_ref().err(), None);
            read.unwrap()
        };
        let value = if is_wrapped { [0xff; 32] } else { [0; 32] };
        tally.compare(&format!("{name}, value"), built.value, value);
        let mut request = NewPayloadRequest::zero(&s);
        request.execution_payload = built.payload.clone();
        let call = json::parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
        let again = &at(&call, "params").items()[0];
        tally.compare(&name, difference(again, &payload, ""), None);
        builts.push(built.payload);
    }
    let old = with(
        &payload_of_grandine(source, Fork::Bellatrix),
        "withdrawals",
        Some(Json::Null),
    );
    let s = Spec::mainnet(Fork::Bellatrix);
    let read = read_built_payload(&s, &answer(&old)).map(|built| built.payload);
    tally.check(
        "a member of a later fork that is null",
        read.is_ok_and(|read| read == builts[0]),
    );

    let s = Spec::mainnet(Fork::Electra);
    let list = |start: &str| relaxed(from(source, start), &[]).unwrap().0;
    let requests = list("let expected_serialized = json!(");
    let read = read_requests(&s, requests.items());
    tally.check("requests", read.is_some());
    let mut request = NewPayloadRequest::zero(&s);
    request.execution_requests = read.unwrap();
    let kinds = &request.execution_requests;
    let counts = (
        kinds.deposits.len(),
        kinds.withdrawals.len(),
        kinds.consolidations.len(),
    );
    tally.compare("requests, counts", counts, (2, 1, 1));
    tally.compare(
        "requests, an amount",
        kinds.withdrawals[0].amount,
        4_000_000_000_000,
    );
    let call = json::parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
    let again = &at(&call, "params").items()[3];
    tally.compare(
        "requests, written again",
        difference(again, &requests, ""),
        None,
    );
    let wrong = list("let payload = json!(");
    tally.check(
        "a kind that is unknown",
        read_requests(&s, wrong.items()).is_none(),
    );
    for (i, part) in parts(source, "let incorrect = json!(").iter().enumerate() {
        let wrong = relaxed(part, &[]).unwrap().0;
        tally.check(
            &format!("wrong requests {i}"),
            read_requests(&s, wrong.items()).is_none(),
        );
    }
    let status = from(source, "fn test_payload_status_v1_round_trip()");
    let status = relaxed(from(status, "json!("), &[]).unwrap().0;
    let expected = PayloadStatus {
        status: Status::Valid,
        latest_valid_hash: None,
        error: None,
    };
    tally.compare(
        "a status",
        read_payload_status(&answer(&status)),
        Ok(expected),
    );
    tally.end();

    // A payload of a public test network, with a transaction that has blobs, withdrawals, a
    // builder's deposit and an access list.
    let path =
        "grandine/execution_engine/src/fixtures/glamsterdam_devnet_8_slot_653401_envelope.json";
    let mut tally = Tally::new(path);
    let s = Spec::mainnet(Fork::Gloas);
    let file = others.json(path);
    let envelope = ExecutionPayloadEnvelope::from_json(&s, &file).unwrap();
    let written = beacon_api::to_json(&s, &envelope);
    let again = json::parse(&written).unwrap();
    tally.compare("written again", difference(&again, &file, ""), None);
    let hash = payload_hash::block_hash(
        &s,
        &envelope.payload,
        &envelope.parent_beacon_block_root,
        &envelope.execution_requests,
    );
    tally.compare("the hash", hash, envelope.payload.block_hash);
    let mut request = NewPayloadRequest::zero(&s);
    request.execution_payload = envelope.payload.clone();
    request.execution_requests = envelope.execution_requests.clone();
    let call = json::parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
    let read = read_new_payload(&s, at(&call, "params").items()).unwrap();
    tally.check("as a call", read.execution_payload == envelope.payload);
    tally.check(
        "its requests",
        read.execution_requests == envelope.execution_requests,
    );
    tally.end();
}

#[test]
fn answers_of_teku() {
    let Some(others) = others("Teku's answers") else {
        return;
    };
    let path = "teku/ethereum/executionclient/src/test/java/tech/pegasys/teku/ethereum/executionclient/\
                SchemaSerializationTests.java";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    for test in parts(&source, "@TestTemplate") {
        let name = between(test, "void ", "(");
        let is_wrong = test.contains("assertThrows") || test.contains("isInstanceOf");
        for text in literals(test) {
            let Ok(value) = json::parse(text.as_bytes()) else {
                continue;
            };
            let refused =
                if value.get("payloadStatus").is_some() || value.get("payloadId").is_some() {
                    read_forkchoice_answer(&answer(&value)).is_err()
                } else if value.get("status").is_some() {
                    read_payload_status(&answer(&value)).is_err()
                } else {
                    continue;
                };
            tally.compare(&format!("{name}: {text}"), refused, is_wrong);
        }
    }
    tally.end();
}

/// The numbers and answers of ethlambda's tests.
#[test]
fn answers_of_ethlambda() {
    let Some(others) = others("ethlambda's answers") else {
        return;
    };
    let path = "ethlambda/crates/net/engine/src/types.rs";
    let source = repeated(&others.text(path));
    let mut tally = Tally::new(path);
    let s = Spec::mainnet(Fork::Gloas);
    let value = relaxed(from(from(&source, "fn a_gloas_payload"), "json!("), &[])
        .unwrap()
        .0;
    let read = read_payload(&s, &value);
    tally.check("a payload of Gloas", read.is_some());
    let mut request = NewPayloadRequest::zero(&s);
    request.execution_payload = read.unwrap();
    let payload = &request.execution_payload;
    let numbers = (payload.block_number, payload.timestamp, payload.slot_number);
    tally.compare("its numbers", numbers, (16, 255, 4096));
    let call = json::parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
    let again = &at(&call, "params").items()[0];
    tally.compare("written again", difference(again, &value, ""), None);
    let is_last =
        |text: &str| text.contains(r#""blockAccessList":"0xc180","slotNumber":"0x1000"}"#);
    tally.check("the newest members are last", is_last(&json::write(again)));
    let columns = to_hex(&custody_columns(&[0, 9, 127]));
    let theirs = literal(from(&source, "assert_eq!(columns.to_data(),"))
        .unwrap()
        .0;
    tally.compare("columns", columns, theirs);
    tally.compare("no columns", custody_columns(&[]), [0; 16]);
    for (test, status, hash, error) in [
        (
            "a_status_deserializes_from_the_wire_shape",
            Status::Syncing,
            None,
            None,
        ),
        (
            "an_invalid_status_keeps_its_latest",
            Status::Invalid,
            Some([2; 32]),
            Some("invalid".to_string()),
        ),
        (
            "invalid_block_hash_uses_its_screaming",
            Status::InvalidBlockHash,
            None,
            None,
        ),
    ] {
        let text = literal(from(&source, &format!("fn {test}"))).unwrap().0;
        let read = read_payload_status(&answer(&json::parse(text.as_bytes()).unwrap()));
        let expected = PayloadStatus {
            status,
            latest_valid_hash: hash,
            error,
        };
        tally.compare(test, read, Ok(expected));
    }
    tally.end();

    let path = "ethlambda/crates/net/engine/src/building.rs";
    let source = repeated(&others.text(path));
    let mut tally = Tally::new(path);
    let whole = relaxed(from(from(&source, "fn response_json()"), "json!("), &[])
        .unwrap()
        .0;
    let none = Json::List(Vec::new());
    // Its requests are no requests, and nor are the blobs and proofs of the newer answer.
    let fulu = Spec::mainnet(Fork::Fulu);
    let read = read_built_payload(&fulu, &answer(&whole));
    tally.differs(
        "requests of one byte",
        "a request has a whole deposit in it",
        read.is_err(),
    );
    let whole = with(&whole, "executionRequests", Some(none));
    let built = read_built_payload(&fulu, &answer(&whole)).unwrap();
    let payload = &built.payload;
    let numbers = (
        payload.block_number,
        payload.gas_limit,
        payload.withdrawals[0].validator_index,
    );
    tally.compare("V5, numbers", numbers, (16, 30_000_000, 2));
    tally.compare("V5, the hash", payload.block_hash, [0x55; 32]);
    tally.compare("V5, the recipient", payload.fee_recipient, [0xde; 20]);
    let value = u64::from_be_bytes(built.value[24..].try_into().unwrap());
    tally.compare("V5, the value", value, 0x1bc1_6d67_4ec8_0000);
    let should_override = |new: Option<Json>| {
        let changed = with(&whole, "shouldOverrideBuilder", new);
        read_built_payload(&fulu, &answer(&changed)).map(|built| built.should_override_builder)
    };
    tally.compare(
        "V5, it overrides",
        should_override(Some(Json::Bool(true))),
        Ok(true),
    );
    tally.compare(
        "V5, it says nothing of that",
        should_override(None),
        Ok(false),
    );
    let short = with(
        &whole,
        "executionPayload/blockHash",
        Some(Json::Text("0x1234".to_string())),
    );
    tally.check(
        "V5, a short hash",
        read_built_payload(&fulu, &answer(&short)).is_err(),
    );
    let list = Json::Text("0xc180".to_string());
    let newer = with(&whole, "executionPayload/blockAccessList", Some(list));
    tally.check(
        "V6, no slot",
        read_built_payload(&s, &answer(&newer)).is_err(),
    );
    let slot = Json::Text("0x1000".to_string());
    let newer = with(&newer, "executionPayload/slotNumber", Some(slot));
    let built = read_built_payload(&s, &answer(&newer)).unwrap();
    tally.compare("V6, the slot", built.payload.slot_number, 0x1000);
    tally.compare(
        "V6, the list",
        built.payload.block_access_list.to_vec(),
        vec![0xc1, 0x80],
    );
    tally.end();
}

/// The bytes in Nim's `@[142'u8, 197'u8]`, from after the bracket on.
fn bytes_in_nim(list: &str) -> Vec<u8> {
    let numbers = &list[..list.find(']').unwrap()];
    numbers
        .split(',')
        .filter(|number| !number.trim().is_empty())
        .map(|number| number.trim().trim_end_matches("'u8").parse().unwrap())
        .collect()
}

fn number_in_nim(text: &str) -> u64 {
    let digits: String = text
        .trim()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().unwrap()
}

/// Nimbus's payloads with random numbers in all their members, which have to come back whole
/// from a call.
#[test]
fn payloads_of_nimbus() {
    let Some(others) = others("Nimbus's payloads") else {
        return;
    };
    let path = "nimbus/tests/test_engine_api_conversions.nim";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    for part in parts(&source, "execution_payload: ") {
        let fork = Fork::from_name(&part[..part.find('.').unwrap()]).unwrap();
        // The last test makes calls of Electra from payloads of Deneb.
        let s = Spec::mainnet(fork);
        let field = |name: &str| {
            let start = part.find(&format!(" {name}:")).unwrap();
            let line = &part[start..];
            line[name.len() + 2..line.find('\n').unwrap()].trim()
        };
        let digits = |name: &str| literal(field(name)).unwrap().0;
        let number = |name: &str| number_in_nim(field(name));
        let mut payload = ExecutionPayload::zero(&s);
        payload.parent_hash = fixed(&digits("parent_hash"));
        payload.fee_recipient = fixed(&digits("fee_recipient"));
        payload.state_root = fixed(&digits("state_root"));
        payload.receipts_root = fixed(&digits("receipts_root"));
        payload.logs_bloom = fixed(&digits("logs_bloom"));
        payload.prev_randao = fixed(&digits("prev_randao"));
        payload.block_number = number("block_number");
        payload.gas_limit = number("gas_limit");
        payload.gas_used = number("gas_used");
        payload.timestamp = number("timestamp");
        let extra = field("extra_data").split_once("@[").unwrap().1;
        for byte in bytes_in_nim(extra) {
            payload.extra_data.push(byte);
        }
        let fee = digits("base_fee_per_gas");
        let fee = bytes_of(&format!("{:0>64}", fee.trim_start_matches("0x")));
        for (place, byte) in fee.iter().rev().enumerate() {
            payload.base_fee_per_gas[place] = *byte;
        }
        payload.block_hash = fixed(&digits("block_hash"));
        for transaction in parts(field("transactions"), "MAX_BYTES_PER_TRANSACTION].init(@[") {
            let bytes = bytes_in_nim(transaction);
            payload.transactions.push(Transaction::new(bytes));
        }
        if fork >= Fork::Capella {
            let list = between(part, " withdrawals:", "])");
            for item in parts(list, "Withdrawal(") {
                let value = |name: &str| {
                    let rest = from(item, &format!("{name}:"));
                    rest[name.len() + 1..].trim()
                };
                payload.withdrawals.push(Withdrawal {
                    index: number_in_nim(value("index")),
                    validator_index: number_in_nim(value("validator_index")),
                    address: fixed(&literal(value("address")).unwrap().0),
                    amount: number_in_nim(value("amount")),
                });
            }
        }
        if fork >= Fork::Deneb {
            payload.blob_gas_used = number("blob_gas_used");
            payload.excess_blob_gas = number("excess_blob_gas");
        }
        let mut request = NewPayloadRequest::zero(&s);
        request.execution_payload = payload;
        let call = new_payload(&s, &request, 1).unwrap();
        let call = json::parse(call.as_bytes()).unwrap();
        let back = read_new_payload(&s, at(&call, "params").items());
        let is_same = back.is_some_and(|back| encode(&s, &back) == encode(&s, &request));
        tally.check(&format!("{fork:?}"), is_same);
        let quantity_of = |name: &str| quantity(at(&at(&call, "params").items()[0], name));
        tally.compare(
            "gasLimit",
            quantity_of("gasLimit"),
            request.execution_payload.gas_limit,
        );
    }
    tally.end();
}

/// Prysm's inputs for its reader of payloads, which has to agree with geth's. In all of them,
/// something is missing.
#[test]
fn odd_payloads_of_prysm() {
    let Some(others) = others("Prysm's odd payloads") else {
        return;
    };
    let folder = "prysm/beacon-chain/execution/testdata/fuzz/FuzzExecutionPayload";
    let mut tally = Tally::new(folder);
    for path in others.files(folder, "") {
        let file = others.text(&path);
        let text = literal(from(&file, "[]byte(")).unwrap().0;
        let value = json::parse(text.as_bytes()).unwrap();
        let mut taken = Vec::new();
        for fork in [Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Gloas] {
            if read_payload(&Spec::mainnet(fork), &value).is_some() {
                taken.push(fork);
            }
        }
        let name = path.rsplit('/').next().unwrap();
        // Each lacks a member, or has a hash, an address or a bloom of another length, so geth
        // takes none of them, and Prysm's test has nothing to compare.
        tally.check(name, taken.is_empty());
    }
    let folder = "prysm/beacon-chain/execution/testdata/fuzz/FuzzForkChoiceResponse";
    for path in others.files(folder, "") {
        let file = others.text(&path);
        let text = literal(from(&file, "[]byte(")).unwrap().0;
        let value = json::parse(text.as_bytes()).unwrap();
        tally.check(
            "an answer without a status",
            read_forkchoice_answer(&answer(&value)).is_err(),
        );
    }
    tally.end();
}

/// The tokens in Nimbus's tests have the same claims, but the two members of the header the
/// other way round, so that only the parts can be compared.
#[test]
fn tokens() {
    let Some(others) = others("the tokens") else {
        return;
    };
    let path = "nimbus/tests/test_engine_authentication.nim";
    let source = others.text(path);
    let secret: [u8; 32] = fixed(&literal(from(&source, "parseJwtSharedKey(")).unwrap().0);
    let mut tally = Tally::new(path);
    let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes = |text: &str| -> Vec<u8> {
        let (mut bits, mut count, mut out) = (0u32, 0, Vec::new());
        for letter in text.chars() {
            bits = bits << 6 | letters.find(letter).unwrap() as u32;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    };
    for line in parts(&source, "getSignedIatToken(secret, ") {
        let Ok(time) = line[..line.find(')').unwrap()].parse::<u64>() else {
            continue;
        };
        let theirs = literal(line).unwrap().0;
        let ours = token(&secret, time);
        let (ours, theirs): (Vec<&str>, Vec<&str>) =
            (ours.split('.').collect(), theirs.split('.').collect());
        tally.compare(&format!("claims at {time}"), ours[1], theirs[1]);
        let mac = hmac_sha256(&secret, format!("{}.{}", theirs[0], theirs[1]).as_bytes());
        tally.compare(&format!("code at {time}"), mac.to_vec(), bytes(theirs[2]));
        let mac = hmac_sha256(&secret, format!("{}.{}", ours[0], ours[1]).as_bytes());
        tally.compare(&format!("our code at {time}"), mac.to_vec(), bytes(ours[2]));
    }
    tally.end();
}

/// Learned from Lighthouse: how many requests of each kind a payload can have, and the order.
#[test]
fn lists_of_requests() {
    let of_kind = |kind: u8, size: usize, count: usize| {
        let mut bytes = vec![kind];
        bytes.resize(1 + size * count, 0);
        Json::Text(to_hex(&bytes))
    };
    let takes = |fork: Fork, items: &[Json]| read_requests(&Spec::mainnet(fork), items).is_some();
    // Deposits have a limit before Gloas only.
    for (fork, is_fine) in [
        (Fork::Electra, false),
        (Fork::Fulu, false),
        (Fork::Gloas, true),
    ] {
        assert!(takes(fork, &[of_kind(0, 192, 8192)]), "{fork:?}");
        assert_eq!(takes(fork, &[of_kind(0, 192, 8193)]), is_fine, "{fork:?}");
    }
    let s = Spec::mainnet(Fork::Gloas);
    let sizes = [192, 76, 116, 184, 68];
    for (kind, most) in [
        (1, s.max_withdrawal_requests_per_payload),
        (2, s.max_consolidation_requests_per_payload),
        (3, s.max_builder_deposit_requests_per_payload),
        (4, s.max_builder_exit_requests_per_payload),
    ] {
        let size = sizes[kind as usize];
        assert!(
            takes(Fork::Gloas, &[of_kind(kind, size, most as usize)]),
            "{kind}"
        );
        assert!(
            !takes(Fork::Gloas, &[of_kind(kind, size, most as usize + 1)]),
            "{kind}"
        );
    }
    let one = |kind: u8| of_kind(kind, sizes[kind as usize], 1);
    assert!(takes(
        Fork::Gloas,
        &[one(0), one(1), one(2), one(3), one(4)]
    ));
    assert!(takes(Fork::Gloas, &[one(3), one(4)]));
    assert!(!takes(Fork::Gloas, &[one(4), one(3)]));
    assert!(!takes(Fork::Gloas, &[one(3), one(3)]));
    assert!(!takes(Fork::Gloas, &[of_kind(3, 184, 0)]));
    assert!(!takes(Fork::Electra, &[one(3)]));
    assert!(!takes(
        Fork::Electra,
        &[one(0), Json::Text("0x".to_string())]
    ));
    assert!(!takes(Fork::Electra, &[of_kind(42, 192, 1)]));
}

/// Learned from Teku, which refuses numbers without `0x`, with zeros in front, or with no
/// digit at all.
#[test]
fn quantities() {
    let s = Spec::mainnet(Fork::Bellatrix);
    let mut request = NewPayloadRequest::zero(&s);
    request.execution_payload.block_number = 0x123;
    let call = json::parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
    let payload = &at(&call, "params").items()[0];
    let takes =
        |name: &str, value: Json| read_payload(&s, &with(payload, name, Some(value))).is_some();
    for name in ["blockNumber", "baseFeePerGas"] {
        assert!(takes(name, Json::Text("0x0".to_string())), "{name}");
        assert!(takes(name, Json::Text("0x123".to_string())), "{name}");
        for wrong in ["0x", "0x00123", "123", ""] {
            assert!(
                !takes(name, Json::Text(wrong.to_string())),
                "{name}: {wrong:?}"
            );
        }
        assert!(!takes(name, Json::Number("123".to_string())), "{name}");
    }
    // Learned from ethlambda.
    let most = format!("0x{}", "f".repeat(64));
    assert!(takes("baseFeePerGas", Json::Text(most.clone())));
    assert!(!takes("baseFeePerGas", Json::Text(format!("{most}f"))));
}
