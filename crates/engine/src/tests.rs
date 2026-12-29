use crate::*;
use json::{Json, parse};
use types::{
    BuilderPqRegistrationRequest, Fork, NewPayloadRequest, Spec, Ssz,
    ValidatorPqRegistrationRequest, Withdrawal,
};

/// Python's `hmac` and `base64` give the same token.
#[test]
fn tokens() {
    let mut secret = [0; 32];
    for (i, byte) in secret.iter_mut().enumerate() {
        *byte = i as u8;
    }
    assert_eq!(
        token(&secret, 1734789600),
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3MzQ3ODk2MDB9.\
         ErFZHHKevmMD8V8VE5_-25PC_ZL70HZDXO0uCVoAXNc"
    );
}

fn request(fork: Fork) -> (Spec, NewPayloadRequest) {
    let s = Spec::mainnet(fork);
    let mut request = NewPayloadRequest::zero(&s);
    let payload = &mut request.execution_payload;
    payload.block_number = 255;
    payload.gas_limit = 0x10000;
    payload.base_fee_per_gas[0] = 7;
    payload.base_fee_per_gas[1] = 1;
    payload.extra_data.push(0xab);
    payload
        .transactions
        .push(types::Transaction::new(vec![2, 0xcd]));
    payload.withdrawals.push(Withdrawal {
        index: 1,
        validator_index: 2,
        address: [3; 20],
        amount: 0,
    });
    request.versioned_hashes.push([1; 32]);
    (s, request)
}

fn parameters(call: &str) -> (String, Vec<Json>) {
    let value = parse(call.as_bytes()).unwrap();
    let method = value.get("method").unwrap().text().unwrap().to_string();
    let Some(Json::List(parameters)) = value.get("params") else {
        panic!()
    };
    let parameters = parameters
        .iter()
        .map(|item| parse(json::write(item).as_bytes()).unwrap())
        .collect();
    (method, parameters)
}

#[test]
fn payloads_for_each_fork() {
    assert!(new_payload(&Spec::mainnet(Fork::Altair), &request(Fork::Altair).1, 1).is_none());
    let cases = [
        (Fork::Bellatrix, 1, 1),
        (Fork::Capella, 2, 1),
        (Fork::Deneb, 3, 3),
        (Fork::Electra, 4, 4),
        (Fork::Fulu, 4, 4),
        (Fork::Gloas, 5, 4),
        (Fork::Heze, 5, 4),
    ];
    for (fork, version, count) in cases {
        let (s, request) = request(fork);
        let (method, parameters) = parameters(&new_payload(&s, &request, 7).unwrap());
        assert_eq!(method, format!("engine_newPayloadV{version}"));
        assert_eq!(parameters.len(), count);
        let payload = &parameters[0];
        let text = |name: &str| {
            payload
                .get(name)
                .map(|value| value.text().unwrap().to_string())
        };
        assert_eq!(text("blockNumber").unwrap(), "0xff");
        assert_eq!(text("gasLimit").unwrap(), "0x10000");
        assert_eq!(text("gasUsed").unwrap(), "0x0");
        // 0x0107, from the bytes with the lowest first.
        assert_eq!(text("baseFeePerGas").unwrap(), "0x107");
        assert_eq!(text("extraData").unwrap(), "0xab");
        assert_eq!(
            payload.get("transactions").unwrap().items()[0].text(),
            Some("0x02cd")
        );
        assert_eq!(payload.get("withdrawals").is_some(), fork >= Fork::Capella);
        assert_eq!(text("blobGasUsed").is_some(), fork >= Fork::Deneb);
        assert_eq!(text("slotNumber").is_some(), fork >= Fork::Gloas);
        assert_eq!(text("blockAccessList").is_some(), fork >= Fork::Gloas);
        if fork >= Fork::Capella {
            let withdrawal = &payload.get("withdrawals").unwrap().items()[0];
            assert_eq!(
                withdrawal.get("validatorIndex").unwrap().text(),
                Some("0x2")
            );
            assert_eq!(withdrawal.get("amount").unwrap().text(), Some("0x0"));
        }
        if count >= 3 {
            assert_eq!(parameters[1].items().len(), 1);
            assert_eq!(parameters[2].text().unwrap().len(), 66);
        }
        if count == 4 {
            // No requests, so an empty list.
            assert!(parameters[3].items().is_empty());
        }
    }
}

#[test]
fn forkchoice() {
    let call = forkchoice_updated(&Spec::mainnet(Fork::Gloas), &[1; 32], &[0; 32], &[0; 32], 3);
    let (method, parameters) = parameters(&call);
    assert_eq!(method, "engine_forkchoiceUpdatedV4");
    assert!(parameters[1].is_null());
    assert_eq!(
        parameters[0].get("headBlockHash").unwrap().bytes(),
        Some(vec![1; 32])
    );
    let call = forkchoice_updated(&Spec::mainnet(Fork::Fulu), &[1; 32], &[0; 32], &[0; 32], 3);
    assert_eq!(parameters_of(&call), "engine_forkchoiceUpdatedV3");
    assert!(exchange_capabilities(1).contains("engine_newPayloadV5"));
}

fn parameters_of(call: &str) -> String {
    parameters(call).0
}

#[test]
fn statuses() {
    let hash = format!("0x{}", "11".repeat(32));
    let answer = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"status":"INVALID","latestValidHash":"{hash}","validationError":"bad"}}}}"#
    );
    let status = read_payload_status(answer.as_bytes()).unwrap();
    assert_eq!(status.status, Status::Invalid);
    assert_eq!(status.latest_valid_hash, Some([0x11; 32]));
    assert_eq!(status.error.as_deref(), Some("bad"));
    let answer = br#"{"jsonrpc":"2.0","id":1,"result":{"status":"SYNCING","latestValidHash":null,"validationError":null}}"#;
    let status = read_payload_status(answer).unwrap();
    assert_eq!(
        (status.status, status.latest_valid_hash),
        (Status::Syncing, None)
    );
    let answer = br#"{"jsonrpc":"2.0","id":2,"result":{"payloadStatus":{"status":"VALID","latestValidHash":null},"payloadId":null}}"#;
    assert_eq!(
        read_forkchoice_status(answer).unwrap().status,
        Status::Valid
    );
    let answer =
        br#"{"jsonrpc":"2.0","id":3,"error":{"code":-38005,"message":"Unsupported fork"}}"#;
    assert_eq!(
        read_payload_status(answer),
        Err(EngineError::Call(
            "-38005".to_string(),
            "Unsupported fork".to_string()
        ))
    );
    assert!(read_payload_status(br#"{"result":{"status":"MAYBE"}}"#).is_err());
    assert!(read_payload_status(b"not json").is_err());
    let short = br#"{"result":{"status":"VALID","latestValidHash":"0x11"}}"#;
    assert!(read_payload_status(short).is_err());
}

/// The fork of a network as the execution specs' tests name them.
fn fork_of(network: &str) -> Option<Fork> {
    Some(match network {
        "Paris" => Fork::Bellatrix,
        "Shanghai" => Fork::Capella,
        "Cancun" => Fork::Deneb,
        "Prague" => Fork::Electra,
        "Osaka" => Fork::Fulu,
        "Amsterdam" => Fork::Gloas,
        "Bogota" => Fork::Heze,
        _ => return None,
    })
}

/// Whether two values are the same, with the members of objects in any order.
fn same(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Object(x), Json::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(name, value)| b.get(name).is_some_and(|other| same(value, other)))
        }
        (Json::List(x), Json::List(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q))
        }
        (Json::Text(x), Json::Text(y)) => x.eq_ignore_ascii_case(y),
        _ => json::write(a) == json::write(b),
    }
}

/// Whether a call has more withdrawals, or more requests to withdraw or
/// consolidate, than a beacon block may have. An execution client takes any
/// number.
fn has_too_many(s: &Spec, parameters: &[Json]) -> bool {
    let withdrawals = parameters
        .first()
        .and_then(|payload| payload.get("withdrawals"));
    if withdrawals.is_some_and(|list| list.items().len() as u64 > s.max_withdrawals_per_payload) {
        return true;
    }
    let requests = parameters.get(3).map(|list| list.items()).unwrap_or(&[]);
    requests.iter().any(|request| {
        let bytes = request.bytes().unwrap_or_default();
        let count = bytes.len().saturating_sub(1) as u64;
        match bytes.first() {
            Some(1) => count / 76 > s.max_withdrawal_requests_per_payload,
            Some(2) => count / 116 > s.max_consolidation_requests_per_payload,
            _ => false,
        }
    })
}

/// Whether a call has requests to register post-quantum keys. Their layout
/// in tests-hegota-devnet@v0.1.0 is newer than Heze's in beta.6, which this
/// repository follows. `devnet/heze-beta6.patch` has the newer one.
fn has_newer_registrations(s: &Spec, parameters: &[Json]) -> bool {
    let requests = parameters.get(3).map(|list| list.items()).unwrap_or(&[]);
    s.has(Fork::Heze)
        && requests.iter().any(|request| {
            let bytes = request.bytes().unwrap_or_default();
            matches!(bytes.first(), Some(5 | 6))
        })
}

/// Reads each call, writes it again, and checks that it is the same and that
/// its payload has the block hash that it says. Gives the count of each fork,
/// and of the calls that no beacon block could make.
fn round_trips(lines: &str) -> (Vec<(Fork, usize)>, usize, usize) {
    let mut counts: Vec<(Fork, usize)> = Vec::new();
    let mut too_many = 0;
    let mut newer = 0;
    for (number, line) in lines.lines().enumerate() {
        let test = parse(line.as_bytes()).unwrap();
        let fork = fork_of(test.get("network").unwrap().text().unwrap()).unwrap();
        let s = Spec::mainnet(fork);
        let version = test.get("version").unwrap().text().unwrap();
        assert_eq!(
            new_payload_version(fork).unwrap().to_string(),
            version,
            "line {number}"
        );
        let parameters = test.get("params").unwrap().items();
        let Some(request) = read_new_payload(&s, parameters) else {
            if has_newer_registrations(&s, parameters) {
                newer += 1;
            } else {
                assert!(has_too_many(&s, parameters), "line {number}");
                too_many += 1;
            }
            continue;
        };
        let payload = &request.execution_payload;
        let hash = payload_hash::block_hash(
            &s,
            payload,
            &request.parent_beacon_block_root,
            &request.execution_requests,
        );
        assert_eq!(hash, payload.block_hash, "line {number}");
        let again = parse(new_payload(&s, &request, 1).unwrap().as_bytes()).unwrap();
        let written = again.get("params").unwrap();
        assert!(
            same(written, test.get("params").unwrap()),
            "line {number}: {}",
            json::write(written)
        );
        match counts.iter_mut().find(|(other, _)| *other == fork) {
            Some((_, count)) => *count += 1,
            None => counts.push((fork, 1)),
        }
    }
    (counts, too_many, newer)
}

/// A sample of the calls in `blockchain_tests_engine` of the execution specs' release
/// tests-hegota-devnet@v0.1.0.
#[test]
fn calls_of_the_execution_specs() {
    let (counts, too_many, newer) = round_trips(include_str!("fixtures.jsonl"));
    assert_eq!((counts.len(), too_many, newer), (7, 0, 0));
}

/// All of them, from a file with a call on each line, if `ENGINE_FIXTURES` names
/// one. See docs/TESTS.md.
#[test]
fn all_calls_of_the_execution_specs() {
    let Ok(path) = std::env::var("ENGINE_FIXTURES") else {
        return;
    };
    let (counts, too_many, newer) = round_trips(&std::fs::read_to_string(path).unwrap());
    println!(
        "{counts:?}, {too_many} with more than a block may have, \
         {newer} with registrations newer than beta.6"
    );
}

#[test]
fn bad_payloads() {
    let line = include_str!("fixtures.jsonl").lines().last().unwrap();
    // Json has no Clone, so each case reads the line again.
    let fresh = || {
        let test = parse(line.as_bytes()).unwrap();
        let Some(Json::List(parameters)) = test.get("params") else {
            panic!()
        };
        parameters
            .iter()
            .map(|item| parse(json::write(item).as_bytes()).unwrap())
            .collect::<Vec<Json>>()
    };
    let s = Spec::mainnet(Fork::Heze);
    let parameters = fresh();
    assert!(read_new_payload(&s, &parameters).is_some());
    // Too few parameters, or a version of another fork.
    assert!(read_new_payload(&s, &parameters[..3]).is_none());
    assert!(read_new_payload(&Spec::mainnet(Fork::Fulu), &parameters).is_none());
    let change = |name: &str, value: &str| {
        let mut parameters = fresh();
        let Json::Object(members) = &mut parameters[0] else {
            panic!()
        };
        for (other, member) in members.iter_mut() {
            if other == name {
                *member = Json::Text(value.to_string());
            }
        }
        read_new_payload(&s, &parameters).is_some()
    };
    assert!(change("gasUsed", "0x1"));
    for (name, value) in [
        ("gasUsed", "0x01"),
        ("gasUsed", "0x"),
        ("gasUsed", "1"),
        ("gasUsed", "0x10000000000000000"),
        ("baseFeePerGas", &format!("0x1{}", "0".repeat(64))),
        ("feeRecipient", "0x00"),
        ("extraData", &format!("0x{}", "00".repeat(33))),
    ] {
        assert!(!change(name, value), "{name} {value}");
    }
    let mut parameters_with_more = fresh();
    let Json::Object(members) = &mut parameters_with_more[0] else {
        panic!()
    };
    members.push(("other".to_string(), Json::Null));
    assert!(read_new_payload(&s, &parameters_with_more).is_none());
    // Requests out of order, of an unknown kind, or empty.
    let requests = |items: &[&str]| {
        let items: Vec<Json> = items
            .iter()
            .map(|item| Json::Text(item.to_string()))
            .collect();
        read_requests(&s, &items).is_some()
    };
    let withdrawal = format!("0x01{}", "11".repeat(76));
    let consolidation = format!("0x02{}", "22".repeat(116));
    assert!(requests(&[&withdrawal, &consolidation]));
    assert!(!requests(&[&consolidation, &withdrawal]));
    assert!(!requests(&[&withdrawal, &withdrawal]));
    assert!(!requests(&["0x01"]));
    assert!(!requests(&["0x07"]));
    assert!(!requests(&[&format!("0x01{}", "11".repeat(75))]));
}

/// Izar has the kinds of Heze, and no more.
#[test]
fn requests_of_izar() {
    let read = |fork: Fork, items: &[String]| {
        let items: Vec<Json> = items.iter().map(|item| Json::Text(item.clone())).collect();
        read_requests(&Spec::mainnet(fork), &items)
    };
    let of_kind = |kind: u8, size: usize| format!("0x0{kind}{}", "33".repeat(size));
    let s = Spec::mainnet(Fork::Izar);
    let first = of_kind(5, ValidatorPqRegistrationRequest::fixed_size(&s).unwrap());
    let last = of_kind(6, BuilderPqRegistrationRequest::fixed_size(&s).unwrap());
    let items = [first.clone(), last.clone()];
    for fork in [Fork::Heze, Fork::Izar] {
        let requests = read(fork, &items).unwrap();
        assert_eq!(requests.validator_pq_registrations.len(), 1);
        assert_eq!(requests.builder_pq_registrations.len(), 1);
        let list = transition::requests_list(&Spec::mainnet(fork), &requests);
        let back: Vec<String> = list.iter().map(|bytes| json::to_hex(bytes)).collect();
        assert_eq!(back, items);
        assert!(read(fork, &[last.clone(), first.clone()]).is_none());
        // The sizes that exits and thresholds had in earlier versions of the specs, and one
        // that the last kind could be taken for.
        let of_last = BuilderPqRegistrationRequest::fixed_size(&s).unwrap();
        for (kind, size) in [(7, 40), (8, 68), (9, 40), (7, of_last)] {
            assert!(read(fork, &[of_kind(kind, size)]).is_none(), "{kind}");
        }
    }
    assert!(read(Fork::Gloas, &items).is_none());
}

fn attributes() -> PayloadAttributes {
    PayloadAttributes {
        timestamp: 0x1234,
        prev_randao: [5; 32],
        suggested_fee_recipient: [6; 20],
        withdrawals: vec![Withdrawal {
            index: 1,
            validator_index: 2,
            address: [3; 20],
            amount: 4,
        }],
        parent_beacon_block_root: [7; 32],
        slot_number: 0x99,
        target_gas_limit: 60_000_000,
    }
}

#[test]
fn asking_for_payloads() {
    // The version of each call, and how many members the attributes have.
    let cases = [
        (Fork::Bellatrix, 1, 1, 3),
        (Fork::Capella, 2, 2, 4),
        (Fork::Deneb, 3, 3, 5),
        (Fork::Electra, 3, 4, 5),
        (Fork::Fulu, 3, 5, 5),
        (Fork::Gloas, 4, 6, 7),
        (Fork::Heze, 4, 6, 7),
    ];
    for (fork, updated, get, count) in cases {
        let s = Spec::mainnet(fork);
        let call = forkchoice_updated_with(&s, &[1; 32], &[2; 32], &[3; 32], &attributes(), 9);
        let (method, parameters) = parameters(&call.unwrap());
        assert_eq!(method, format!("engine_forkchoiceUpdatedV{updated}"));
        let hash = parameters[0].get("finalizedBlockHash").unwrap();
        assert_eq!(hash.bytes(), Some(vec![3; 32]));
        let members = &parameters[1];
        assert_eq!(members.members().len(), count);
        assert_eq!(members.get("timestamp").unwrap().text(), Some("0x1234"));
        assert_eq!(
            members.get("suggestedFeeRecipient").unwrap().bytes(),
            Some(vec![6; 20])
        );
        if let Some(withdrawals) = members.get("withdrawals") {
            let amount = withdrawals.items()[0].get("amount").unwrap();
            assert_eq!(amount.text(), Some("0x4"));
        }
        if let Some(root) = members.get("parentBeaconBlockRoot") {
            assert_eq!(root.bytes(), Some(vec![7; 32]));
        }
        if let Some(slot) = members.get("slotNumber") {
            assert_eq!(slot.text(), Some("0x99"));
            let limit = members.get("targetGasLimit").unwrap();
            assert_eq!(limit.text(), Some("0x3938700"));
        }
        assert_eq!(parameters.len(), 2);
        let (method, parameters) = self::parameters(&get_payload(&s, &[8; 8], 1).unwrap());
        assert_eq!(method, format!("engine_getPayloadV{get}"));
        assert_eq!(parameters[0].text(), Some("0x0808080808080808"));
        assert!(exchange_capabilities(1).contains(&method));
    }
    let s = Spec::mainnet(Fork::Altair);
    assert!(get_payload(&s, &[8; 8], 1).is_none());
    let zero = [0; 32];
    assert!(forkchoice_updated_with(&s, &zero, &zero, &zero, &attributes(), 1).is_none());
}

#[test]
fn columns_that_are_kept() {
    let columns = custody_columns(&[0, 9, 127, 128, u64::MAX]);
    let mut expected = [0; 16];
    (expected[0], expected[1], expected[15]) = (1, 2, 0x80);
    assert_eq!(columns, expected);
    let forkchoice = Forkchoice {
        head: [1; 32],
        safe: [2; 32],
        finalized: [3; 32],
    };
    let call = |fork: Fork, attributes: Option<&PayloadAttributes>| {
        let s = Spec::mainnet(fork);
        let call = forkchoice_call(&s, &forkchoice, attributes, Some(&columns), 1);
        parameters(&call.unwrap()).1
    };
    let parameters = call(Fork::Gloas, None);
    assert_eq!(parameters.len(), 3);
    assert!(parameters[1].is_null());
    assert_eq!(
        parameters[2].text(),
        Some("0x01020000000000000000000000000080")
    );
    let parameters = call(Fork::Gloas, Some(&attributes()));
    assert_eq!(parameters[1].members().len(), 7);
    assert_eq!(parameters.len(), 3);
    // Older versions have no such parameter.
    assert_eq!(call(Fork::Fulu, None).len(), 2);
}

#[test]
fn payload_ids() {
    let answer = |id: &str| {
        let status = r#"{"status":"VALID","latestValidHash":null,"validationError":null}"#;
        read_forkchoice_answer(
            format!(r#"{{"id":1,"result":{{"payloadStatus":{status}{id}}}}}"#).as_bytes(),
        )
    };
    let id = |text: &str| answer(text).unwrap().payload_id;
    assert_eq!(
        id(r#","payloadId":"0x0300000000000001""#),
        Some([3, 0, 0, 0, 0, 0, 0, 1])
    );
    assert_eq!(id(r#","payloadId":null"#), None);
    assert_eq!(id(""), None);
    assert!(answer(r#","payloadId":"0x03""#).is_err());
    assert!(answer(r#","payloadId":7"#).is_err());
}

/// The answer to `engine_getPayload` with the payload of a call in the fixtures.
fn built_answer(fork: Fork, change: impl Fn(&str) -> String) -> (Spec, String) {
    let line = include_str!("fixtures.jsonl")
        .lines()
        .find(|line| {
            let test = parse(line.as_bytes()).unwrap();
            fork_of(test.get("network").unwrap().text().unwrap()) == Some(fork)
        })
        .unwrap();
    let test = parse(line.as_bytes()).unwrap();
    let payload = json::write(&test.get("params").unwrap().items()[0]);
    let mut s = Spec::mainnet(fork);
    // Blobs of 32 bytes, so that the test stays small.
    s.field_elements_per_blob = 1;
    if fork == Fork::Bellatrix {
        // geth adds what later forks have.
        let more = format!(r#"{},"withdrawals":null}}"#, &payload[..payload.len() - 1]);
        return (s, change(&format!(r#"{{"id":1,"result":{more}}}"#)));
    }
    let point = format!(r#""0x{}""#, "ab".repeat(48));
    let proofs = vec![point.as_str(); if fork >= Fork::Fulu { 128 } else { 1 }].join(",");
    let blob = format!(r#""0x{}""#, "cd".repeat(32));
    let mut text = format!(r#"{{"id":1,"result":{{"executionPayload":{payload}"#);
    text.push_str(r#","blockValue":"0x1234""#);
    if fork >= Fork::Deneb {
        text.push_str(&format!(
            r#","blobsBundle":{{"commitments":[{point}],"proofs":[{proofs}],"blobs":[{blob}]}}"#
        ));
        text.push_str(r#","shouldOverrideBuilder":true"#);
    }
    if fork >= Fork::Electra {
        let request = format!(r#""0x01{}""#, "11".repeat(76));
        text.push_str(&format!(r#","executionRequests":[{request}]"#));
    }
    text.push_str("}}");
    (s, change(&text))
}

#[test]
fn built_payloads() {
    let as_is = |text: &str| text.to_string();
    for fork in [
        Fork::Bellatrix,
        Fork::Capella,
        Fork::Deneb,
        Fork::Electra,
        Fork::Fulu,
        Fork::Gloas,
    ] {
        let (s, text) = built_answer(fork, as_is);
        let built = read_built_payload(&s, text.as_bytes()).ok().unwrap();
        assert!(built.payload.block_hash != [0; 32]);
        let has_value = fork >= Fork::Capella;
        assert_eq!(
            built.value[30..],
            if has_value { [0x12, 0x34] } else { [0, 0] }
        );
        assert_eq!(built.blobs.blobs.len(), (fork >= Fork::Deneb) as usize);
        assert_eq!(built.should_override_builder, fork >= Fork::Deneb);
        let count = built.requests.withdrawals.len();
        assert_eq!(count, (fork >= Fork::Electra) as usize);
    }
    let refused = |fork: Fork, from: &str, to: &str| {
        let (s, text) = built_answer(fork, |text| {
            assert!(text.contains(from));
            text.replacen(from, to, 1)
        });
        read_built_payload(&s, text.as_bytes()).is_err()
    };
    let blob = "cd".repeat(32);
    assert!(refused(Fork::Fulu, &blob, "cd"));
    assert!(refused(Fork::Fulu, r#""proofs":["#, r#""proofs":["0x00","#));
    assert!(refused(
        Fork::Deneb,
        r#""commitments":["#,
        r#""commitments":[],"other":["#
    ));
    assert!(refused(
        Fork::Fulu,
        r#""blockValue":"0x"#,
        r#""blockValue":"0x0"#
    ));
    assert!(refused(Fork::Electra, "executionRequests", "requests"));
    assert!(refused(Fork::Capella, "stateRoot", "root"));
    let unknown = br#"{"id":1,"error":{"code":-38001,"message":"Unknown payload"}}"#;
    let error = read_built_payload(&Spec::mainnet(Fork::Fulu), unknown).err();
    assert_eq!(
        error,
        Some(EngineError::Call(
            "-38001".to_string(),
            "Unknown payload".to_string()
        ))
    );
}

#[test]
fn versions_of_clients() {
    let own = ClientVersion {
        code: "RC".to_string(),
        name: "eth-cl-rattle".to_string(),
        version: "v1".to_string(),
        commit: "0x00000000".to_string(),
    };
    let asked = get_client_version(&own, 7);
    assert_eq!(
        asked,
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"engine_getClientVersionV1\",\"params\":\
         [{\"code\":\"RC\",\"name\":\"eth-cl-rattle\",\"version\":\"v1\",\"commit\":\"0x00000000\"}]}"
    );
    let read = |clients: &str| {
        read_client_version(
            format!("{{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{clients}}}").as_bytes(),
        )
    };
    let client = |code: &str, name: &str, commit: &str| {
        format!(
            "{{\"code\":\"{code}\",\"name\":\"{name}\",\"version\":\"1\",\"commit\":\"{commit}\"}}"
        )
    };
    // The first of several. A commit can lack the 0x, or be whole.
    let (geth, besu) = (
        client("GE", "geth", "fa4ff922"),
        client("BU", "besu", "0x1234567890"),
    );
    let first = read(&format!("[{geth},{besu}]")).unwrap();
    assert_eq!(
        (first.name.as_str(), first.commit.as_str()),
        ("geth", "0xfa4ff922")
    );
    assert_eq!(read(&format!("[{besu}]")).unwrap().commit, "0x12345678");
    for wrong in [
        "[]".to_string(),
        "null".to_string(),
        "[7]".to_string(),
        geth.clone(),
        format!("[{}]", client("GETH", "geth", "0xfa4ff922")),
        format!("[{}]", client("\u{e9}", "geth", "0xfa4ff922")),
        format!("[{}]", client("GE", "geth", "0xfa4f")),
        format!("[{}]", client("GE", "geth", "unknown!")),
        format!("[{}]", client("GE", &"g".repeat(129), "0xfa4ff922")),
        geth.replace("version", "number"),
    ] {
        assert!(read(&wrong).is_err(), "{wrong}");
    }
    let error = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"no such method"}}"#;
    assert!(matches!(
        read_client_version(error),
        Err(EngineError::Call(..))
    ));
}

#[test]
fn blobs_of_the_pool() {
    let commitments = [[0xc0; 48], [0x80; 48]];
    let (method, call) = {
        let text = get_blobs(&commitments, 7);
        let call = parse(text.as_bytes()).unwrap();
        (
            call.get("method").unwrap().text().unwrap().to_string(),
            call,
        )
    };
    assert_eq!(method, GET_BLOBS);
    assert!(exchange_capabilities(1).contains(GET_BLOBS));
    let params = call.get("params").unwrap().items();
    assert_eq!(params.len(), 1);
    let hashes = params[0].items();
    assert_eq!(hashes.len(), 2);
    for (hash, commitment) in hashes.iter().zip(&commitments) {
        let hash = hash.bytes().unwrap();
        assert_eq!(hash[0], 1);
        assert_eq!(hash[1..], hashes::sha256(commitment)[1..]);
    }

    // Blobs of 32 bytes, so that the test stays small.
    let mut s = Spec::mainnet(Fork::Gloas);
    s.field_elements_per_blob = 1;
    let item = |blob: u8, proofs: usize| {
        let proof = format!(r#""0x{}""#, format!("{:02x}", blob + 1).repeat(48));
        let proofs = vec![proof.as_str(); proofs].join(",");
        let blob = format!("{blob:02x}").repeat(32);
        format!(r#"{{"blob":"0x{blob}","proofs":[{proofs}]}}"#)
    };
    let read = |result: &str| {
        let text = format!(r#"{{"jsonrpc":"2.0","id":7,"result":{result}}}"#);
        read_blobs(&s, &commitments, text.as_bytes())
    };
    let (first, second) = (item(3, 128), item(5, 128));
    let bundle = read(&format!("[{first},{second}]")).unwrap().unwrap();
    assert!(bundle.has_right_counts(&s));
    assert_eq!(bundle.commitments, commitments);
    assert_eq!(bundle.blobs, [vec![3; 32], vec![5; 32]]);
    assert_eq!((bundle.proofs[127], bundle.proofs[128]), ([4; 48], [6; 48]));
    // The client lacks all, or one.
    assert!(read("null").unwrap().is_none());
    assert!(read(&format!("[{first},null]")).unwrap().is_none());
    for wrong in [
        "[]".to_string(),
        "{}".to_string(),
        format!("[{first}]"),
        format!("[{first},{second},{second}]"),
        format!("[{first},{}]", item(5, 127)),
        format!("[{first},{}]", second.replace("0505", "05")),
        format!("[{first},{}]", second.replace("0x05", "0x0g")),
        format!("[{first},{}]", second.replace("proofs", "proof")),
        format!("[{first},7]"),
    ] {
        assert!(read(&wrong).is_err(), "{}", &wrong[..wrong.len().min(80)]);
    }
    let error = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"no such method"}}"#;
    assert!(matches!(
        read_blobs(&s, &commitments, error),
        Err(EngineError::Call(..))
    ));
}

#[test]
fn bodies_of_old_payloads() {
    let hashes = [[0xab; 32], [0xcd; 32]];
    let call = parse(get_bodies(&hashes, 9).as_bytes()).unwrap();
    assert_eq!(call.get("method").unwrap().text(), Some(GET_BODIES));
    assert!(exchange_capabilities(1).contains(GET_BODIES));
    let params = call.get("params").unwrap().items();
    assert_eq!(params.len(), 1);
    let asked: Vec<Vec<u8>> = params[0]
        .items()
        .iter()
        .map(|hash| hash.bytes().unwrap())
        .collect();
    assert_eq!(asked, [vec![0xab; 32], vec![0xcd; 32]]);

    let s = Spec::mainnet(Fork::Gloas);
    // As eth-rattle writes them: withdrawals with their four members, and the block access
    // list as data.
    let first = r#"{"transactions":["0x02f8","0x01"],"withdrawals":[{"index":"0x7","validatorIndex":"0x2a","address":"0x1111111111111111111111111111111111111111","amount":"0x3e8"}],"blockAccessList":"0xc0c1"}"#;
    let second = r#"{"transactions":[],"withdrawals":[],"blockAccessList":null}"#;
    let read = |result: &str| {
        let text = format!(r#"{{"jsonrpc":"2.0","id":9,"result":{result}}}"#);
        read_bodies(&s, 2, text.as_bytes())
    };
    let bodies = read(&format!("[{first},{second}]")).unwrap();
    let body = bodies[0].clone().unwrap();
    let transactions: Vec<Vec<u8>> = body.transactions.iter().map(|t| t.to_vec()).collect();
    assert_eq!(transactions, [vec![0x02, 0xf8], vec![0x01]]);
    let withdrawal = Withdrawal {
        index: 7,
        validator_index: 42,
        address: [0x11; 20],
        amount: 1000,
    };
    assert!(body.withdrawals.to_vec() == [withdrawal]);
    assert_eq!(body.block_access_list.to_vec(), [0xc0, 0xc1]);
    // Null for what is pruned or not there.
    let empty = bodies[1].clone().unwrap();
    assert!(empty.transactions.is_empty() && empty.block_access_list.is_empty());
    assert!(read(&format!("[null,{second}]")).unwrap()[0].is_none());

    // A body goes into a payload, and comes out the same.
    let mut payload = types::ExecutionPayload::zero(&s);
    payload.block_number = 5;
    body.clone().fill(&mut payload);
    assert!(Body::of(&payload) == body);
    assert_eq!(payload.block_number, 5);
    // An access list that is there stays, whether or not the client has it too.
    payload.block_access_list = types::Seq::new(vec![0xc2]);
    for (body, count) in [(empty, 0), (body, 2)] {
        body.fill(&mut payload);
        assert_eq!(payload.transactions.len(), count);
        assert_eq!(payload.block_access_list.to_vec(), [0xc2]);
    }

    let too_many = format!("[{}]", vec![r#""0x01""#; 1_048_577].join(","));
    for wrong in [
        "[]".to_string(),
        "null".to_string(),
        format!("[{first}]"),
        format!("[{first},{second},{second}]"),
        format!("[{first},7]"),
        format!(
            "[{first},{}]",
            second.replace("transactions", "transaction")
        ),
        format!("[{first},{}]", first.replace("0x02f8", "0x02g8")),
        format!("[{first},{}]", first.replace("0x3e8", "3e8")),
        format!(
            "[{first},{}]",
            second.replace(
                r#""transactions":[]"#,
                &format!(r#""transactions":{too_many}"#)
            )
        ),
    ] {
        assert!(
            read(&wrong).is_err(),
            "{}",
            &wrong[wrong.len().saturating_sub(120)..]
        );
    }
    let error = br#"{"jsonrpc":"2.0","id":9,"error":{"code":-38004,"message":"too many bodies"}}"#;
    assert!(matches!(
        read_bodies(&s, 2, error),
        Err(EngineError::Call(..))
    ));
}

#[test]
fn eip8288_transport_and_fork_boundary() {
    let (mut s, mut req) = request(Fork::Heze);
    let old = types::encode(&s, &req.execution_payload);
    assert_eq!(
        parameters_of(&new_payload(&s, &req, 1).unwrap()),
        "engine_newPayloadV5"
    );
    assert_eq!(
        parameters_of(&get_payload(&s, &[0; 8], 1).unwrap()),
        "engine_getPayloadV6"
    );
    assert_eq!(bodies_method(&s), GET_BODIES);
    s.eip8288 = true;
    let fcu = forkchoice_updated(&s, &[1; 32], &[0; 32], &[0; 32], 3);
    assert_eq!(parameters_of(&fcu), "engine_forkchoiceUpdatedV4");
    assert!(!exchange_capabilities(0).contains("engine_forkchoiceUpdatedV5"));
    assert_eq!(new_payload_version_for(&s.at(Fork::Gloas)), Some(5));
    assert_eq!(
        parameters_of(&get_payload(&s, &[0; 8], 1).unwrap()),
        "engine_getPayloadV8"
    );
    assert_eq!(
        parameters_of(&get_bodies_for(&s, &[[1; 32]], 2)),
        GET_BODIES_V3
    );
    for method in [
        "engine_getPayloadV8",
        "engine_newPayloadV7",
        GET_BODIES_V3,
        GET_RANGE_V3,
    ] {
        assert!(exchange_capabilities(0).contains(method));
    }
    assert!(types::ExecutionPayload::read(&s, &old).is_err());
    let empty = req.execution_payload.root(&s);
    for proof in [vec![], vec![0, 1, 2, 0xff]] {
        req.execution_payload.dependency_proof = types::Seq::new(proof.clone());
        let (method, params) = parameters(&new_payload(&s, &req, 1).unwrap());
        assert_eq!(method, "engine_newPayloadV7");
        assert_eq!(params.len(), 4);
        assert_eq!(
            params[0].get("dependencyProof").unwrap().text().unwrap(),
            json::to_hex(&proof)
        );
        assert!(read_new_payload(&s, &params).unwrap() == req);
        let ssz = types::encode(&s, &req.execution_payload);
        assert_eq!(ssz.len(), old.len() + 4 + proof.len());
        assert!(types::ExecutionPayload::read(&s, &ssz).unwrap() == req.execution_payload);
        assert_eq!(empty == req.execution_payload.root(&s), proof.is_empty());
    }
    s.eip8288 = false;
    assert!(new_payload(&s, &req, 1).is_none());
}

#[test]
fn eip8288_requires_bounded_data() {
    let (mut s, req) = request(Fork::Heze);
    let original = new_payload(&s, &req, 1).unwrap();
    s.eip8288 = true;
    assert!(read_new_payload(&s, &parameters(&original).1).is_none());
    let call = new_payload(&s, &req, 1).unwrap();
    let built = |data: &str| {
        let text = call.replace(
            r#""dependencyProof":"0x""#,
            &format!(r#""dependencyProof":{data}"#),
        );
        let payload = json::write(&parameters(&text).1[0]);
        let answer = format!(
            r#"{{"result":{{"executionPayload":{payload},"blockValue":"0x0","blobsBundle":{{"commitments":[],"proofs":[],"blobs":[]}},"executionRequests":[]}}}}"#
        );
        read_built_payload(&s, answer.as_bytes())
    };
    for data in [
        "null",
        "true",
        r#""""#,
        r#""01""#,
        r#""0x1""#,
        r#""0xgg""#,
        r#""0X00""#,
    ] {
        assert!(built(data).is_err(), "{data}");
    }
    let max = types::shape::MAX_DEPENDENCY_PROOF_BYTES as usize;
    let mut payload = built(&format!(r#""0x{}""#, "ab".repeat(max)))
        .unwrap()
        .payload;
    assert_eq!(payload.dependency_proof.len(), max);
    payload.dependency_proof.push(1);
    assert!(types::ExecutionPayload::read(&s, &types::encode(&s, &payload)).is_err());
    assert!(built(&format!(r#""0x{}""#, "ab".repeat(max + 1))).is_err());
}

#[test]
fn eip8288_body_availability() {
    let mut s = Spec::minimal(Fork::Heze);
    s.eip8288 = true;
    let (method, params) = parameters(&get_bodies_by_range(&s, 10, 3, 9).unwrap());
    assert_eq!(method, GET_RANGE_V3);
    assert_eq!(params[0].text(), Some("0xa"));
    assert_eq!(params[1].text(), Some("0x3"));
    for (start, count) in [(0, 1), (1, 0), (1, MOST_BODIES + 1), (u64::MAX, 2)] {
        assert!(get_bodies_by_range(&s, start, count, 1).is_none());
    }
    let response=br#"{"result":[null,{"transactions":[],"dependencyProof":null},{"transactions":[],"dependencyProof":"0x"}]}"#;
    let bodies = read_bodies_by_range(&s, 4, response).unwrap();
    assert!(bodies[0].is_none());
    assert!(bodies[1].as_ref().unwrap().dependency_proof.is_none());
    assert!(
        bodies[2]
            .as_ref()
            .unwrap()
            .dependency_proof
            .as_ref()
            .unwrap()
            .is_empty()
    );
    assert!(read_bodies_by_range(&s, 2, response).is_err());
    assert!(read_bodies(&s, 4, response).is_err());
    assert!(read_bodies(&s, 1, br#"{"result":[{"transactions":[]}]}"#).is_err());
    let mut payload = types::ExecutionPayload::zero(&s);
    payload.dependency_proof.push(7);
    bodies[1].clone().unwrap().fill(&mut payload);
    assert_eq!(&payload.dependency_proof[..], &[7]);
}
