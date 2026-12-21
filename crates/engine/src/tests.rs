use crate::*;
use json::{Json, parse};
use types::{Fork, NewPayloadRequest, Spec, Ssz, Withdrawal};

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

#[test]
fn http() {
    let address = Address::parse("http://localhost:8551").unwrap();
    assert_eq!(
        (address.host.as_str(), address.path.as_str()),
        ("localhost:8551", "/")
    );
    assert_eq!(Address::parse("http://el/x").unwrap().host, "el:8551");
    assert_eq!(Address::parse("http://[::1]").unwrap().host, "[::1]:8551");
    assert!(Address::parse("https://el").is_none());
    assert!(Address::parse("http://user@el").is_none());

    let request = String::from_utf8(post(&address, "T", "{}")).unwrap();
    assert!(request.starts_with("POST / HTTP/1.1\r\nHost: localhost:8551\r\n"));
    assert!(request.contains("Authorization: Bearer T\r\n"));
    assert!(request.ends_with("Content-Length: 2\r\n\r\n{}"));

    let answer =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 5\r\n\r\nhelloNEXT";
    for end in 0..answer.len() - 4 {
        assert_eq!(read_response(&answer[..end]), Reading::More, "{end}");
    }
    assert_eq!(
        read_response(answer),
        Reading::Done {
            status: 200,
            body: b"hello".to_vec(),
            used: answer.len() - 4
        }
    );
    let chunked = b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\na;x=y\r\n0123456789\r\n0\r\n\r\n";
    for end in 0..chunked.len() {
        assert_eq!(read_response(&chunked[..end]), Reading::More, "{end}");
    }
    assert_eq!(
        read_response(chunked),
        Reading::Done {
            status: 401,
            body: b"abc0123456789".to_vec(),
            used: chunked.len()
        }
    );
    for bad in [
        &b"SPDY/3 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
    ] {
        assert!(
            matches!(read_response(bad), Reading::Bad(_)),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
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
