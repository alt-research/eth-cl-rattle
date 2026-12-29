// Answers that are made in parts are the same as those made at once, and all of one is from one
// state. What is expected is written here with `format!`, or by the code for small values.

use super::*;
use crate::parts::PART;
use crate::text::{Count, Out, put_digits, put_hex};
use crate::values::to_json;
use types::{FAR_FUTURE, Validator};

/// The epoch of the states here.
const EPOCH: u64 = 10;

/// All statuses, with what makes them: the epochs of eligibility, activation, exit and
/// withdrawal, whether it is slashed, and the balance.
const KINDS: [(&str, [u64; 4], bool, u64); 9] = [
    ("pending_initialized", [FAR_FUTURE; 4], false, 1),
    ("pending_queued", [3, 20, FAR_FUTURE, FAR_FUTURE], false, 31),
    (
        "active_ongoing",
        [0, 5, FAR_FUTURE, FAR_FUTURE],
        false,
        32_000_000_000,
    ),
    ("active_exiting", [0, 5, 20, 276], false, 99_999_999),
    ("active_slashed", [0, 5, 20, 8202], true, 100_000_000),
    ("exited_unslashed", [0, 5, 8, 264], false, 2_048_000_000_001),
    (
        "exited_slashed",
        [0, 5, 8, 8200],
        true,
        10_000_000_000_000_000,
    ),
    ("withdrawal_possible", [0, 5, 8, 9], false, u64::MAX - 1),
    ("withdrawal_done", [0, 5, 8, 9], false, 0),
];

fn kind(index: u64) -> &'static (&'static str, [u64; 4], bool, u64) {
    &KINDS[(index % 9) as usize]
}

fn balance(index: u64) -> u64 {
    let (_, _, _, balance) = kind(index);
    // Some differ, but none becomes zero or gets another length by chance.
    if index % 9 == 2 {
        balance + index
    } else {
        *balance
    }
}

/// A node whose state has so many validators, of all kinds.
fn with_validators(fork: Fork, count: u64) -> Small {
    let mut node = small(fork);
    let s = &node.spec;
    let state = &mut node.state;
    state.slot = EPOCH * s.slots_per_epoch + 3;
    for index in 0..count {
        let mut validator = Validator::zero(s);
        for (place, byte) in validator.pubkey.iter_mut().enumerate() {
            *byte = (index as usize * 31 + place * 7) as u8;
        }
        validator.pubkey[40..].copy_from_slice(&index.to_be_bytes());
        validator.withdrawal_credentials = [(index % 251) as u8; 32];
        let (_, epochs, is_slashed, _) = kind(index);
        validator.effective_balance = index % 3 * 32_000_000_000;
        validator.activation_eligibility_epoch = epochs[0];
        validator.activation_epoch = epochs[1];
        validator.exit_epoch = epochs[2];
        validator.withdrawable_epoch = epochs[3];
        if *is_slashed {
            validator.set_slashed();
        }
        state.validators.push(validator);
        state.balances.push(balance(index));
        state.previous_epoch_participation.push(index as u8);
        state.current_epoch_participation.push((index % 7) as u8);
        state.inactivity_scores.push(index * index);
    }
    node
}

/// An answer about the state with these entries, separated by commas.
fn around(entries: Vec<String>) -> String {
    let entries = entries.join(",");
    format!(r#"{{"execution_optimistic":true,"finalized":false,"data":[{entries}]}}"#)
}

fn entry(node: &Small, index: u64) -> String {
    let validator = node.state.validators.get(index as usize).unwrap();
    let validator = String::from_utf8(to_json(&node.spec, validator)).unwrap();
    format!(
        r#"{{"index":"{index}","balance":"{}","status":"{}","validator":{validator}}}"#,
        balance(index),
        kind(index).0
    )
}

fn entries(node: &Small, indices: impl Iterator<Item = u64>) -> String {
    around(indices.map(|index| entry(node, index)).collect())
}

const ALL: &str = "/eth/v1/beacon/states/head/validators";

fn post(node: &mut Small, path: &str, accept: &str, body: &str) -> (u16, Vec<u8>) {
    let length = body.len();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: a\r\nAccept: {accept}\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
    );
    let (status, _, body) = split(&exchange(node, request.as_bytes()).0);
    (status, body)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether an answer has a header.
fn has(head: &str, name: &str, value: &str) -> bool {
    head.lines().any(|line| line == format!("{name}: {value}"))
}

/// Compares without printing megabytes if they differ.
fn same(left: &[u8], right: &[u8], what: &str) {
    let place = left
        .iter()
        .zip(right)
        .position(|(left, right)| left != right);
    assert!(
        left == right,
        "{what}: {} and {} bytes, first at {place:?}",
        left.len(),
        right.len()
    );
}

/// The parts of an answer, as a server gets them.
fn parts_of(node: &mut Small, path: &str, accept: &str) -> Parts {
    let request = format!("GET {path} HTTP/1.1\r\nHost: a\r\nAccept: {accept}\r\n\r\n");
    let mut connection = Connection::new();
    connection.receive(request.as_bytes());
    connection.serve(node);
    connection.take_parts().unwrap()
}

/// Makes all parts, from the first to the last.
fn all_of(parts: &Parts) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let mut part = Vec::new();
        match parts.put(all.len(), &mut part) {
            Some(is_right) => assert!(is_right, "part {} has another length", all.len()),
            None => return all,
        }
        all.push(part);
    }
}

#[test]
fn numbers_and_bytes_as_text() {
    let mut values = vec![u64::MAX, u64::MAX - 1, 1 << 32, 12_345_678_901_234_567_890];
    for value in 0..=100_000 {
        values.push(value);
    }
    let mut power = 1u64;
    for _ in 0..19 {
        power *= 10;
        values.extend([power - 1, power, power + 1, power / 10 * 7, power / 3]);
    }
    for bit in 0..64 {
        values.extend([1 << bit, (1u64 << bit) - 1, (1u64 << bit) + 1]);
    }
    for value in values {
        let mut out = b"x".to_vec();
        put_digits(&mut out, value);
        assert_eq!(out, format!("x{value}").as_bytes());
        let mut count = Count::default();
        count.digits(value);
        assert_eq!(count.length, out.len() - 1, "{value}");
    }
    let bytes: Vec<u8> = (0..=255).collect();
    for count in 0..=256 {
        let mut out = Vec::new();
        put_hex(&mut out, &bytes[256 - count..]);
        let expected = format!("\"0x{}\"", hex(&bytes[256 - count..]));
        assert_eq!(out, expected.as_bytes());
    }
}

#[test]
fn all_validators() {
    for fork in [
        Fork::Phase0,
        Fork::Electra,
        Fork::Gloas,
        *FORKS.last().unwrap(),
    ] {
        for count in [0, 1, 2, 9, 127, 128, 129, 3000] {
            let mut node = with_validators(fork, count);
            let expected = entries(&node, 0..count);
            let (status, head, body) = get_as(&mut node, ALL, "application/json");
            assert_eq!(status, 200);
            assert!(has(&head, "Content-Length", &expected.len().to_string()));
            same(&body, expected.as_bytes(), ALL);
            same(
                &post(&mut node, ALL, "*/*", "{}").1,
                expected.as_bytes(),
                "a POST",
            );
        }
    }
}

/// With lists that end just before, at and after the borders of what is counted at once.
#[test]
fn borders_of_parts() {
    let mut most = 0;
    for run in 1..=26 {
        for count in [run * 128 - 1, run * 128, run * 128 + 1] {
            let mut node = with_validators(Fork::Electra, count);
            let expected = entries(&node, 0..count);
            if expected.len() <= 1 << 16 {
                continue;
            }
            let parts = parts_of(&mut node, ALL, "application/json");
            let made = all_of(&parts);
            assert_eq!(parts.length(), expected.len());
            assert!(made.len() >= expected.len().div_ceil(PART + 200));
            for part in &made {
                // The first and the last have the ends, too.
                assert!(part.len() <= PART + 200 && part.len() <= parts.longest());
            }
            // They are about as few as they can be.
            assert!(made.len() <= expected.len() / (PART - (128 * 600)) + 1);
            most = most.max(made.len());
            same(&made.concat(), expected.as_bytes(), "parts");
            assert_eq!(parts.put(made.len(), &mut Vec::new()), None);
        }
    }
    assert!(most >= 3, "{most}");
}

#[test]
fn some_validators() {
    let count = 5000;
    let mut node = with_validators(Fork::Electra, count);
    for (query, begins) in [
        ("pending", &["pending_"][..]),
        ("active", &["active_"]),
        ("exited,withdrawal", &["exited_", "withdrawal_"]),
        (
            "active_exiting&status=withdrawal_done",
            &["active_exiting", "withdrawal_done"],
        ),
        ("exited_slashed", &["exited_slashed"]),
    ] {
        let is_wanted = |index: &u64| begins.iter().any(|begin| kind(*index).0.starts_with(begin));
        let expected = entries(&node, (0..count).filter(is_wanted));
        let (status, _, body) = get_as(&mut node, &format!("{ALL}?status={query}"), "*/*");
        assert_eq!(status, 200);
        same(&body, expected.as_bytes(), query);
    }
    // By index and key, in order and each once, whether they are there or not.
    let key = |index: usize| {
        format!(
            "0x{}",
            hex(&node.state.validators.get(index).unwrap().pubkey)
        )
    };
    let query = format!("{ALL}?id=4999,{},7,5000,8,7,{}", key(3), key(8));
    let expected = entries(&node, [3, 7, 8, 4999].into_iter());
    assert_eq!(get(&mut node, &query).1, expected);
    let expected = entries(&node, [3].into_iter());
    assert_eq!(
        get(&mut node, &format!("{query}&status=active_exiting")).1,
        expected
    );
    assert_eq!(
        get(&mut node, &format!("{ALL}?id=5000")).1,
        around(Vec::new())
    );
    // Many by index: each third, and of these again those with a status.
    let ids: Vec<String> = (0..count)
        .step_by(3)
        .map(|id| format!("\"{id}\""))
        .collect();
    let ids = ids.join(",");
    let expected = entries(&node, (0..count).step_by(3));
    let body = post(&mut node, ALL, "*/*", &format!(r#"{{"ids":[{ids}]}}"#)).1;
    same(&body, expected.as_bytes(), "by index");
    let expected = entries(&node, (0..count).step_by(3).filter(|index| index % 9 == 3));
    let wanted = format!(r#"{{"ids":[{ids}],"statuses":["active_exiting"]}}"#);
    let body = post(&mut node, ALL, "*/*", &wanted).1;
    same(&body, expected.as_bytes(), "by index and status");
    // The first of these have another status, and the last, too.
    let mut ids: Vec<u64> = (0..200).map(|i| i * 9).collect();
    ids.extend((200..500).map(|i| i * 9 + 3));
    ids.extend((350..550).map(|i| i * 9 + 7));
    let texts: Vec<String> = ids.iter().map(|id| format!("\"{id}\"")).collect();
    let wanted = format!(r#"{{"ids":[{}],"statuses":["active"]}}"#, texts.join(","));
    let expected = entries(&node, (200..500).map(|i| i * 9 + 3));
    let body = post(&mut node, ALL, "*/*", &wanted).1;
    same(&body, expected.as_bytes(), "after many others");
}

#[test]
fn one_validator() {
    let mut node = with_validators(Fork::Electra, 12);
    for index in 0..12 {
        let entry = entry(&node, index);
        let expected =
            format!(r#"{{"execution_optimistic":true,"finalized":false,"data":{entry}}}"#);
        assert_eq!(
            get(&mut node, &format!("{ALL}/{index}")),
            (200, expected.clone())
        );
        let key = hex(&node.state.validators.get(index as usize).unwrap().pubkey);
        assert_eq!(get(&mut node, &format!("{ALL}/0x{key}")).1, expected);
    }
    assert_eq!(get(&mut node, &format!("{ALL}/12")).0, 404);
}

#[test]
fn balances_and_identities() {
    let path = |name: &str| format!("/eth/v1/beacon/states/head/validator_{name}");
    let bytes = "application/octet-stream";
    for (fork, count) in [
        (Fork::Electra, 0),
        (Fork::Electra, 1),
        (Fork::Gloas, 30_000),
    ] {
        let mut node = with_validators(fork, count);
        let balances = |indices: Vec<u64>| {
            let entry =
                |index: &u64| format!(r#"{{"index":"{index}","balance":"{}"}}"#, balance(*index));
            around(indices.iter().map(entry).collect())
        };
        let mut plain = Vec::new();
        for index in 0..count {
            plain.extend_from_slice(&index.to_le_bytes());
            plain.extend_from_slice(&balance(index).to_le_bytes());
        }
        let expected = balances((0..count).collect());
        let (_, head, body) = get_as(&mut node, &path("balances"), "application/json");
        same(&body, expected.as_bytes(), "balances");
        assert!(head.contains("application/json"));
        let (_, head, body) = get_as(&mut node, &path("balances"), bytes);
        same(&body, &plain, "balances as SSZ");
        assert!(head.contains(bytes) && !head.contains("Eth-Consensus-Version"));
        if count > 9 {
            let expected = balances(vec![2, 9]);
            assert_eq!(
                get(&mut node, &format!("{}?id=9,2", path("balances"))).1,
                expected
            );
        }
        let mut entries = Vec::new();
        let mut plain = Vec::new();
        for index in 0..count {
            let validator = node.state.validators.get(index as usize).unwrap();
            entries.push(format!(
                r#"{{"index":"{index}","pubkey":"0x{}","activation_epoch":"{}"}}"#,
                hex(&validator.pubkey),
                validator.activation_epoch
            ));
            plain.extend_from_slice(&index.to_le_bytes());
            plain.extend_from_slice(&validator.pubkey);
            plain.extend_from_slice(&validator.activation_epoch.to_le_bytes());
        }
        let body = post(&mut node, &path("identities"), "application/json", "[]").1;
        same(&body, around(entries).as_bytes(), "identities");
        same(
            &post(&mut node, &path("identities"), bytes, "[]").1,
            &plain,
            "identities as SSZ",
        );
    }
}

#[test]
fn whole_states() {
    let path = "/eth/v2/debug/beacon/states/head";
    for fork in FORKS {
        // A step of the JSON has 512 items of a list.
        for count in [0, 1, 511, 512, 513, 1024, 2500] {
            let mut node = with_validators(fork, count);
            let (_, head, body) = get_as(&mut node, path, "application/octet-stream");
            same(&body, &encode(&node.spec, &node.state), fork.name());
            assert!(has(&head, "Eth-Consensus-Version", fork.name()));
            let mut expected = format!(
                r#"{{"version":"{}","execution_optimistic":true,"finalized":false,"data":"#,
                fork.name()
            )
            .into_bytes();
            expected.extend(to_json(&node.spec, &node.state));
            expected.push(b'}');
            let (_, head, body) = get_as(&mut node, path, "application/json");
            same(&body, &expected, fork.name());
            assert!(has(&head, "Eth-Consensus-Version", fork.name()));
            assert!(has(&head, "Content-Length", &expected.len().to_string()));
        }
    }
}

#[test]
fn committees_and_rewards() {
    for (count, size) in [(1, 1), (3, 0), (64, 400), (2048, 128)] {
        let mut list = Vec::new();
        let mut entries = Vec::new();
        for index in 0..count {
            let validators: Vec<u64> = (0..size).map(|i| i * i * 13 + index).collect();
            let texts: Vec<String> = validators.iter().map(|i| format!("\"{i}\"")).collect();
            entries.push(format!(
                r#"{{"index":"{index}","slot":"{}","validators":[{}]}}"#,
                index * 9,
                texts.join(",")
            ));
            list.push(Committee {
                index,
                slot: index * 9,
                validators,
            });
        }
        let parts = Parts::of_committees(list, b"[".to_vec(), b"]!".to_vec());
        let expected = format!("[{}]!", entries.join(","));
        same(&all_of(&parts).concat(), expected.as_bytes(), "committees");
        same(&parts.whole(), expected.as_bytes(), "committees at once");
        assert_eq!(parts.length(), expected.len());
        assert!(parts.own_size() as u64 >= count * size * 8);
    }
    for count in [0u64, 1, 511, 512, 513, 20_000] {
        let mut list = Vec::new();
        let mut entries = Vec::new();
        for index in 0..count {
            let small = index as i64;
            let delay = (index % 2 == 0).then_some(index * 5);
            let text = delay.map_or(String::new(), |delay| {
                format!(r#""inclusion_delay":"{delay}","#)
            });
            entries.push(format!(
                r#"{{"validator_index":"{index}","head":"{small}","target":"{}","source":"{}",{text}"inactivity":"{}"}}"#,
                -small,
                i64::MIN,
                i64::MAX
            ));
            list.push(AttestationReward {
                validator_index: index,
                head: small,
                target: -small,
                source: i64::MIN,
                inclusion_delay: delay,
                inactivity: i64::MAX,
            });
        }
        let parts = Parts::of_rewards(list, b"[".to_vec(), b"]".to_vec());
        let expected = format!("[{}]", entries.join(","));
        same(&all_of(&parts).concat(), expected.as_bytes(), "rewards");
    }
}

/// The node goes on with its state while an answer is made from it.
#[test]
fn a_change_during_an_answer_is_not_in_it() {
    let ssz = "application/octet-stream";
    for (path, accept) in [
        (ALL, "application/json"),
        ("/eth/v2/debug/beacon/states/head", ssz),
        ("/eth/v2/debug/beacon/states/head", "application/json"),
        (
            "/eth/v1/beacon/states/head/validator_balances",
            "application/json",
        ),
    ] {
        let mut node = with_validators(Fork::Electra, 20_000);
        let expected = get_as(&mut node, path, accept).2;
        let parts = parts_of(&mut node, path, accept);
        let mut made = Vec::new();
        assert_eq!(parts.put(0, &mut made), Some(true));
        // As a block does it: some validators change, others come, and all numbers move.
        for index in (0..20_000).step_by(7) {
            *node.state.balances.get_mut(index).unwrap() += 1;
            node.state.validators.get_mut(index).unwrap().exit_epoch = 77;
        }
        let one = node.state.validators.get(5).unwrap().clone();
        for _ in 0..100 {
            node.state.validators.push(one.clone());
            node.state.balances.push(5);
        }
        node.state.slot += 1;
        let mut number = 1;
        while let Some(is_right) = parts.put(number, &mut made) {
            assert!(is_right);
            number += 1;
        }
        assert!(number > 1);
        same(&made, &expected, path);
        assert!(get_as(&mut node, path, accept).2 != expected);
    }
}

/// Whoever serves a connection can send the parts itself, or leave them to somebody else.
#[test]
fn a_connection_with_parts() {
    let mut node = with_validators(Fork::Electra, 5000);
    let expected = entries(&node, 0..5000);
    let request = format!("GET {ALL} HTTP/1.1\r\nHost: a\r\n\r\n");
    let version = "GET /eth/v1/node/version HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

    // The request after it has its turn once all is sent. No more than a part is in memory.
    let mut connection = Connection::new();
    connection.receive(format!("{request}{version}").as_bytes());
    let mut out = Vec::new();
    while !connection.is_over() {
        connection.serve(&mut node);
        assert!(!connection.wants_input());
        assert!(connection.unsent() < PART + 2000, "{}", connection.unsent());
        let count = connection.to_send().len().min(100_000);
        out.extend_from_slice(&connection.to_send()[..count]);
        connection.sent(count);
    }
    let (_, _, rest) = split(&out);
    same(
        &rest[..expected.len()],
        expected.as_bytes(),
        "over a connection",
    );
    assert!(split(&rest[expected.len()..]).1.contains("200 OK"));

    // Handed over, it waits until they are sent.
    let mut connection = Connection::new();
    connection.receive(format!("{request}{version}").as_bytes());
    connection.serve(&mut node);
    assert!(connection.new_parts().is_some());
    let parts = connection.take_parts().unwrap();
    assert!(connection.take_parts().is_none() && connection.is_sent_elsewhere());
    assert!(split(connection.to_send()).2.is_empty());
    connection.sent(connection.to_send().len());
    connection.serve(&mut node);
    assert!(connection.to_send().is_empty() && !connection.is_over());
    assert!(!connection.wants_input());
    assert_eq!(connection.unsent(), parts.own_size());
    connection.parts_are_sent();
    assert_eq!(connection.unsent(), 0);
    connection.serve(&mut node);
    assert!(split(connection.to_send()).1.contains("200 OK"));

    // Once the head began to go, it is too late to refuse or to hand over.
    let mut connection = Connection::new();
    connection.receive(request.as_bytes());
    connection.serve(&mut node);
    connection.sent(1);
    assert!(connection.new_parts().is_none() && connection.take_parts().is_none());
    let mut connection = Connection::new();
    connection.receive(format!("{request}{version}").as_bytes());
    connection.serve(&mut node);
    connection.refuse_parts();
    let (status, _, body) = split(connection.to_send());
    assert!(status == 503 && !body.is_empty() && !connection.is_over());
    connection.sent(connection.to_send().len());
    connection.serve(&mut node);
    assert_eq!(split(connection.to_send()).0, 200);

    // Only the head, with the length that the body would have.
    let head = request.replace("GET", "HEAD");
    let (out, is_over) = exchange(&mut node, head.as_bytes());
    let (status, head, body) = split(&out);
    assert!(status == 200 && body.is_empty() && !is_over);
    assert!(has(&head, "Content-Length", &expected.len().to_string()));
}

/// The client was told a length. If a part has another one, the answer ends there.
#[test]
fn a_part_with_another_length_ends_the_connection() {
    let mut node = with_validators(Fork::Electra, 5000);
    let request = format!("GET {ALL} HTTP/1.1\r\nHost: a\r\n\r\n");
    let mut connection = Connection::new();
    connection.receive(request.as_bytes());
    connection.serve(&mut node);
    connection.new_parts().unwrap().damage(1);
    connection.sent(connection.to_send().len());
    let first = connection.to_send().len();
    assert!(first > 0 && !connection.is_over());
    connection.sent(first);
    assert!(connection.to_send().is_empty() && connection.is_over());
}
