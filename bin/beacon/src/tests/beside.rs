// Questions about states that are answered on other threads.

use super::explorer::{EMPTY, Rest, extend, genesis, spec, with_chain, with_genesis};
use crate::apart::{Matter, Question};
use crate::beside::{Answerers, Beside};
use crate::node::Node;
use beacon_api::{Connection, Parsed, Request, parse_request};
use transition::Shared;
use types::{Fork, Root, Ssz};

fn text(method: &str, path: &str, body: &str) -> String {
    let length = body.len();
    format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\n\r\n{body}"
    )
}

/// One round for a client, as the chain's thread does it. Gives the whole answer once it is
/// there.
fn round(node: &mut Node, beside: Option<&mut Beside>, client: &mut Connection) -> Option<Vec<u8>> {
    let mut rest = Rest::new();
    let mut api = rest.api(node);
    api.beside = beside;
    client.serve(&mut api);
    let mut answer = Vec::new();
    while !client.to_send().is_empty() {
        answer.extend_from_slice(client.to_send());
        client.sent(client.to_send().len());
    }
    (!answer.is_empty()).then_some(answer)
}

fn client(method: &str, path: &str, body: &str) -> Connection {
    let mut client = Connection::new();
    client.receive(text(method, path, body).as_bytes());
    client
}

fn hex(root: &Root) -> String {
    let mut text = "0x".to_string();
    for byte in root {
        text += &format!("{byte:02x}");
    }
    text
}

/// Whatever a client asks about states, it gets the same bytes from the other threads as from
/// the chain's, and the same reasons.
#[test]
fn answers_are_the_same_on_other_threads() {
    with_chain("beside", |node, s, roots| {
        let empty = roots[32];
        let state_root = |node: &Node, root: &Root| hex(&node.state_root_of(root).unwrap());
        let last = state_root(node, &roots[34]);
        let made = {
            let mut rest = Rest::new();
            let api = rest.api(node);
            let base = api.state_at(&empty, EMPTY[1]).unwrap();
            assert!(base.root.is_none() && base.state.slot < base.slot);
            let mut state = base.state;
            let mut shared = transition::Shared::new();
            let mut step = transition::Step::new(s, &mut state, &mut shared);
            step.process_slots(EMPTY[1]).unwrap();
            hex(&state.root(s))
        };
        let states = "/eth/v1/beacon/states";
        let rewards = "/eth/v1/beacon/rewards";
        let mut questions = Vec::new();
        for id in [
            "head",
            "finalized",
            "justified",
            "genesis",
            "34",
            "33",
            "32",
            "23",
            "35",
            "x",
            &last,
            &made,
            &hex(&[7; 32]),
        ] {
            for part in [
                "root",
                "fork",
                "finality_checkpoints",
                "randao",
                "validators",
                "validators?id=3&id=5",
                "validators/7",
                "validators/700",
                "validator_balances",
                "committees",
                "committees?epoch=4&index=0",
                "committees?epoch=99",
                "sync_committees",
                "pending_deposits",
            ] {
                questions.push(("GET", format!("{states}/{id}/{part}"), ""));
            }
            questions.push((
                "POST",
                format!("{states}/{id}/validators"),
                r#"{"ids":["2"]}"#,
            ));
            questions.push((
                "POST",
                format!("{states}/{id}/validator_identities"),
                r#"["1"]"#,
            ));
            questions.push(("GET", format!("/eth/v2/debug/beacon/states/{id}"), ""));
        }
        for id in ["head", "finalized", "genesis", "34", "33", "31", "1", "x"] {
            questions.push(("GET", format!("{rewards}/blocks/{id}"), ""));
            questions.push(("POST", format!("{rewards}/sync_committee/{id}"), "[]"));
        }
        for epoch in ["0", "1", "2", "3", "4", "99", "18446744073709551615", "x"] {
            questions.push(("POST", format!("{rewards}/attestations/{epoch}"), "[]"));
            questions.push((
                "POST",
                format!("{rewards}/attestations/{epoch}"),
                r#"["1"]"#,
            ));
        }
        let (answerers, mut beside) = Answerers::new(s);
        let mut statuses = std::collections::BTreeMap::new();
        let mut waited = 0;
        for (method, path, body) in &questions {
            let wanted = round(node, None, &mut client(method, path, body)).unwrap();
            let mut there = client(method, path, body);
            let mut found = round(node, Some(&mut beside), &mut there);
            if found.is_none() {
                assert!(there.number().is_some(), "{path}");
                waited += 1;
                answerers.work();
                beside.run();
                found = round(node, Some(&mut beside), &mut there);
            }
            let found = found.unwrap();
            let start = |answer: &[u8]| String::from_utf8_lossy(&answer[..12]).to_string();
            assert!(
                found == wanted,
                "{path}: {} {}",
                start(&found),
                start(&wanted)
            );
            *statuses.entry(start(&wanted)).or_insert(0) += 1;
        }
        // There are answers of all kinds among them, and most took another thread.
        for status in ["HTTP/1.1 200", "HTTP/1.1 400", "HTTP/1.1 404"] {
            assert!(
                statuses.get(status).is_some_and(|count| *count > 9),
                "{statuses:?}"
            );
        }
        assert!(waited > 80, "{waited} of {}", questions.len());
    });
}

/// What takes no time is answered at once, and so is what isn't there.
#[test]
fn small_answers_do_not_wait() {
    with_chain("at-once", |node, s, _| {
        let (_answerers, mut beside) = Answerers::new(s);
        let mut asks = |path: &str| {
            let path = format!("/eth/v1/beacon/states/{path}");
            let mut there = client("GET", &path, "");
            round(node, Some(&mut beside), &mut there).is_some()
        };
        for path in [
            "head/root",
            "head/fork",
            "head/finality_checkpoints",
            "34/randao",
        ] {
            assert!(asks(path), "{path}");
        }
        for path in ["35/validators", "1/validators"] {
            assert!(asks(path), "{path}");
        }
        // The state of an empty slot has to be made first.
        for path in ["33/root", "33/fork", "head/validators", "head/validators/1"] {
            assert!(!asks(path), "{path}");
        }
    });
}

/// A state that has to be made first is among what takes long, whatever is asked of it.
#[test]
fn states_that_are_made_do_not_hold_up_short_answers() {
    with_chain("made", |node, s, _| {
        let (answerers, mut beside) = Answerers::new(s);
        for (path, is_short) in [("33/validators/1", false), ("34/validators/1", true)] {
            let path = format!("/eth/v1/beacon/states/{path}");
            let mut there = client("GET", &path, "");
            assert!(round(node, Some(&mut beside), &mut there).is_none());
            assert_eq!(answerers.work_short() == 1, is_short, "{path}");
            answerers.work();
            beside.run();
            assert!(round(node, Some(&mut beside), &mut there).is_some());
        }
    });
}

/// The state at the start of a justified epoch is found by its root, also if that slot has no
/// block. Whether a root is that one shows only once the state is made.
#[test]
fn an_epoch_s_first_state_is_found_by_its_root() {
    let s = spec(Fork::Altair);
    with_genesis("first-state", &s, &genesis(&s, 34), |node| {
        for slot in 1..=34 {
            if ![17, 24].contains(&slot) {
                extend(node, slot);
            }
        }
        assert_eq!(node.store.finalized.epoch, 2);
        assert_eq!(node.store.justified.epoch, 3);
        let (answerers, mut beside) = Answerers::new(&s);
        let mut ask = |path: &str| {
            let path = format!("/eth/v1/beacon/states/{path}");
            let mut there = client("GET", &path, "");
            assert!(
                round(node, Some(&mut beside), &mut there).is_none(),
                "{path}"
            );
            assert_eq!(answerers.work(), 1);
            beside.run();
            let answer = round(node, Some(&mut beside), &mut there).unwrap();
            String::from_utf8(answer).unwrap()
        };
        // That of an empty slot isn't final, though the block before it is.
        for (slot, is_final) in [("16", true), ("17", false), ("18", false)] {
            let found = ask(&format!("{slot}/committees"));
            assert!(
                found.contains(&format!(r#""finalized":{is_final}"#)),
                "{slot}"
            );
        }
        let root = ask("24/root");
        let root = &root[root.find("0x").unwrap()..][..66];
        let found = ask(&format!("{root}/finality_checkpoints"));
        assert!(found.starts_with("HTTP/1.1 200"), "{found}");
        assert_eq!(found, ask("justified/finality_checkpoints"));
        let missing = ask(&format!("{}/fork", hex(&[7; 32])));
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    });
}

/// The state of an empty slot after a fork that no block has come since.
#[test]
fn states_after_a_fork_without_blocks() {
    let mut s = spec(Fork::Altair);
    s.epochs[Fork::Bellatrix.index()] = 2;
    let before = s.at(Fork::Altair);
    with_genesis("empty-fork", &before, &genesis(&before, 26), |node| {
        for slot in 1..=13 {
            extend(node, slot);
        }
        let mut state = {
            let mut rest = Rest::new();
            let head = node.head;
            rest.api(node).state_at(&head, 13).unwrap().state
        };
        let (answerers, mut beside) = Answerers::new(&before);
        for (slot, fork) in [
            (15, Fork::Altair),
            (16, Fork::Bellatrix),
            (17, Fork::Bellatrix),
            (25, Fork::Bellatrix),
        ] {
            let mut shared = transition::Shared::new();
            let here = before.at(before.fork_at(state.slot / 8));
            transition::Step::new(&here, &mut state, &mut shared)
                .process_slots(slot)
                .unwrap();
            let root = hex(&state.root(&before.at(fork)));
            let mut ask = |path: &str| {
                let mut there = client("GET", path, "");
                assert!(round(node, Some(&mut beside), &mut there).is_none());
                assert_eq!(answerers.work(), 1);
                beside.run();
                let answer = round(node, Some(&mut beside), &mut there).unwrap();
                String::from_utf8(answer).unwrap()
            };
            let found = ask(&format!("/eth/v1/beacon/states/{slot}/root"));
            assert!(found.contains(&root), "{slot}: {found}");
            let found = ask(&format!("/eth/v2/debug/beacon/states/{slot}"));
            let version = format!(r#""version":"{}""#, fork.name());
            assert!(found.contains(&version), "{slot}");
            let has_payload = found.contains("latest_execution_payload_header");
            assert_eq!(has_payload, fork == Fork::Bellatrix, "{slot}");
        }
    });
}

fn request(body: &str) -> Request {
    let text = text("GET", "/eth/v1/beacon/states/head/fork", body);
    match parse_request(text.as_bytes()) {
        Parsed::Done { request, .. } => request,
        _ => panic!("the request can't be read"),
    }
}

/// A question that is answered with 404.
fn question(body: &str) -> Question {
    Question {
        request: request(body),
        matter: Matter::State(Vec::new(), None),
        shared: Shared::new(),
    }
}

#[test]
fn short_questions_do_not_wait_for_long_ones() {
    let (answerers, mut beside) = Answerers::new(&spec(Fork::Altair));
    let long = beside.put(question(""), true).unwrap();
    let short = beside.put(question(""), false).unwrap();
    assert_ne!(long, short);
    answerers.work_short();
    beside.run();
    assert!(beside.answer(long).is_none());
    assert_eq!(beside.answer(short).unwrap().status, 404);
    answerers.work();
    beside.run();
    assert_eq!(beside.answer(long).unwrap().status, 404);
    // Each answer is given once. Then there is nothing to wait for.
    for number in [long, short, 77] {
        assert_eq!(beside.answer(number).unwrap().status, 503);
    }
}

#[test]
fn questions_whose_clients_are_gone_are_dropped() {
    let (answerers, mut beside) = Answerers::new(&spec(Fork::Altair));
    let numbers: Vec<u64> = (0..4)
        .map(|_| beside.put(question(""), true).unwrap())
        .collect();
    // The first is at the thread already. The second and the third aren't, and are dropped.
    beside.keep(&[numbers[3]]);
    assert_eq!(answerers.work(), 1);
    beside.run();
    assert_eq!(beside.answer(numbers[0]).unwrap().status, 503);
    assert_eq!(answerers.work(), 1);
    beside.run();
    assert!(beside.answer(numbers[3]).is_some());
    assert_eq!(answerers.work(), 0);
    // An answer that is there goes with its client, too.
    let number = beside.put(question(""), true).unwrap();
    answerers.work();
    beside.run();
    beside.keep(&[]);
    assert_eq!(beside.answer(number).unwrap().status, 503);
}

#[test]
fn only_a_few_answers_wait_for_their_clients() {
    let (answerers, mut beside) = Answerers::new(&spec(Fork::Altair));
    let numbers: Vec<u64> = (0..5)
        .map(|_| beside.put(question(""), true).unwrap())
        .collect();
    let mut done = 0;
    for _ in 0..5 {
        done += answerers.work();
        beside.run();
    }
    assert_eq!(done, 2);
    // Once one is taken, the next is made.
    assert!(beside.answer(numbers[0]).is_some());
    beside.run();
    assert_eq!(answerers.work(), 1);
    beside.run();
    for number in &numbers[1..3] {
        assert!(beside.answer(*number).is_some());
    }
    assert!(beside.answer(numbers[3]).is_none());
}

#[test]
fn bodies_that_wait_have_a_limit() {
    let (_answerers, mut beside) = Answerers::new(&spec(Fork::Altair));
    let body = " ".repeat(8_000_000);
    let mut large = question("");
    large.request.body = body.into_bytes();
    let copy = |question: &Question| Question {
        request: question.request.clone(),
        matter: Matter::State(Vec::new(), None),
        shared: Shared::new(),
    };
    let mut count = 0;
    while beside.put(copy(&large), count % 2 == 0).is_some() {
        count += 1;
        assert!(count < 100);
    }
    // The two that the threads have don't count.
    assert_eq!(count, (1 << 28) / 8_000_000 + 2);
    // Questions without a body still have room.
    assert!(beside.put(question(""), true).is_some());
}

/// A state so far behind that making it would take minutes isn't made for a client.
#[test]
fn far_states_are_not_made() {
    let s = spec(Fork::Altair);
    let slots = 20 * s.slots_per_epoch;
    with_genesis("far", &s, &genesis(&s, slots), |node| {
        let head = node.head;
        let mut rest = Rest::new();
        let api = rest.api(node);
        assert!(api.state_at(&head, 16 * s.slots_per_epoch).is_some());
        assert!(api.state_at(&head, 17 * s.slots_per_epoch).is_none());
    });
}
