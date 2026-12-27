// Questions that a node takes over, to answer them beside its chain.

use super::{Small, small};
use crate::*;
use types::Fork;

fn request(method: &str, path: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    format!(
        "{method} {path} HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\n\r\n{body}"
    )
    .into_bytes()
}

/// What the node is told of a request, if it is asked to take it over.
fn told(node: &mut Small, method: &str, path: &str, body: &str) -> Option<(About, Length)> {
    node.takes_over = true;
    node.taken.clear();
    let mut connection = Connection::new();
    connection.receive(&request(method, path, body));
    connection.serve(node);
    assert_eq!(connection.is_waiting(), !node.taken.is_empty(), "{path}");
    let (_, about, length) = node.taken.pop()?;
    Some((about, length))
}

#[test]
fn questions_about_states_are_offered() {
    let mut node = small(Fork::Gloas);
    let root = format!("0x{}", "07".repeat(32));
    let state = "/eth/v1/beacon/states";
    let rewards = "/eth/v1/beacon/rewards";
    let head = About::State(Id::Head);
    for (path, about, length) in [
        (
            "/eth/v2/debug/beacon/states/head".to_string(),
            head,
            Length::Long,
        ),
        (format!("{state}/head/root"), head, Length::Instant),
        (format!("{state}/head/fork"), head, Length::Instant),
        (
            format!("{state}/head/finality_checkpoints"),
            head,
            Length::Instant,
        ),
        (format!("{state}/head/randao"), head, Length::Instant),
        (format!("{state}/head/validators"), head, Length::Long),
        (
            format!("{state}/head/validators?status=active"),
            head,
            Length::Long,
        ),
        (format!("{state}/head/validators?id=1"), head, Length::Short),
        (format!("{state}/head/validators/1"), head, Length::Short),
        (
            format!("{state}/head/validator_balances"),
            head,
            Length::Long,
        ),
        (
            format!("{state}/head/validator_balances?id=1"),
            head,
            Length::Short,
        ),
        (format!("{state}/head/committees"), head, Length::Long),
        (format!("{state}/head/sync_committees"), head, Length::Short),
        (format!("{state}/head/ptc"), head, Length::Short),
        (format!("{state}/head/pending_deposits"), head, Length::Long),
        (
            format!("{state}/head/proposer_lookahead"),
            head,
            Length::Short,
        ),
        (
            format!("{state}/9/fork"),
            About::State(Id::Slot(9)),
            Length::Instant,
        ),
        (
            format!("{state}/justified/fork"),
            About::State(Id::Justified),
            Length::Instant,
        ),
        (
            format!("{state}/{root}/fork"),
            About::State(Id::Root([7; 32])),
            Length::Instant,
        ),
        (
            format!("{rewards}/blocks/9"),
            About::Proposer(Id::Slot(9)),
            Length::Long,
        ),
    ] {
        assert_eq!(
            told(&mut node, "GET", &path, ""),
            Some((about, length)),
            "{path}"
        );
    }
    let some = r#"["1"]"#;
    for (path, body, about, length) in [
        (
            format!("{state}/head/validators"),
            r#"{"ids":["1"]}"#,
            head,
            Length::Short,
        ),
        (
            format!("{state}/head/validator_balances"),
            some,
            head,
            Length::Short,
        ),
        (
            format!("{state}/head/validator_balances"),
            "",
            head,
            Length::Long,
        ),
        (
            format!("{state}/head/validator_identities"),
            some,
            head,
            Length::Short,
        ),
        (
            format!("{state}/head/validator_identities"),
            "",
            head,
            Length::Long,
        ),
        (format!("{state}/head/builders"), "", head, Length::Short),
        (
            format!("{rewards}/attestations/3"),
            some,
            About::Epoch(3),
            Length::Long,
        ),
        (
            format!("{rewards}/sync_committee/head"),
            some,
            About::SyncCommittee(Id::Head),
            Length::Short,
        ),
    ] {
        assert_eq!(
            told(&mut node, "POST", &path, body),
            Some((about, length)),
            "{path}"
        );
    }
    // These need no state, or can't be read, or have another method.
    for (method, path) in [
        ("GET", "/eth/v1/node/version".to_string()),
        ("GET", "/eth/v2/beacon/blocks/head".to_string()),
        ("GET", "/eth/v1/beacon/headers".to_string()),
        ("GET", format!("{state}/x/fork")),
        ("GET", format!("{state}/head/nothing")),
        ("GET", format!("{rewards}/blocks/justified")),
        ("POST", format!("{rewards}/attestations/x")),
        ("POST", format!("{state}/head/fork")),
        ("GET", format!("{rewards}/attestations/3")),
    ] {
        assert_eq!(told(&mut node, method, &path, ""), None, "{method} {path}");
    }
}

#[test]
fn an_answer_that_is_made_elsewhere_is_waited_for() {
    let mut node = small(Fork::Altair);
    let path = "/eth/v1/beacon/states/head/validator_balances";
    let bytes = request("POST", path, r#"["0","1"]"#);
    // What the node says without taking anything over.
    let mut connection = Connection::new();
    connection.receive(&bytes);
    connection.serve(&mut node);
    let wanted = connection.to_send().to_vec();
    assert!(wanted.starts_with(b"HTTP/1.1 200"));

    node.takes_over = true;
    let mut connection = Connection::new();
    connection.receive(&bytes);
    assert_eq!(connection.number(), None);
    connection.serve(&mut node);
    // It counts among those that wait, and is still read, to see whether it is there.
    assert!(connection.is_waiting() && !connection.is_parked() && connection.wants_input());
    assert_eq!(connection.number(), Some(1));
    for _ in 0..3 {
        connection.serve(&mut node);
        assert!(connection.to_send().is_empty() && connection.is_waiting());
    }
    // It was handed over once, with its body.
    assert_eq!(node.taken.len(), 1);
    let (taken, ..) = node.taken.remove(0);
    assert_eq!(
        (taken.number, taken.body.as_slice()),
        (None, &br#"["0","1"]"#[..])
    );
    node.takes_over = false;
    let answer = respond(&mut node, &taken);
    node.takes_over = true;
    node.answers.push((1, answer));
    connection.serve(&mut node);
    assert_eq!(connection.to_send(), wanted);
    assert!(!connection.is_waiting() && connection.number().is_none());
    connection.sent(wanted.len());

    // The next request on the connection is a new one.
    connection.receive(&bytes);
    connection.serve(&mut node);
    assert_eq!(connection.number(), Some(1));
    assert_eq!(node.taken.len(), 1);
    // One that the node is too busy for ends, and the client can go on.
    connection.refuse_waiting("later");
    assert!(connection.to_send().starts_with(b"HTTP/1.1 503"));
    assert_eq!(connection.number(), None);
}

#[test]
fn an_answer_can_be_there_at_once() {
    let mut node = small(Fork::Altair);
    node.takes_over = true;
    node.is_busy = true;
    let mut connection = Connection::new();
    connection.receive(&request("GET", "/eth/v1/beacon/states/head/fork", ""));
    connection.serve(&mut node);
    assert!(connection.to_send().starts_with(b"HTTP/1.1 503"));
    assert!(!connection.is_waiting());
}
