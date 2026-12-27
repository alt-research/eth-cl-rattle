// What clients may call the machine that they ask.

use super::{Small, small};
use crate::*;
use types::Fork;

/// The status that a request to a host gets, and whether the client can go on.
fn status(node: &mut Small, names: &[&str], host: &str) -> (String, bool) {
    let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    let mut connection = Connection::new();
    connection.limit_hosts(&names);
    let request = format!("GET /eth/v1/node/version HTTP/1.1\r\nHost:{host}\r\n\r\n");
    connection.receive(request.as_bytes());
    connection.serve(node);
    let answer = String::from_utf8(connection.to_send().to_vec()).unwrap();
    connection.sent(answer.len());
    (answer[9..12].to_string(), !connection.is_over())
}

#[test]
fn only_known_names_are_answered() {
    let mut node = small(Fork::Altair);
    let allowed = ("200".to_string(), true);
    let refused = ("403".to_string(), false);
    for host in [
        " localhost",
        "localhost:5052",
        " LocalHost:1",
        " 127.0.0.1:5052",
        " 10.1.2.3",
        " [::1]:5052",
        " [::1]",
        " [fe80::1.2.3.4]:80",
        "",
    ] {
        assert_eq!(status(&mut node, &[], host), allowed, "{host}");
    }
    for host in [
        " example.com",
        " example.com:5052",
        " localhost.example.com",
        " localhost.",
        " 127.0.0.1.nip.io",
        " 127.0.0.1.",
        " 1.2.3",
        " 1.2.3.4.5",
        " 1.2.3.1234",
        " 127.0.0.x",
        " a[::1]",
        " [::1]x",
        " [::1]:x",
        " []",
        " [example.com]",
        " [::1",
        " localhost:x",
        " localhost:",
        " localhost:1:2",
        " localhost example.com",
        " *",
    ] {
        assert_eq!(status(&mut node, &[], host), refused, "{host}");
    }
    // Names can be added.
    for host in [" beacon", " Beacon:5052", " localhost", " 10.0.0.1"] {
        assert_eq!(
            status(&mut node, &["node.example.com", "beacon"], host),
            allowed
        );
    }
    for host in [" beacon.example.com", " example.com", " bea", " beacon:x"] {
        assert_eq!(
            status(&mut node, &["node.example.com", "beacon"], host),
            refused
        );
    }
    for host in [" example.com", " localhost.", " x:y"] {
        assert_eq!(status(&mut node, &["*"], host), allowed);
    }
}

/// Without a limit any name will do, and HTTP/1.0 needs none.
#[test]
fn names_do_not_matter_unless_they_are_limited() {
    let mut node = small(Fork::Altair);
    for (limits, request) in [
        (
            false,
            "GET /eth/v1/node/version HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
        (true, "GET /eth/v1/node/version HTTP/1.0\r\n\r\n"),
    ] {
        let mut connection = Connection::new();
        if limits {
            connection.limit_hosts(&[]);
        }
        connection.receive(request.as_bytes());
        connection.serve(&mut node);
        assert!(connection.to_send().starts_with(b"HTTP/1.1 200"));
    }
}

/// Nothing is done for a request with another host, and it is refused before its body is here.
#[test]
fn a_body_for_another_host_is_not_read() {
    let mut node = small(Fork::Altair);
    let mut connection = Connection::new();
    connection.limit_hosts(&[]);
    connection.receive(
        b"POST /eth/v1/validator/prepare_beacon_proposer HTTP/1.1\r\nHost: example.com\r\n\
          Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n[",
    );
    connection.serve(&mut node);
    assert!(connection.to_send().starts_with(b"HTTP/1.1 403"));
    connection.sent(connection.to_send().len());
    assert!(connection.is_over());
}
