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

/// The status that a request with these headers gets, for a server on this machine.
fn status_of_page(node: &mut Small, names: &[&str], first: &str, fields: &str) -> String {
    let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    let mut connection = Connection::new();
    connection.limit_hosts(&names);
    connection.receive(format!("{first}\r\n{fields}\r\n").as_bytes());
    connection.serve(node);
    let answer = String::from_utf8(connection.to_send().to_vec()).unwrap();
    answer[9..12].to_string()
}

const LOCAL: &str = "GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost:5052";

/// What browsers and others send, and whether it is answered.
const PAGES: [(&str, bool); 26] = [
    ("", true),
    // Newer browsers say what page it is.
    ("Sec-Fetch-Site: none\r\n", true),
    ("Sec-Fetch-Site: same-origin\r\n", true),
    ("Sec-Fetch-Site: same-site\r\n", false),
    ("Sec-Fetch-Site: cross-site\r\n", false),
    ("sec-fetch-site:cross-site\r\n", false),
    ("Sec-Fetch-Site: more\r\n", false),
    ("Sec-Fetch-Site:\r\n", false),
    (
        "Sec-Fetch-Site: none\r\nSec-Fetch-Site: cross-site\r\n",
        false,
    ),
    (
        "Sec-Fetch-Site: cross-site\r\nOrigin: http://localhost:5052\r\n",
        false,
    ),
    // A proxy with a name of its own, which gives the node an address as the host.
    (
        "Sec-Fetch-Site: same-origin\r\nOrigin: https://node.example.com\r\n",
        true,
    ),
    // Older ones only name the page's server, and not always.
    ("Origin: http://localhost:5052\r\n", true),
    ("Origin: http://LocalHost:5052\r\n", true),
    ("Origin: https://localhost:5052\r\n", true),
    ("Origin: http://localhost\r\n", false),
    ("Origin: http://localhost:3000\r\n", false),
    ("Origin: http://127.0.0.1:5052\r\n", false),
    ("Origin: http://example.com\r\n", false),
    ("origin:http://example.com\r\n", false),
    ("Origin: http://example.com/localhost:5052\r\n", false),
    ("Origin: null\r\n", false),
    ("Origin: localhost:5052\r\n", false),
    ("Origin:\r\n", false),
    (
        "Origin: http://localhost:5052\r\nOrigin: http://example.com\r\n",
        false,
    ),
    // Node.js's `fetch` says this, but nothing of a page.
    ("Sec-Fetch-Mode: cors\r\n", true),
    ("X-Origin: http://example.com\r\n", true),
];

#[test]
fn pages_from_elsewhere_are_refused() {
    let mut node = small(Fork::Altair);
    for (fields, is_answered) in PAGES {
        let wanted = if is_answered { "200" } else { "403" };
        let status = status_of_page(&mut node, &[], LOCAL, fields);
        assert_eq!(status, wanted, "{fields}");
        // With a name that was added, a page that this server doesn't have stays out as well.
        let status = status_of_page(&mut node, &["beacon"], LOCAL, fields);
        assert_eq!(status, wanted, "{fields}");
        // Who allows any name also allows any page.
        assert_eq!(status_of_page(&mut node, &["a", "*"], LOCAL, fields), "200");
    }
    // Without a host, no page is this server's own.
    let old = "GET /eth/v1/node/version HTTP/1.0";
    let own = "Origin: http://localhost:5052\r\n";
    assert_eq!(status_of_page(&mut node, &[], old, own), "403");
    assert_eq!(status_of_page(&mut node, &[], old, ""), "200");
}

/// A server that others reach answers as before.
#[test]
fn pages_do_not_matter_unless_hosts_are_limited() {
    let mut node = small(Fork::Altair);
    for (fields, _) in PAGES {
        let (out, _) = super::exchange(&mut node, format!("{LOCAL}\r\n{fields}\r\n").as_bytes());
        assert!(out.starts_with(b"HTTP/1.1 200"), "{fields}");
    }
}

/// The request of a page isn't started, whatever it asks for.
#[test]
fn nothing_is_done_for_a_page_from_elsewhere() {
    let body =
        r#"[{"validator_index":"1","fee_recipient":"0x0101010101010101010101010101010101010101"}]"#;
    let request = |origin: &str| {
        format!(
            "POST /eth/v1/validator/prepare_beacon_proposer HTTP/1.1\r\nHost: 127.0.0.1:5052\r\n\
             Origin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let mut node = small(Fork::Altair);
    for (origin, status, count) in [
        ("http://example.com", "HTTP/1.1 403", 0),
        ("http://127.0.0.1:5052", "HTTP/1.1 200", 1),
    ] {
        let mut connection = Connection::new();
        connection.limit_hosts(&[]);
        connection.receive(request(origin).as_bytes());
        connection.serve(&mut node);
        assert!(connection.to_send().starts_with(status.as_bytes()));
        assert_eq!(node.serving.asked.len(), count);
    }
}

/// The endpoints that take a body, and whether they only read, so that it may be missing.
const POSTS: [(&str, bool); 33] = [
    ("/eth/v1/beacon/states/head/validators", false),
    ("/eth/v1/beacon/states/head/validator_balances", true),
    ("/eth/v1/beacon/states/head/validator_identities", true),
    ("/eth/v1/beacon/states/head/builders", true),
    ("/eth/v1/beacon/rewards/attestations/0", true),
    ("/eth/v1/beacon/rewards/sync_committee/head", true),
    ("/eth/v1/validator/duties/attester/0", false),
    ("/eth/v1/validator/duties/sync/0", false),
    ("/eth/v1/validator/duties/ptc/0", false),
    ("/eth/v1/validator/liveness/0", false),
    ("/eth/v1/beacon/blocks", false),
    ("/eth/v2/beacon/blocks", false),
    ("/eth/v1/beacon/blinded_blocks", false),
    ("/eth/v2/beacon/blinded_blocks", false),
    ("/eth/v1/beacon/execution_payload_envelopes", false),
    ("/eth/v1/beacon/execution_payload_bids", false),
    ("/eth/v1/beacon/pool/payload_attestations", false),
    ("/eth/v1/beacon/pool/sync_committees", false),
    ("/eth/v1/beacon/pool/voluntary_exits", false),
    ("/eth/v1/beacon/pool/attester_slashings", false),
    ("/eth/v2/beacon/pool/attester_slashings", false),
    ("/eth/v1/beacon/pool/proposer_slashings", false),
    ("/eth/v1/beacon/pool/bls_to_execution_changes", false),
    ("/eth/v2/beacon/pool/attestations", false),
    ("/eth/v4/validator/blocks/1", false),
    ("/eth/v1/validator/proposer_preferences", false),
    ("/eth/v1/validator/builder_preferences", false),
    ("/eth/v2/validator/aggregate_and_proofs", false),
    ("/eth/v1/validator/contribution_and_proofs", false),
    ("/eth/v1/validator/register_validator", false),
    ("/eth/v1/validator/beacon_committee_subscriptions", false),
    ("/eth/v1/validator/sync_committee_subscriptions", false),
    ("/eth/v1/validator/prepare_beacon_proposer", false),
];

/// Also without limits, nothing that a page can send without a permission is taken, and no answer
/// gives the permission.
#[test]
fn pages_get_no_permission() {
    let mut node = small(Fork::Gloas);
    let mut ask = |method: &str, path: &str, fields: &str, body: &str| {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: http://example.com\r\n\
             Access-Control-Request-Method: POST\r\n\
             Access-Control-Request-Headers: content-type\r\n\
             {fields}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (out, _) = super::exchange(&mut node, request.as_bytes());
        let (status, head, _) = super::split(&out);
        let head = head.to_ascii_lowercase();
        assert!(!head.contains("access-control"), "{method} {path}: {head}");
        status
    };
    for (path, only_reads) in POSTS {
        for form in [
            "",
            "Content-Type:\r\n",
            "Content-Type: text/plain\r\n",
            "Content-Type: text/plain;charset=UTF-8\r\n",
            "Content-Type: text/plain; application/json\r\n",
            "Content-Type: application/x-www-form-urlencoded\r\n",
            "Content-Type: multipart/form-data; boundary=application/json\r\n",
        ] {
            assert_eq!(ask("POST", path, form, "[]"), 415, "{path} {form}");
            let status = ask("POST", path, form, "");
            assert_eq!(status != 415, only_reads, "{path} {form}: {status}");
        }
        // The question whether a page may.
        assert_eq!(ask("OPTIONS", path, "", ""), 405, "{path}");
        for method in ["PUT", "PATCH", "DELETE"] {
            let json = "Content-Type: application/json\r\n";
            assert_eq!(ask(method, path, json, "[]"), 405, "{method} {path}");
        }
    }
    for method in ["GET", "HEAD", "OPTIONS"] {
        ask(method, "/eth/v1/node/version", "", "");
        ask(method, "/", "", "");
    }
}

/// The same for servers that have no `Connection`.
#[test]
fn whole_requests_are_refused_alike() {
    let refused = |names: &[&str], request: &str| {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        refuses(request.as_bytes(), &names).is_some()
    };
    for (fields, is_answered) in PAGES {
        let request = format!("{LOCAL}\r\n{fields}\r\n");
        assert_eq!(refused(&[], &request), !is_answered, "{fields}");
        assert!(!refused(&["*"], &request));
    }
    for (host, is_answered) in [
        ("Host: example.com", false),
        ("host:example.com:5054", false),
        ("Host: beacon", true),
        ("Host: 10.0.0.1:5054", true),
        ("Host: localhost\r\nHost: example.com", false),
        ("Host: example.com\r\nHost: localhost", false),
        // Nothing but an old client leaves it out.
        ("Accept: */*", true),
    ] {
        let request = format!("GET /metrics HTTP/1.1\r\n{host}\r\n\r\n");
        assert_eq!(refused(&["beacon"], &request), !is_answered, "{host}");
        assert!(!refused(&["*"], &request));
    }
    // What comes after the headers says nothing, and neither does the first line.
    let after = "GET /a:Host:b HTTP/1.1\r\nHost: localhost\r\n\r\nHost: example.com\r\n\r\n";
    assert!(!refused(&[], after));
    let after = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nHost: localhost\r\n\r\n";
    assert!(refused(&[], after));
    // A page can put other bytes than text into a header of its own.
    let mut bytes = b"GET /metrics HTTP/1.1\r\nX: \xe9\r\nHost: example.com\r\n\r\n".to_vec();
    assert!(refuses(&bytes, &[]).is_some());
    assert!(refuses(&bytes, &["*".to_string()]).is_none());
    // Without an end of the headers, nobody knows.
    bytes.truncate(20);
    assert!(refuses(&bytes, &[]).is_some());
}

#[test]
fn names_as_they_are_given() {
    let names = |names: &[&str]| Some(names.iter().map(|name| name.to_string()).collect());
    assert_eq!(host_names(None, true), names(&[]));
    assert_eq!(host_names(None, false), None);
    for is_only_here in [true, false] {
        assert_eq!(
            host_names(Some("a.example, b"), is_only_here),
            names(&["a.example", "b"])
        );
        assert_eq!(host_names(Some("*"), is_only_here), names(&["*"]));
    }
}
