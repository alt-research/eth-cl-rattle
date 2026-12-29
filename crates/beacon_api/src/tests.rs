use crate::accept::choose;
use crate::containers::member_counts;
use crate::settings::number_names;
use crate::text::put_wide_number;
use crate::uri::Target;
use crate::*;
use json::Json;
use std::cell::Cell;
use types::builder::SignedBlindedBeaconBlock;
use types::{BeaconState, FORKS, Fork, Root, SignedBeaconBlock, Spec, Ssz};
use types::{SignedExecutionPayloadEnvelope, encode};

mod about;
mod exploring;
mod hosts;
mod light;
mod parts;
mod payloads;
mod serving;
mod stream;

/// A node with one block and one state, both empty, in slot 8.
struct Small {
    spec: Spec,
    config: Json,
    block: SignedBeaconBlock,
    state: BeaconState,
    envelope: SignedExecutionPayloadEnvelope,
    syncing: Syncing,
    client: Option<ClientVersion>,
    has_genesis: bool,
    has_bad_data: bool,
    peers: Vec<Peer>,
    serving: serving::Serving,
    /// Whether it takes over questions about states, or is too busy for them.
    takes_over: bool,
    is_busy: bool,
    taken: Vec<(Request, About, Length)>,
    answers: Vec<(u64, Response)>,
    /// What clients get events of.
    listeners: Vec<Topics>,
    /// How often it says why its block isn't there before it gives it, and what it says.
    missing: Cell<u32>,
    absence: Absence,
}

const BLOCK: Root = [1; 32];
const STATE: Root = [2; 32];

fn small(fork: Fork) -> Small {
    let mut spec = Spec::minimal(fork);
    for i in 0..=fork.index() {
        spec.epochs[i] = 0;
    }
    let mut block = SignedBeaconBlock::zero(&spec);
    block.message.slot = 8;
    block.message.parent_root = [3; 32];
    let mut state = BeaconState::zero(&spec);
    state.slot = 8;
    state.finalized_checkpoint.epoch = 7;
    Small {
        config: json::parse(br#"{"PRESET_BASE":"minimal","MAX_ATTESTATIONS":5,"RESP_TIMEOUT":10}"#)
            .unwrap(),
        envelope: SignedExecutionPayloadEnvelope::zero(&spec),
        spec,
        block,
        state,
        syncing: Syncing {
            head_slot: 8,
            distance: 0,
            is_syncing: false,
            is_optimistic: false,
            is_execution_offline: false,
        },
        peers: vec![
            Peer {
                peer_id: "16UiuA".to_string(),
                enr: Some("enr:-a".to_string()),
                address: "/ip4/1.2.3.4/tcp/9000".to_string(),
                is_inbound: false,
            },
            Peer {
                peer_id: "16UiuB".to_string(),
                enr: None,
                address: "/ip4/1.2.3.5/tcp/40000".to_string(),
                is_inbound: true,
            },
        ],
        client: None,
        has_genesis: true,
        has_bad_data: false,
        serving: serving::Serving::default(),
        takes_over: false,
        is_busy: false,
        taken: Vec::new(),
        answers: Vec::new(),
        listeners: Vec::new(),
        missing: Cell::new(0),
        absence: Absence::Unknown,
    }
}

impl Node for Small {
    fn spec(&self) -> &Spec {
        &self.spec
    }

    fn config(&self) -> &Json {
        &self.config
    }

    fn version(&self) -> &str {
        "test/\"1\""
    }

    fn execution_client(&self) -> Option<ClientVersion> {
        self.client.clone()
    }

    fn identity(&self) -> Identity {
        Identity {
            peer_id: "16Uiu2".to_string(),
            enr: "enr:-abc".to_string(),
            p2p_addresses: vec!["/ip4/1.2.3.4/tcp/9000".to_string(), "/b".to_string()],
            discovery_addresses: Vec::new(),
            metadata: MetaData {
                sequence_number: 3,
                attestation_subnets: [0, 0xc, 0, 0, 0, 0, 0, 0],
                sync_subnets: 15,
                custody_group_count: 128,
            },
        }
    }

    fn syncing(&self) -> Syncing {
        self.syncing
    }

    fn peers(&self) -> &[Peer] {
        &self.peers
    }

    fn is_peer_id(&self, text: &str) -> bool {
        text.starts_with("16Uiu")
    }

    fn genesis(&self) -> Option<Genesis> {
        self.has_genesis.then_some(Genesis {
            time: 1_606_824_023,
            validators_root: [9; 32],
        })
    }

    fn find_block(&self, id: &Id) -> Option<BlockPlace> {
        let place = BlockPlace {
            root: BLOCK,
            slot: 8,
            is_canonical: true,
            is_finalized: *id == Id::Finalized,
            is_optimistic: false,
        };
        match id {
            Id::Head | Id::Finalized | Id::Slot(8) | Id::Root(BLOCK) => Some(place),
            _ => None,
        }
    }

    fn find_blocks(&self, slot: Option<u64>, parent: Option<&Root>) -> Vec<BlockPlace> {
        let fits = slot.is_none_or(|slot| slot == 8)
            && parent.is_none_or(|parent| *parent == self.block.message.parent_root);
        match self.find_block(&Id::Head) {
            Some(place) if fits => vec![place, place],
            _ => Vec::new(),
        }
    }

    fn block(&self, _root: &Root) -> Option<Stored<'_, SignedBeaconBlock>> {
        if self.missing.get() > 0 {
            return None;
        }
        if self.has_bad_data {
            return Some(Stored::Encoded(vec![1, 2, 3]));
        }
        // As from a database.
        Some(Stored::Encoded(encode(&self.spec, &self.block)))
    }

    fn why_no_block(&self, root: &Root) -> Absence {
        assert_eq!(*root, BLOCK);
        self.missing.set(self.missing.get() - 1);
        self.absence
    }

    fn envelope(&self, _root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)> {
        let has_one = self.spec.has(Fork::Gloas);
        has_one.then_some((Stored::Value(&self.envelope), true))
    }

    fn has_listener(&mut self, topics: Topics) {
        self.listeners.push(topics);
    }

    fn take_over(&mut self, request: &Request, about: &About, length: Length) -> Option<Taken> {
        if !self.takes_over {
            return None;
        }
        if self.is_busy {
            return Some(Taken::Answer(Response::busy()));
        }
        self.taken.push((request.clone(), *about, length));
        Some(Taken::Number(self.taken.len() as u64))
    }

    fn taken_over(&mut self, number: u64) -> Option<Response> {
        let place = self.answers.iter().position(|(of, _)| *of == number)?;
        Some(self.answers.remove(place).1)
    }

    fn find_state(&self, id: &Id) -> Option<StatePlace> {
        let place = StatePlace {
            root: STATE,
            slot: 8,
            is_finalized: false,
            is_optimistic: true,
        };
        match id {
            Id::Head | Id::Justified | Id::Slot(8) | Id::Root(STATE) => Some(place),
            _ => None,
        }
    }

    fn state(&self, _place: &StatePlace) -> Option<Stored<'_, BeaconState>> {
        Some(Stored::Value(&self.state))
    }
}

/// What the server sends for some bytes, and whether it closes the connection.
fn exchange(node: &mut Small, bytes: &[u8]) -> (Vec<u8>, bool) {
    let mut connection = Connection::new();
    connection.receive(bytes);
    let mut out = Vec::new();
    loop {
        connection.serve(node);
        let count = connection.to_send().len();
        if count == 0 && connection.is_parked() {
            continue;
        }
        if count == 0 {
            return (out, connection.is_over());
        }
        out.extend_from_slice(connection.to_send());
        connection.sent(count);
    }
}

/// The status, the headers and the body of one answer.
fn split(bytes: &[u8]) -> (u16, String, Vec<u8>) {
    let at = bytes
        .windows(4)
        .position(|four| four == b"\r\n\r\n")
        .unwrap();
    let head = String::from_utf8(bytes[..at].to_vec()).unwrap();
    (head[9..12].parse().unwrap(), head, bytes[at + 4..].to_vec())
}

fn get_as(node: &mut Small, path: &str, accept: &str) -> (u16, String, Vec<u8>) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: a\r\nAccept: {accept}\r\n\r\n");
    split(&exchange(node, request.as_bytes()).0)
}

fn get(node: &mut Small, path: &str) -> (u16, String) {
    let (status, _, body) = get_as(node, path, "application/json");
    (status, String::from_utf8(body).unwrap())
}

/// The status for some bytes, or 0 if the server waits for more.
fn status_of(bytes: &str) -> u16 {
    match parse_request(bytes.as_bytes()) {
        Parsed::More => 0,
        Parsed::Done { .. } => 200,
        Parsed::Bad(status, _) => status,
    }
}

#[test]
fn members_are_those_of_ssz() {
    for fork in FORKS {
        let s = Spec::minimal(fork);
        let mut counts = member_counts(&s);
        counts.extend(crate::blinded::member_counts(&s));
        for (name, members, fields) in counts {
            assert_eq!(members, fields, "{name} in {}", fork.name());
        }
    }
}

#[test]
fn settings_are_all_there() {
    // `Debug` names all fields of `Spec`, and those of whole numbers come first.
    let text = format!("{:?}", Spec::mainnet(Fork::Phase0));
    let numbers = text.split(", versions: ").next().unwrap();
    let mut names = Vec::new();
    for field in numbers.split(", ").skip(1) {
        names.push(field.split(':').next().unwrap());
    }
    assert_eq!(names, number_names());
    assert!(names.len() > 100);
}

#[test]
fn settings_as_json() {
    let mut node = small(Fork::Gloas);
    let (status, body) = get(&mut node, "/eth/v1/config/spec");
    let body = json::parse(body.as_bytes()).unwrap();
    let found = body.get("data").unwrap();
    assert_eq!(status, 200);
    let text = |name: &str| found.get(name).unwrap().text().unwrap().to_string();
    // What the node uses counts, and not what the file says.
    assert_eq!(text("MAX_ATTESTATIONS"), "128");
    assert_eq!(text("PRESET_BASE"), "minimal");
    assert_eq!(text("RESP_TIMEOUT"), "10");
    assert_eq!(text("SECONDS_PER_SLOT"), "6");
    assert_eq!(text("GENESIS_FORK_VERSION"), "0x00000001");
    assert_eq!(text("GLOAS_FORK_EPOCH"), "0");
    assert_eq!(text("HEZE_FORK_EPOCH"), "18446744073709551615");
    assert_eq!(text("DOMAIN_BEACON_BUILDER"), "0x0b000000");
    assert_eq!(text("CONSOLIDATION_REQUEST_TYPE"), "0x02");
    assert_eq!(text("CONFIRMATION_BYZANTINE_THRESHOLD"), "25");
    assert_eq!(text("ENDIANNESS"), "little");
    let mut names = Vec::new();
    for (name, _) in found.members() {
        assert!(!names.contains(name), "{name} is there twice");
        names.push(name.clone());
    }
}

#[test]
fn wide_numbers() {
    let decimal = |value: &[u8; 32]| {
        let mut out = Vec::new();
        put_wide_number(&mut out, value);
        String::from_utf8(out).unwrap()
    };
    assert_eq!(decimal(&[0; 32]), "\"0\"");
    let most = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(decimal(&[0xff; 32]), format!("\"{most}\""));
    let mut value = [0; 32];
    value[0] = 10;
    value[1] = 1;
    assert_eq!(decimal(&value), "\"266\"");
}

#[test]
fn numbers_as_text() {
    let s = Spec::minimal(Fork::Phase0);
    for value in [0u64, 9, 10, 99, 100, 1 << 53, u64::MAX] {
        assert_eq!(to_json(&s, &value), format!("\"{value}\"").into_bytes());
    }
}

#[test]
fn paths_and_queries() {
    let target = Target::parse("/a/b%2fc/?x=1&topics=head%2Cblock&topics=c&y").unwrap();
    assert_eq!(target.parts, ["a", "b/c"]);
    assert_eq!(target.value("x"), Some("1"));
    assert_eq!(target.value("y"), Some(""));
    assert_eq!(target.value("z"), None);
    assert_eq!(target.values("topics"), ["head", "block", "c"]);
    for bad in ["", "a", "/%", "/%4", "/%4g", "/%ff", "/a?b=%", "*"] {
        assert_eq!(Target::parse(bad), None, "{bad}");
    }
}

#[test]
fn accepted_forms() {
    let choice = |accept: &str| choose(Some(accept), &[Kind::Json, Kind::Ssz]);
    assert_eq!(choose(None, &[Kind::Json, Kind::Ssz]), Some(Kind::Json));
    assert_eq!(choice("*/*"), Some(Kind::Json));
    assert_eq!(choice("application/*"), Some(Kind::Json));
    assert_eq!(choice("application/octet-stream"), Some(Kind::Ssz));
    // As Lighthouse's and Lodestar's validator clients ask.
    let usual = "application/octet-stream;q=1.0,application/json;q=0.9";
    assert_eq!(choice(usual), Some(Kind::Ssz));
    assert_eq!(
        choice("application/json;q=0.9, application/octet-stream"),
        Some(Kind::Ssz)
    );
    assert_eq!(
        choice("application/octet-stream;q=0.5,*/*;q=0.1"),
        Some(Kind::Ssz)
    );
    assert_eq!(choice("application/json;q=0, */*"), Some(Kind::Ssz));
    assert_eq!(
        choice("APPLICATION/JSON; charset=utf-8; Q=0.123"),
        Some(Kind::Json)
    );
    assert_eq!(choice("text/html"), None);
    assert_eq!(choice("application/json;q=0"), None);
    assert_eq!(choice(""), None);
}

#[test]
fn requests() {
    let good = "GET /a HTTP/1.1\r\nHost: a\r\n\r\n";
    for at in 0..good.len() {
        assert_eq!(status_of(&good[..at]), 0);
    }
    assert_eq!(status_of(good), 200);
    let with = |line: &str| status_of(&format!("GET /a HTTP/1.1\r\nHost: a\r\n{line}\r\n\r\n"));
    assert_eq!(with("X: y"), 200);
    assert_eq!(with("Content-Length: 0"), 200);
    assert_eq!(with("Content-Length: 5"), 0);
    // What servers could read differently from each other.
    assert_eq!(with("Content-Length: 1\r\nContent-Length: 1"), 400);
    assert_eq!(with("Content-Length: +1"), 400);
    assert_eq!(with("Content-Length: 1,1"), 400);
    assert_eq!(with("Content-Length:"), 400);
    assert_eq!(with("Content-Length : 1"), 400);
    assert_eq!(with(" folded"), 400);
    assert_eq!(with("X: a\nContent-Length: 1"), 400);
    assert_eq!(with("X: a\0"), 400);
    assert_eq!(with("Host: b"), 400);
    // Chunks, but only one coding, and not with a length too.
    assert_eq!(with("Transfer-Encoding: chunked"), 0);
    assert_eq!(with("Transfer-Encoding: gzip"), 501);
    assert_eq!(with("Transfer-Encoding: gzip, chunked"), 501);
    assert_eq!(
        with("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked"),
        400
    );
    assert_eq!(with("Transfer-Encoding: chunked\r\nContent-Length: 0"), 400);
    assert_eq!(with("Content-Length: 0\r\nTransfer-Encoding: chunked"), 400);
    assert_eq!(
        status_of("GET /a HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        400
    );
    let chunks = |body: &str| {
        status_of(&format!(
            "GET /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n{body}"
        ))
    };
    assert_eq!(chunks("0"), 0);
    assert_eq!(chunks("0\r\n"), 0);
    assert_eq!(chunks("0\r\n\r\n"), 200);
    assert_eq!(chunks("3\r\nabc\r\n0\r\n\r\n"), 200);
    assert_eq!(chunks("3;a=b\r\nabc\r\n0\r\nX: y\r\n\r\n"), 200);
    assert_eq!(chunks("3\r\nabc\r\n0\r\nX: y\r\n"), 0);
    assert_eq!(chunks("3\r\nab"), 0);
    assert_eq!(chunks("3\r\nabc"), 0);
    assert_eq!(chunks("3\r\nabcd\r\n0\r\n\r\n"), 400);
    assert_eq!(chunks("+3\r\nabc\r\n0\r\n\r\n"), 400);
    assert_eq!(chunks("0x3\r\nabc\r\n0\r\n\r\n"), 400);
    assert_eq!(chunks("\r\nabc\r\n0\r\n\r\n"), 400);
    assert_eq!(chunks("1000000000000000\r\n"), 400);
    assert_eq!(chunks(&format!("{}\r\n", "0".repeat(5000))), 400);
    assert_eq!(chunks(&"0".repeat(5000)), 400);
    // A request without a body may have 64 KiB of it, in chunks as in one piece.
    assert_eq!(chunks("10000\r\n"), 0);
    assert_eq!(chunks("10001\r\n"), 413);
    let half = format!("8000\r\n{}\r\n", "a".repeat(0x8000));
    assert_eq!(chunks(&format!("{half}{half}0\r\n\r\n")), 200);
    assert_eq!(chunks(&format!("{half}{half}1\r\n")), 413);
    let whole = "GET /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\nGET";
    let Parsed::Done { request, used } = parse_request(whole.as_bytes()) else {
        panic!();
    };
    assert_eq!(
        (request.body.as_slice(), used),
        (&b"abc"[..], whole.len() - 3)
    );
    assert_eq!(with("Expect: 100-continue"), 200);
    assert_eq!(with("Expect: more"), 417);
    assert_eq!(with("Content-Encoding: gzip"), 415);
    assert_eq!(with("Content-Type: a\r\nContent-Type: a"), 400);
    assert_eq!(
        with("Eth-Consensus-Version: a\r\neth-consensus-version: a"),
        400
    );
    assert_eq!(with("Content-Length: 65536"), 0);
    assert_eq!(with("Content-Length: 65537"), 413);
    assert_eq!(status_of("GET /a HTTP/1.1\r\n\r\n"), 400);
    assert_eq!(status_of("GET /a HTTP/1.0\r\n\r\n"), 200);
    assert_eq!(status_of("GET /a HTTP/2.0\r\n\r\n"), 505);
    assert_eq!(status_of("GET /a\r\n\r\n"), 400);
    assert_eq!(status_of("G(T /a HTTP/1.1\r\nHost: a\r\n\r\n"), 400);
    assert_eq!(status_of(&"a".repeat(16 << 10)), 0);
    assert_eq!(status_of(&"a".repeat((16 << 10) + 1)), 431);
    let whole = "GET http://a:1/b?c HTTP/1.1\r\nHost: a\r\n\r\n";
    let Parsed::Done { request, used } = parse_request(whole.as_bytes()) else {
        panic!();
    };
    assert_eq!((request.target.as_str(), used), ("/b?c", whole.len()));
}

#[test]
fn one_after_another() {
    let mut node = small(Fork::Gloas);
    let one = "GET /eth/v1/node/version HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nab";
    let last = "GET /eth/v1/node/health HTTP/1.1\r\nHost: a\r\nConnection: Close\r\n\r\n";
    let (out, is_over) = exchange(&mut node, format!("{one}{one}{last}{one}").as_bytes());
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 3);
    assert_eq!(
        out.matches(r#"{"data":{"version":"test/\"1\""}}"#).count(),
        2
    );
    assert!(is_over);
    // The same, byte by byte.
    let mut connection = Connection::new();
    let mut slow = Vec::new();
    for byte in format!("{one}{one}{last}").bytes() {
        connection.receive(&[byte]);
        connection.serve(&mut node);
        while let Some(byte) = connection.to_send().first() {
            slow.push(*byte);
            connection.sent(1);
        }
    }
    assert_eq!(String::from_utf8(slow).unwrap(), out);
    assert!(!exchange(&mut node, one.as_bytes()).1);
    let (_, is_over) = exchange(&mut node, one.replace("1.1", "1.0").as_bytes());
    assert!(is_over);
}

#[test]
fn only_the_head() {
    let mut node = small(Fork::Gloas);
    let request = "HEAD /eth/v1/node/version HTTP/1.1\r\nHost: a\r\n\r\n";
    let (status, head, body) = split(&exchange(&mut node, request.as_bytes()).0);
    assert_eq!((status, body.len()), (200, 0));
    let length = get(&mut node, "/eth/v1/node/version").1.len();
    assert!(head.contains(&format!("Content-Length: {length}")));
    let request = "POST /eth/v1/node/version HTTP/1.1\r\nHost: a\r\n\r\n";
    let (status, head, _) = split(&exchange(&mut node, request.as_bytes()).0);
    assert!(status == 405 && head.contains("Allow: GET, HEAD"));
}

#[test]
fn health() {
    let mut node = small(Fork::Gloas);
    let health =
        |node: &mut Small, query: &str| get(node, &format!("/eth/v1/node/health{query}")).0;
    assert_eq!(health(&mut node, ""), 200);
    assert_eq!(health(&mut node, "?syncing_status=299"), 200);
    assert_eq!(health(&mut node, "?syncing_status=99"), 400);
    assert_eq!(health(&mut node, "?syncing_status=600"), 400);
    assert_eq!(health(&mut node, "?syncing_status=a"), 400);
    node.syncing.is_execution_offline = true;
    assert_eq!(health(&mut node, ""), 206);
    assert_eq!(health(&mut node, "?syncing_status=299"), 299);
    let request = "GET /eth/v1/node/health?syncing_status=204 HTTP/1.1\r\nHost: a\r\n\r\n";
    let (out, is_over) = exchange(&mut node, request.as_bytes());
    assert!(is_over && !split(&out).1.contains("Content-Length"));
    node.has_genesis = false;
    assert_eq!(health(&mut node, ""), 503);
    assert_eq!(get(&mut node, "/eth/v1/beacon/genesis").0, 404);
}

#[test]
fn small_answers() {
    let mut node = small(Fork::Gloas);
    assert_eq!(
        get(&mut node, "/eth/v1/node/syncing").1,
        r#"{"data":{"head_slot":"8","sync_distance":"0","is_syncing":false,"is_optimistic":false,"el_offline":false}}"#
    );
    assert_eq!(
        get(&mut node, "/eth/v1/node/identity").1,
        r#"{"data":{"peer_id":"16Uiu2","enr":"enr:-abc","p2p_addresses":["/ip4/1.2.3.4/tcp/9000","/b"],"discovery_addresses":[],"metadata":{"seq_number":"3","attnets":"0x000c000000000000","syncnets":"0x0f","custody_group_count":"128"}}}"#
    );
    let nines = "09".repeat(32);
    assert_eq!(
        get(&mut node, "/eth/v1/beacon/genesis").1,
        format!(
            r#"{{"data":{{"genesis_time":"1606824023","genesis_validators_root":"0x{nines}","genesis_fork_version":"0x00000001"}}}}"#
        )
    );
    let zeros = "00".repeat(32);
    let checkpoint = format!(r#"{{"epoch":"0","root":"0x{zeros}"}}"#);
    let finalized = checkpoint.replace("\"0\"", "\"7\"");
    assert_eq!(
        get(
            &mut node,
            "/eth/v1/beacon/states/justified/finality_checkpoints"
        )
        .1,
        format!(
            r#"{{"execution_optimistic":true,"finalized":false,"data":{{"previous_justified":{checkpoint},"current_justified":{checkpoint},"finalized":{finalized}}}}}"#
        )
    );
}

#[test]
fn peers() {
    let mut node = small(Fork::Fulu);
    let first = r#"{"peer_id":"16UiuA","enr":"enr:-a","last_seen_p2p_address":"/ip4/1.2.3.4/tcp/9000","state":"connected","direction":"outbound"}"#;
    let second = r#"{"peer_id":"16UiuB","enr":null,"last_seen_p2p_address":"/ip4/1.2.3.5/tcp/40000","state":"connected","direction":"inbound"}"#;
    let both = format!("{first},{second}");
    for (query, list, count) in [
        ("", both.as_str(), 2),
        ("?state=connected", &both, 2),
        ("?state=connecting&state=connected", &both, 2),
        ("?state=disconnected", "", 0),
        ("?direction=inbound", second, 1),
        ("?state=connected&direction=outbound", first, 1),
        ("?direction=inbound,outbound", &both, 2),
    ] {
        assert_eq!(
            get(&mut node, &format!("/eth/v1/node/peers{query}")).1,
            format!(r#"{{"data":[{list}],"meta":{{"count":{count}}}}}"#),
            "{query}"
        );
    }
    assert_eq!(get(&mut node, "/eth/v1/node/peers?state=a").0, 400);
    assert_eq!(get(&mut node, "/eth/v1/node/peers?direction=up").0, 400);
    assert_eq!(
        get(&mut node, "/eth/v1/node/peers/16UiuB").1,
        format!(r#"{{"data":{second}}}"#)
    );
    assert_eq!(get(&mut node, "/eth/v1/node/peers/16UiuC").0, 404);
    assert_eq!(get(&mut node, "/eth/v1/node/peers/localhost").0, 400);
    assert_eq!(
        get(&mut node, "/eth/v1/node/peer_count").1,
        r#"{"data":{"disconnected":"0","connecting":"0","connected":"2","disconnecting":"0"}}"#
    );
}

#[test]
fn blocks_and_states() {
    for fork in FORKS {
        let mut node = small(fork);
        let ssz = "application/octet-stream";
        let version = format!("Eth-Consensus-Version: {}\r\n", fork.name());
        let block = "/eth/v2/beacon/blocks/head";
        let (status, head, body) = get_as(&mut node, block, ssz);
        assert!(status == 200 && head.contains(&version) && head.contains(ssz));
        assert_eq!(body, encode(&node.spec, &node.block));
        let (status, head, body) = get_as(&mut node, block, "*/*");
        assert!(status == 200 && head.contains(&version) && head.contains("application/json"));
        let text = json::parse(&body).unwrap();
        assert_eq!(text.get("version").unwrap().text(), Some(fork.name()));
        assert_eq!(text.members().len(), 4);

        let blinded = "/eth/v1/beacon/blinded_blocks/head";
        let (status, head, body) = get_as(&mut node, blinded, ssz);
        if fork < Fork::Gloas {
            assert!(status == 200 && head.contains(&version));
            let whole = encode(&node.spec, &node.block);
            assert_eq!(body == whole, fork < Fork::Bellatrix);
            let read = SignedBlindedBeaconBlock::read(&node.spec, &body).unwrap();
            assert_eq!(read.root(&node.spec), node.block.root(&node.spec));
            let text = json::parse(get(&mut node, blinded).1.as_bytes()).unwrap();
            let data = text.get("data").unwrap();
            assert!(SignedBlindedBeaconBlock::from_json(&node.spec, data).unwrap() == read);
        } else {
            assert_eq!(status, 400);
        }

        let state = "/eth/v2/debug/beacon/states/8";
        let (_, head, body) = get_as(&mut node, state, ssz);
        assert!(head.contains(&version));
        assert_eq!(body, encode(&node.spec, &node.state));
        let body = json::parse(get(&mut node, state).1.as_bytes()).unwrap();
        assert_eq!(
            body.get("data").unwrap().get("slot").unwrap().text(),
            Some("8")
        );

        let envelope = "/eth/v1/beacon/execution_payload_envelopes/finalized";
        let (status, _, body) = get_as(&mut node, envelope, ssz);
        if fork >= Fork::Gloas {
            assert_eq!((status, body), (200, encode(&node.spec, &node.envelope)));
            let body = get(&mut node, envelope).1;
            assert!(body.contains(r#""execution_optimistic":true,"finalized":true"#));
        } else {
            assert_eq!(status, 404);
        }
    }
}

#[test]
fn block_headers() {
    let mut node = small(Fork::Gloas);
    let (status, body) = get(&mut node, "/eth/v1/beacon/headers/head");
    let body = json::parse(body.as_bytes()).unwrap();
    let data = body.get("data").unwrap();
    let message = data.get("header").unwrap().get("message").unwrap();
    assert_eq!(status, 200);
    assert_eq!(data.get("root").unwrap().bytes().unwrap(), BLOCK);
    let root = node.block.message.body.root(&node.spec);
    assert_eq!(message.get("body_root").unwrap().bytes().unwrap(), root);
    let mut count = |query: &str| {
        let (status, body) = get(&mut node, &format!("/eth/v1/beacon/headers{query}"));
        assert_eq!(status, 200);
        json::parse(body.as_bytes())
            .unwrap()
            .get("data")
            .unwrap()
            .items()
            .len()
    };
    let parent = format!("0x{}", "03".repeat(32));
    assert_eq!(count(""), 1);
    assert_eq!(count("?slot=8"), 2);
    assert_eq!(count("?slot=9"), 0);
    assert_eq!(count(&format!("?parent_root={parent}")), 2);
    assert_eq!(count(&format!("?slot=9&parent_root={parent}")), 0);
    assert_eq!(get(&mut node, "/eth/v1/beacon/headers?slot=-1").0, 400);
    assert_eq!(
        get(&mut node, "/eth/v1/beacon/headers?parent_root=0x03").0,
        400
    );
}

#[test]
fn errors() {
    let mut node = small(Fork::Gloas);
    let status = |node: &mut Small, path: &str| get(node, path).0;
    assert_eq!(
        get(&mut node, "/eth/v2/beacon/blocks/current"),
        (
            400,
            r#"{"code":400,"message":"Invalid block ID: current"}"#.to_string()
        )
    );
    for id in [
        "",
        "justified",
        "+8",
        "-1",
        "0x01",
        "18446744073709551616",
        "%2e",
    ] {
        assert_eq!(
            status(&mut node, &format!("/eth/v2/beacon/blocks/{id}x")),
            400,
            "{id}"
        );
    }
    assert_eq!(status(&mut node, "/eth/v2/beacon/blocks/justified"), 400);
    assert_eq!(status(&mut node, "/eth/v2/beacon/blocks/9"), 404);
    assert_eq!(status(&mut node, "/eth/v1/beacon/blinded_blocks/9"), 404);
    assert_eq!(status(&mut node, "/eth/v1/beacon/blinded_blocks/a"), 400);
    assert_eq!(status(&mut node, "/eth/v2/beacon/blocks/genesis"), 404);
    assert_eq!(status(&mut node, "/eth/v2/debug/beacon/states/1"), 404);
    assert_eq!(status(&mut node, "/eth/v2/debug/beacon/states/a"), 400);
    assert_eq!(
        status(&mut node, "/eth/v1/beacon/states/a/finality_checkpoints"),
        400
    );
    for path in [
        "/",
        "/eth",
        "/eth/v1/beacon/blocks/head",
        "/eth/v1/beacon/blocks/head/roots",
        "/eth/v1/validator/duties/attester",
        "/eth/v1/node/health/a",
        "//eth",
    ] {
        assert_eq!(status(&mut node, path), 404, "{path}");
    }
    let mut refused = |path: &str, accept: &str| get_as(&mut node, path, accept).0;
    assert_eq!(refused("/eth/v2/beacon/blocks/head", "text/html"), 406);
    assert_eq!(
        refused("/eth/v1/node/version", "application/octet-stream"),
        406
    );
    // An answer without a body suits everyone.
    assert_eq!(refused("/eth/v1/node/health", "text/html"), 200);
    node.has_bad_data = true;
    assert_eq!(status(&mut node, "/eth/v2/beacon/blocks/head"), 500);
}

#[test]
fn events() {
    let mut node = small(Fork::Gloas);
    let mut connection = Connection::new();
    let path = "/eth/v1/events?topics=head,block&topics=head";
    let request = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
    connection.receive(request.as_bytes());
    connection.serve(&mut node);
    // The headers and the body come one after the other.
    let take = |connection: &mut Connection| {
        let mut bytes = Vec::new();
        while !connection.to_send().is_empty() {
            let count = connection.to_send().len();
            bytes.extend_from_slice(connection.to_send());
            connection.sent(count);
        }
        String::from_utf8(bytes).unwrap()
    };
    let head = take(&mut connection);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"));
    assert!(!head.contains("Content-Length") && head.ends_with("\r\n\r\n:\n\n"));
    assert!(connection.has_events() && !connection.is_over());
    connection.publish(&Event::block_gossip(1, &BLOCK));
    assert_eq!(take(&mut connection), "");
    connection.publish(&Event::block(
        1,
        &[0x11; 32],
        Some((42, &[0x22; 32])),
        false,
    ));
    let (ones, twos) = ("11".repeat(32), "22".repeat(32));
    assert_eq!(
        take(&mut connection),
        format!(
            "event: block\ndata: {{\"slot\":\"1\",\"block\":\"0x{ones}\",\"execution_optimistic\":false,\"builder_index\":\"42\",\"block_hash\":\"0x{twos}\"}}\n\n"
        )
    );
    // Whatever the client says now doesn't matter.
    connection.receive(request.as_bytes());
    connection.serve(&mut node);
    assert_eq!(take(&mut connection), "");
    connection.keep_alive();
    assert_eq!(take(&mut connection), ":\n\n");
    // Someone who doesn't read is cut off.
    let event = Event::block(1, &[0x11; 32], None, false);
    for _ in 0..100_000 {
        connection.publish(&event);
    }
    assert!(connection.is_over() && !connection.has_events());

    assert_eq!(get_as(&mut node, path, "application/json").0, 406);
    assert_eq!(get_as(&mut node, "/eth/v1/events", "*/*").0, 400);
    assert_eq!(
        get_as(&mut node, "/eth/v1/events?topics=head,", "*/*").0,
        400
    );
    assert_eq!(
        get_as(&mut node, "/eth/v1/events?topics=blocks", "*/*").0,
        400
    );
}

#[test]
fn part_of_an_event_is_sent() {
    let mut node = small(Fork::Gloas);
    let mut connection = Connection::new();
    connection.receive(b"GET /eth/v1/events?topics=block HTTP/1.1\r\nHost: a\r\n\r\n");
    connection.serve(&mut node);
    let mut found = Vec::new();
    let mut wanted = connection.to_send().to_vec();
    wanted.extend_from_slice(b":\n\n");
    for slot in 0..50 {
        let event = Event::block(slot, &[0x11; 32], None, true);
        connection.publish(&event);
        wanted.extend_from_slice(event.as_bytes());
        let count = connection.to_send().len().min(100);
        found.extend_from_slice(&connection.to_send()[..count]);
        connection.sent(count);
    }
    while !connection.to_send().is_empty() {
        found.push(connection.to_send()[0]);
        connection.sent(1);
    }
    assert_eq!(found, wanted);
}

#[test]
fn a_block_that_lacks_its_transactions_is_waited_for() {
    let paths = [
        "/eth/v2/beacon/blocks/8",
        "/eth/v1/beacon/blinded_blocks/8",
        "/eth/v1/beacon/headers/8",
        "/eth/v1/beacon/headers?slot=8",
        "/eth/v2/beacon/blocks/8/attestations",
    ];
    for path in paths {
        let mut node = small(Fork::Electra);
        let whole = get(&mut node, path);
        assert_eq!(whole.0, 200, "{path}");
        // It is put together meanwhile.
        node.absence = Absence::Coming;
        node.missing.set(3);
        let mut connection = Connection::new();
        connection.receive(format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes());
        for _ in 0..3 {
            connection.serve(&mut node);
            assert!(connection.is_waiting() && connection.to_send().is_empty());
        }
        connection.serve(&mut node);
        let (status, _, body) = split(connection.to_send());
        assert_eq!((status, String::from_utf8(body).unwrap()), whole);
        // It can't be. A client would take 404 for an empty slot.
        node.absence = Absence::Unavailable;
        node.missing.set(1);
        let (status, body) = get(&mut node, path);
        assert_eq!(status, 503, "{path}");
        assert!(body.contains("transactions"), "{body}");
        node.absence = Absence::Unknown;
        node.missing.set(1);
        assert_eq!(get(&mut node, path).0, 404, "{path}");
    }
}
