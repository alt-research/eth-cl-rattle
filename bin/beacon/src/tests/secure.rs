// https:// from the beacon node to a server of tls-rattle in a thread: for the node of
// --checkpoint-sync-url, a builder and an execution client alike.

use super::answers::{
    Held, LAST, OK, PATIENCE, STATE, VALIDATORS, VERSION, answer, beside_rounds, connect, read,
    wait_for_nothing, watch,
};
use super::explorer::{Rest, genesis, spec, with_client};
use super::free_port;
use crate::builders::Builders;
use crate::connection::Connection;
use crate::queue::{Bell, Queue};
use crate::secure::{Stream, server_config, trust};
use crate::server::Server;
use crate::source::Source;
use crate::turns::Turns;
use http::{Address, Tls, get, post_to};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tls::{Entropy, Identity, ServerConfig, Session, SigningKey, Suite, Verify};
use tls_x509::{Params, self_signed};
use types::Fork;

/// How long the server's thread sleeps if nothing rings, in milliseconds. Its clients wait for
/// less.
const SLEEP: u64 = 20_000;
/// The duties of votes, a large answer that the server makes at once.
const DUTIES: &str = "/eth/v1/validator/duties/attester/0";

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn folder(name: &str) -> String {
    let path = std::env::temp_dir().join(format!("beacon-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path.to_str().unwrap().to_string()
}

fn pem(label: &str, der: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | *b as u32) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(DIGITS[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// An Ed25519 key in PKCS#8 (RFC 8410).
fn ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(seed);
    der
}

/// A self-signed certificate for `name`, in PEM, and its identity.
fn made(name: &str, seed: u8) -> (String, Identity) {
    let key = SigningKey::Ed25519([seed; 32]);
    let params = Params {
        serial: vec![seed],
        not_before: seconds() - 3600,
        not_after: seconds() + 3600,
        common_name: name.to_string(),
        dns_names: vec![name.to_string()],
        extensions: Vec::new(),
    };
    let der = self_signed(&key, &params, &[seed; 32]);
    let text = pem("CERTIFICATE", &der);
    (
        text,
        Identity {
            chain: vec![der],
            key,
        },
    )
}

/// Serves one connection: "OK" to a request, after the handshake. With `cut`, it ends the
/// connection without close_notify, after a body that only the end delimits.
fn serve(
    identity: Identity,
    client_auth: Option<Verify>,
    cut: bool,
) -> (u16, thread::JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = ServerConfig {
        suites: Suite::ALL.to_vec(),
        alpn: vec![b"http/1.1".to_vec()],
        identity,
        client_auth,
        quic: None,
    };
    let handle = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let entropy = Entropy {
            random: [1; 32],
            share: [2; 32],
            signing: [3; 32],
        };
        let mut session = Session::server(&config, &entropy, seconds());
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let out = session.take_output();
            if !out.is_empty() && tcp.write_all(&out).is_err() {
                return false;
            }
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            let count = match tcp.read(&mut buffer) {
                Ok(0) | Err(_) => return false,
                Ok(count) => count,
            };
            if session.receive(&buffer[..count]).is_err() {
                let _ = tcp.write_all(&session.take_output());
                return false;
            }
            request.extend_from_slice(&session.read());
        }
        if cut {
            session
                .write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npart of")
                .unwrap();
            let _ = tcp.write_all(&session.take_output());
            return true;
        }
        session
            .write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .unwrap();
        session.close();
        let _ = tcp.write_all(&session.take_output());
        true
    });
    (port, handle)
}

fn ask(url: &str, roots: &str) -> Result<(u16, Vec<u8>), String> {
    let address = Address::parse(url, 5052).unwrap().with_roots(Some(roots));
    let mut connection = Connection::new(address.clone(), 1 << 20);
    connection.ask(
        &get(&address, "/eth/v1/node/version", "application/json"),
        5000,
    )
}

#[test]
fn https() {
    let dir = folder("https");
    let (pem_text, identity) = made("localhost", 7);
    let roots = format!("{dir}/roots.pem");
    fs::write(&roots, &pem_text).unwrap();

    let (port, server) = serve(identity.clone(), None, false);
    assert_eq!(
        ask(&format!("https://localhost:{port}"), &roots),
        Ok((200, b"OK".to_vec()))
    );
    assert!(server.join().unwrap());

    let (port, server) = serve(identity.clone(), None, false);
    let error = ask(&format!("https://127.0.0.1:{port}"), &roots).unwrap_err();
    assert!(error.contains("WrongName"), "{error}");
    assert!(!server.join().unwrap());

    let (other, _) = made("localhost", 8);
    let other_roots = format!("{dir}/other.pem");
    fs::write(&other_roots, &other).unwrap();
    let (port, server) = serve(identity.clone(), None, false);
    let error = ask(&format!("https://localhost:{port}"), &other_roots).unwrap_err();
    assert!(
        error.contains("BadSignature") || error.contains("UnknownIssuer"),
        "{error}"
    );
    assert!(!server.join().unwrap());

    let (port, server) = serve(identity, None, true);
    let error = ask(&format!("https://localhost:{port}"), &roots).unwrap_err();
    assert!(error.contains("close_notify"), "{error}");
    assert!(server.join().unwrap());

    // Files that can't be read stop the start.
    let missing = format!("{dir}/none.pem");
    assert!(Source::new("https://localhost:1", Some(&missing)).is_err());
    assert!(Source::new("https://localhost:1", Some(&roots)).is_ok());
    // http:// doesn't read them.
    assert!(Source::new("http://localhost:1", Some(&missing)).is_ok());
    let (builders, _, _) = Builders::new("https://localhost:1", Some(&missing)).unwrap();
    assert!(builders.check(Some(&missing)).is_err());
    assert!(builders.check(Some(&roots)).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

/// The files of a server's certificate, its key and the root for its clients.
fn files(dir: &str) -> (String, String, String) {
    let (pem_text, _) = made("localhost", 9);
    let (cert, key, roots) = (
        format!("{dir}/cert.pem"),
        format!("{dir}/key.pem"),
        format!("{dir}/roots.pem"),
    );
    fs::write(&cert, &pem_text).unwrap();
    fs::write(&roots, &pem_text).unwrap();
    fs::write(&key, pem("PRIVATE KEY", &ed25519_pkcs8(&[9; 32]))).unwrap();
    (cert, key, roots)
}

/// The Beacon API with TLS gives the same answers as without, a state among them.
#[test]
fn api_with_tls() {
    let dir = folder("api");
    let (cert, key, roots) = files(&dir);
    assert!(server_config(&cert, &format!("{dir}/none.pem")).is_err());
    let config = server_config(&cert, &key).unwrap();
    let (plain_port, secure_port) = (free_port(), free_port());
    let bell = Bell::new();
    let mut plain = Server::new("127.0.0.1", Some(plain_port), None, None, &bell).unwrap();
    let mut secure =
        Server::new("127.0.0.1", Some(secure_port), None, Some(config), &bell).unwrap();
    let paths = [
        ("/eth/v1/node/version", "application/json"),
        ("/eth/v1/beacon/genesis", "application/json"),
        (
            "/eth/v2/debug/beacon/states/head",
            "application/octet-stream",
        ),
        ("/eth/v1/beacon/states/head/validators", "application/json"),
        ("/eth/v1/beacon/headers/head", "application/json"),
    ];
    let s = spec(Fork::Altair);
    // Many validators, so that the state is larger than what is sealed at once. They have duties now.
    let mut state = genesis(&s, 34);
    state.genesis_time = seconds();
    let first = state.validators.get(0).unwrap().clone();
    for index in 0..8000u32 {
        let mut validator = first.clone();
        validator.pubkey[..4].copy_from_slice(&index.to_be_bytes());
        validator.pubkey[4] = 0xee;
        state.validators.push(validator);
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    with_client("tls", &s, &state, None, |node| {
        let mut rest = Rest::new();
        let answered = Queue::new();
        answered.ring(&bell);
        let answered_there = answered.other_end();
        let client = thread::spawn(move || {
            // Plain HTTP on the port of TLS gets an alert and the end, and holds up nobody.
            let mut tcp = std::net::TcpStream::connect(("127.0.0.1", secure_port)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.write_all(b"GET /eth/v1/node/version HTTP/1.1\r\n\r\n")
                .unwrap();
            let mut heard = Vec::new();
            tcp.read_to_end(&mut heard).unwrap();
            assert_eq!(heard.first(), Some(&21), "{heard:?}");
            let mut answers = Vec::new();
            for (url, roots) in [
                (format!("http://127.0.0.1:{plain_port}"), None),
                (
                    format!("https://localhost:{secure_port}"),
                    Some(roots.clone()),
                ),
                // Another name than the certificate's
                (
                    format!("https://127.0.0.1:{secure_port}"),
                    Some(roots.clone()),
                ),
            ] {
                let address = Address::parse(&url, 5052)
                    .unwrap()
                    .with_roots(roots.as_deref());
                let mut connection = Connection::new(address.clone(), 1 << 30);
                for (path, format) in paths {
                    answers.push(connection.ask(&get(&address, path, format), 10_000));
                }
                // Large, but not in parts, so that the server's thread seals it.
                let all: Vec<String> = (0..8000).map(|index| format!("\"{index}\"")).collect();
                let body = format!("[{}]", all.join(","));
                let fields = [("Content-Type", "application/json")];
                let request = post_to(&address, DUTIES, &fields, body.as_bytes());
                answers.push(connection.ask(&request, 10_000));
            }
            answered_there.put(answers);
        });
        // As the chain's thread, this sleeps until the bell rings. Without that, an answer
        // that needs another round would come too late for the client.
        let mut breaks = 0;
        let answers = loop {
            let mut api = rest.api(node);
            plain.round(&mut api, &|_| Some(String::new()), seconds());
            secure.round(&mut api, &|_| Some(String::new()), seconds());
            breaks += secure.is_behind() as usize;
            if let Some(answers) = answered.take_one() {
                break answers;
            }
            if answered.is_alone() {
                break Vec::new();
            }
            if !plain.has_more() && !secure.has_more() {
                bell.listen(SLEEP);
            }
        };
        client.join().unwrap();
        // Others have their turn in the middle of the last one.
        assert!(breaks >= 2, "{breaks}");
        let count = paths.len() + 1;
        let (over_tcp, rest) = answers.split_at(count);
        let (over_tls, wrong_name) = rest.split_at(count);
        for (one, other) in over_tcp.iter().zip(over_tls) {
            let (status, body) = one.as_ref().unwrap();
            assert_eq!(*status, 200, "{}", String::from_utf8_lossy(body));
            assert_eq!(Ok((*status, body.clone())), *other);
        }
        // More than is sealed at once, in many records of at most 16 KiB.
        let state = &over_tls[2].as_ref().unwrap().1;
        assert!(state.len() > 1 << 20, "{}", state.len());
        let validators = &over_tls[3].as_ref().unwrap().1;
        assert!(validators.len() > 3 << 20, "{}", validators.len());
        let duties = &over_tls[5].as_ref().unwrap().1;
        assert!(duties.len() > 1 << 20, "{}", duties.len());
        for answer in wrong_name {
            assert!(
                answer.as_ref().unwrap_err().contains("WrongName"),
                "{answer:?}"
            );
        }
    });
    let _ = fs::remove_dir_all(&dir);
}

/// A client of a server with TLS.
struct Client(Stream);

impl Read for Client {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Client {
    fn new(port: u16, roots: &str) -> Client {
        Client::over(connect(port), roots)
    }

    fn over(tcp: TcpStream, roots: &str) -> Client {
        let tls = Tls {
            name: "localhost".to_string(),
            roots: Some(roots.to_string()),
            identity: None,
        };
        let wait = Duration::from_secs(PATIENCE);
        Client(Stream::secure(tcp, &trust(&tls).unwrap(), wait, None).unwrap())
    }

    fn say(&mut self, request: &str) {
        self.0.write_all(request.as_bytes()).unwrap();
    }

    /// Whether the server says that nothing more comes, as TLS has it.
    fn is_at_end(&mut self) -> bool {
        matches!(self.read(&mut [0]), Ok(0))
    }
}

/// The threads that write make large answers and seal them, when they have a turn. Nobody else
/// waits for that. Then the connection goes on.
#[test]
fn others_are_answered_while_a_large_answer_is_sealed() {
    let dir = folder("turns");
    let (cert, key, roots) = files(&dir);
    let config = server_config(&cert, &key).unwrap();
    let turns = Turns::new(1);
    let turn = turns.wait(0).unwrap();
    let set = move |server: &mut Server| {
        server.tls = Some(config);
        server.turns = turns;
    };
    // Counts the rounds of the server's thread.
    let rounds = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&rounds);
    let look = move |_: &mut Server| {
        counted.fetch_add(1, Ordering::Relaxed);
        0
    };
    beside_rounds("tls-turns", 8000, set, look, move |port| {
        let mut large = Client::new(port, &roots);
        // The second one waits for the first.
        large.say(VERSION);
        large.say(VALIDATORS);
        assert_eq!(answer(&mut large).0, OK);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            large.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with(OK), "{head}");
        // This sends requests meanwhile, which nobody reads yet.
        large.say(STATE);
        large.say(LAST);
        for _ in 0..3 {
            let mut small = Client::new(port, &roots);
            small.say(LAST);
            assert_eq!(answer(&mut small).0, OK);
            assert!(small.is_at_end());
        }
        let wait = |ms| Some(Duration::from_millis(ms));
        let before = rounds.load(Ordering::Relaxed);
        large.0.set_read_timeout(wait(300)).unwrap();
        assert!(large.read(&mut [0]).is_err());
        // Nor does the server's thread keep busy for what it can't read yet.
        let more = rounds.load(Ordering::Relaxed) - before;
        assert!(more < 20, "{more}");
        drop(turn);
        large.0.set_read_timeout(wait(1000 * PATIENCE)).unwrap();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "));
        let mut body = vec![0; length.unwrap().parse().unwrap()];
        large.read_exact(&mut body).unwrap();
        let body = json::parse(&body).unwrap();
        assert_eq!(body.get("data").unwrap().items().len(), 8064);
        for least in [1 << 20, 1] {
            let (status, body) = answer(&mut large);
            assert_eq!(status, OK);
            assert!(body.len() > least);
        }
        assert!(large.is_at_end());
    });
    let _ = fs::remove_dir_all(&dir);
}

/// As without TLS, only a whole part counts for a client that reads slowly.
#[test]
fn a_client_with_tls_that_stops_reading_keeps_nothing() {
    let dir = folder("stops");
    let (cert, key, roots) = files(&dir);
    let config = server_config(&cert, &key).unwrap();
    let held = Held::default();
    let look = watch(&held, 40);
    let set = |server: &mut Server| server.tls = Some(config);
    beside_rounds("tls-stops", 40_000, set, look, move |port| {
        // Takes 100 seconds of the server's time.
        let mut slow = Client::new(port, &roots);
        slow.say(&VALIDATORS.replace("Host: x\r\n", "Host: x\r\nConnection: close\r\n"));
        let (mut whole, mut buffer) = (Vec::new(), vec![0; 400_000]);
        for _ in 0..25 {
            slow.read_exact(&mut buffer).unwrap();
            whole.extend_from_slice(&buffer);
            thread::sleep(Duration::from_millis(100));
        }
        slow.read_to_end(&mut whole).unwrap();
        assert!(whole.starts_with(OK.as_bytes()) && whole.ends_with(b"]}"));
        wait_for_nothing(&held);
        // One hangs up in the middle.
        let mut client = Client::new(port, &roots);
        client.say(VALIDATORS);
        client.read_exact(&mut buffer).unwrap();
        assert_eq!(held.lock().unwrap()[0].0, 1);
        drop(client);
        wait_for_nothing(&held);
        // One reads nothing more, and one a little now and then.
        let mut raw = Vec::new();
        for _ in 0..2 {
            let tcp = connect(port);
            raw.push(tcp.try_clone().unwrap());
            let mut client = Client::over(tcp, &roots);
            client.say(VALIDATORS);
            read(raw.last_mut().unwrap(), 1_000_000);
        }
        assert_eq!(held.lock().unwrap()[0].0, 2);
        assert!(held.lock().unwrap()[0].1 > 4 << 20);
        let start = Instant::now();
        while held.lock().unwrap()[0] != (0, 0) {
            assert!(start.elapsed() < Duration::from_secs(PATIENCE), "{held:?}");
            read(&mut raw[1], 1000);
            thread::sleep(Duration::from_millis(20));
        }
        // Not before the half minute.
        assert!(start.elapsed() > Duration::from_millis(500));
    });
    let _ = fs::remove_dir_all(&dir);
}
