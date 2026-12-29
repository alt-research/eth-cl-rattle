// https:// from the beacon node to a server of tls-rattle in a thread: for the node of
// --checkpoint-sync-url, a builder and an execution client alike.

use super::explorer::{Rest, genesis, spec, with_client};
use super::free_port;
use crate::builders::Builders;
use crate::connection::Connection;
use crate::queue::{Bell, Queue};
use crate::secure::server_config;
use crate::server::Server;
use crate::source::Source;
use http::{Address, get};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tls::{Entropy, Identity, ServerConfig, Session, SigningKey, Suite, Verify};
use tls_x509::{Params, self_signed};
use types::Fork;

/// How long the server's thread sleeps if nothing rings, in milliseconds. Its clients wait for
/// less.
const SLEEP: u64 = 20_000;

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

/// The Beacon API with TLS gives the same answers as without, a state among them.
#[test]
fn api_with_tls() {
    let dir = folder("api");
    let (pem_text, _) = made("localhost", 9);
    let (cert, key, roots) = (
        format!("{dir}/cert.pem"),
        format!("{dir}/key.pem"),
        format!("{dir}/roots.pem"),
    );
    fs::write(&cert, &pem_text).unwrap();
    fs::write(&roots, &pem_text).unwrap();
    fs::write(&key, pem("PRIVATE KEY", &ed25519_pkcs8(&[9; 32]))).unwrap();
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
        // In parts, which this server's thread makes itself.
        ("/eth/v1/beacon/states/head/validators", "application/json"),
        ("/eth/v1/beacon/headers/head", "application/json"),
    ];
    let s = spec(Fork::Altair);
    // Many validators, so that the state is larger than what is sealed at once.
    let mut state = genesis(&s, 34);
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
        // Others have their turn in the middle of both large answers.
        assert!(breaks >= 2, "{breaks}");
        let (over_tcp, rest) = answers.split_at(paths.len());
        let (over_tls, wrong_name) = rest.split_at(paths.len());
        for (one, other) in over_tcp.iter().zip(over_tls) {
            let (status, body) = one.as_ref().unwrap();
            assert_eq!(*status, 200);
            assert_eq!(Ok((*status, body.clone())), *other);
        }
        // More than is sealed at once, in many records of at most 16 KiB.
        let state = &over_tls[2].as_ref().unwrap().1;
        assert!(state.len() > 1 << 20, "{}", state.len());
        let validators = &over_tls[3].as_ref().unwrap().1;
        assert!(validators.len() > 3 << 20, "{}", validators.len());
        for answer in wrong_name {
            assert!(
                answer.as_ref().unwrap_err().contains("WrongName"),
                "{answer:?}"
            );
        }
    });
    let _ = fs::remove_dir_all(&dir);
}
