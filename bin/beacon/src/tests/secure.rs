// https:// from the beacon node to a server of tls-rattle in a thread: for the node of
// --checkpoint-sync-url, a builder and an execution client alike.

use crate::builders::Builders;
use crate::connection::Connection;
use crate::source::Source;
use http::{Address, get};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tls::{Entropy, Identity, ServerConfig, Session, SigningKey, Suite, Verify};
use tls_x509::{Params, self_signed};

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
