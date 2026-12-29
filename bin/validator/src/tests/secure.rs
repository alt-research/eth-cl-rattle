// https:// to a server of tls-rattle in a thread: the answer comes when the certificate
// holds, and every other case is refused.

use super::exits::{exit_command, keystore};
use super::hostile::{AGE, OURS};
use super::manager::{Sent, node};
use super::{folder, free_port};
use crate::clock::now;
use crate::connection::Connection;
use crate::running::{Manager, Settings, Signer, run};
use crate::secure::Files;
use crate::secure::Options;
use http::{Address, get};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use tls::{Entropy, Identity, ServerConfig, Session, SigningKey, Suite, Verify};
use tls_x509::{Params, self_signed};
use validator_core::per_key::Defaults;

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
        not_before: now() / 1000 - 3600,
        not_after: now() / 1000 + 3600,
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
        let mut session = Session::server(&config, &entropy, now() / 1000);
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

fn ask(address: Address) -> Result<(u16, Vec<u8>), String> {
    let mut connection = Connection::new(address.clone());
    let request = get(&address, "/eth/v1/node/version", "application/json");
    let answer = connection.ask(&request, 1 << 20, now() + 5000)?;
    Ok((answer.status, answer.body))
}

fn address(port: u16, name: &str, files: &Files) -> Address {
    let url = format!("https://{name}:{port}");
    files.apply(Address::parse(&url, 5052).unwrap())
}

#[test]
fn https() {
    let dir = folder("https");
    fs::create_dir_all(&dir).unwrap();
    let (pem_text, identity) = made("localhost", 7);
    let roots = format!("{dir}/roots.pem");
    fs::write(&roots, &pem_text).unwrap();
    let files = Files {
        roots: Some(roots.clone()),
        identity: None,
    };

    // The certificate holds.
    let (port, server) = serve(identity.clone(), None, false);
    assert_eq!(
        ask(address(port, "localhost", &files)),
        Ok((200, b"OK".to_vec()))
    );
    assert!(server.join().unwrap());

    // A stream of its own, as the one of events, has TLS too.
    let (port, server) = serve(identity.clone(), None, false);
    let events = address(port, "localhost", &files);
    let mut stream = Connection::new(events.clone()).open(now() + 5000).unwrap();
    assert!(matches!(stream, crate::secure::Stream::Secure(_)));
    stream
        .write_all(&get(&events, "/eth/v1/events", "text/event-stream"))
        .unwrap();
    let mut heard = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => heard.extend_from_slice(&buffer[..count]),
            Err(error) => panic!("{error}"),
        }
    }
    assert!(heard.starts_with(b"HTTP/1.1 200"), "{heard:?}");
    assert!(server.join().unwrap());

    // Another name
    let (port, server) = serve(identity.clone(), None, false);
    let error = ask(address(port, "127.0.0.1", &files)).unwrap_err();
    assert!(error.contains("WrongName"), "{error}");
    assert!(!server.join().unwrap());

    // A root that didn't sign it
    let (other, _) = made("localhost", 8);
    let other_roots = format!("{dir}/other.pem");
    fs::write(&other_roots, &other).unwrap();
    let elsewhere = Files {
        roots: Some(other_roots),
        identity: None,
    };
    let (port, server) = serve(identity.clone(), None, false);
    let error = ask(address(port, "localhost", &elsewhere)).unwrap_err();
    assert!(
        error.contains("BadSignature") || error.contains("UnknownIssuer"),
        "{error}"
    );
    assert!(!server.join().unwrap());

    // A roots file that isn't there, or has none
    let missing = Files {
        roots: Some(format!("{dir}/none.pem")),
        identity: None,
    };
    let error = ask(address(1, "localhost", &missing));
    assert!(error.is_err());
    fs::write(format!("{dir}/empty.pem"), "nothing").unwrap();
    let empty = Files {
        roots: Some(format!("{dir}/empty.pem")),
        identity: None,
    };
    assert!(crate::secure::check(&address(1, "localhost", &empty)).is_err());

    // A body cut without close_notify
    let (port, server) = serve(identity.clone(), None, true);
    let error = ask(address(port, "localhost", &files)).unwrap_err();
    assert!(error.contains("close_notify"), "{error}");
    assert!(server.join().unwrap());

    // A server that asks for a certificate
    let (client_pem, client) = made("client.test", 9);
    let client_roots = format!("{dir}/client-roots.pem");
    fs::write(&client_roots, &client_pem).unwrap();
    let mut client_roots_set = tls::Roots::new();
    client_roots_set.add(&client.chain[0]).unwrap();
    let cert = format!("{dir}/client.pem");
    let key = format!("{dir}/client.key");
    fs::write(&cert, &client_pem).unwrap();
    fs::write(&key, pem("PRIVATE KEY", &ed25519_pkcs8(&[9; 32]))).unwrap();
    let with_identity = Files {
        roots: Some(roots.clone()),
        identity: Some((cert, key)),
    };
    let (port, server) = serve(
        identity.clone(),
        Some(Verify::Web(client_roots_set.clone())),
        false,
    );
    assert_eq!(
        ask(address(port, "localhost", &with_identity)),
        Ok((200, b"OK".to_vec()))
    );
    assert!(server.join().unwrap());
    let (port, server) = serve(identity, Some(Verify::Web(client_roots_set)), false);
    assert!(ask(address(port, "localhost", &files)).is_err());
    assert!(!server.join().unwrap());

    let _ = fs::remove_dir_all(&dir);
}

/// The key manager with TLS: our client gets its answer, plain HTTP gets an alert.
#[test]
fn key_manager_with_tls() {
    let base = folder("manager-tls");
    fs::create_dir_all(&base).unwrap();
    let (pem_text, _) = made("localhost", 21);
    let (cert, key, roots) = (
        format!("{base}/cert.pem"),
        format!("{base}/key.pem"),
        format!("{base}/roots.pem"),
    );
    fs::write(&cert, &pem_text).unwrap();
    fs::write(&roots, &pem_text).unwrap();
    fs::write(&key, pem("PRIVATE KEY", &ed25519_pkcs8(&[21; 32]))).unwrap();
    let genesis = now() / 1000 - AGE;
    let sent = Sent::default();
    let node = node(genesis, json::to_hex(&[0x11; 48]), 1, sent);
    let port = free_port();
    let token_path = format!("{base}/token.txt");
    {
        let (base, token_path, cert, key) =
            (base.clone(), token_path.clone(), cert.clone(), key.clone());
        thread::spawn(move || {
            let nodes = format!("http://127.0.0.1:{node}");
            let (data, keys, passwords) = (
                format!("{base}/data"),
                format!("{base}/keys"),
                format!("{base}/passwords"),
            );
            fs::create_dir_all(&keys).unwrap();
            fs::create_dir_all(&passwords).unwrap();
            let ended = run(&Settings {
                nodes: &nodes,
                folder: &data,
                keystores: &keys,
                passwords: &passwords,
                defaults: Defaults {
                    fee_recipient: OURS,
                    gas_limit: 60_000_000,
                    graffiti: [6; 32],
                },
                signer: Signer {
                    url: None,
                    keys: None,
                    timeout_ms: 1000,
                },
                manager: Some(Manager {
                    address: "127.0.0.1",
                    port,
                    token_path: Some(&token_path),
                    hosts: None,
                }),
                builders: None,
                spec: None,
                looks_out: false,
                may_be_new: true,
                threads: 1,
                tls: Options {
                    api: Some((cert, key)),
                    ..Default::default()
                },
                distributed: false,
            });
            eprintln!("it has ended: {ended:?}");
        });
    }
    let started = now();
    let token = loop {
        if let Ok(token) = fs::read_to_string(&token_path) {
            break token;
        }
        assert!(now() < started + 20_000, "no token");
        thread::sleep(std::time::Duration::from_millis(50));
    };
    let url = format!("https://localhost:{port}");
    let listed = loop {
        let address = Address::parse(&url, 5062).unwrap().with_roots(Some(&roots));
        let mut request =
            String::from_utf8(get(&address, "/eth/v1/keystores", "application/json")).unwrap();
        request.insert_str(
            request.len() - 2,
            &format!("Authorization: Bearer {}\r\n", token.trim()),
        );
        match Connection::new(address).ask(request.as_bytes(), 1 << 20, now() + 5000) {
            Ok(answer) => break answer,
            Err(error) => {
                assert!(now() < started + 20_000, "{error}");
                thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    };
    assert_eq!(listed.status, 200);
    assert!(String::from_utf8_lossy(&listed.body).contains("\"data\""));
    // The certificate has the name, so the server doesn't limit it.
    let address = Address::parse(&url, 5062).unwrap().with_roots(Some(&roots));
    let asked = String::from_utf8(get(&address, "/eth/v1/keystores", "application/json")).unwrap();
    let asked = asked.replace("Host: localhost", "Host: a.example");
    assert!(asked.contains("a.example"));
    let answer = Connection::new(address).ask(asked.as_bytes(), 1 << 20, now() + 5000);
    assert_eq!(answer.unwrap().status, 401);
    // Another name, or plain HTTP, gets nothing.
    let address = Address::parse(&format!("https://127.0.0.1:{port}"), 5062)
        .unwrap()
        .with_roots(Some(&roots));
    let asked = get(&address, "/eth/v1/keystores", "application/json");
    let Err(error) = Connection::new(address).ask(&asked, 1 << 20, now() + 5000) else {
        panic!("a wrong name was taken");
    };
    assert!(error.contains("WrongName"), "{error}");
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    tcp.write_all(b"GET /eth/v1/keystores HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut heard = Vec::new();
    let _ = tcp.read_to_end(&mut heard);
    assert_eq!(heard.first(), Some(&21), "{heard:?}");
}

/// `validator exit` reaches a node at `https://` only with a certificate that holds.
#[test]
fn exits_over_https() {
    let dir = folder("exits-https");
    fs::create_dir_all(&dir).unwrap();
    let key = keystore(&dir, 101);
    let (pem_text, identity) = made("localhost", 31);
    let (other, _) = made("localhost", 32);
    let (roots, others) = (format!("{dir}/roots.pem"), format!("{dir}/others.pem"));
    fs::write(&roots, &pem_text).unwrap();
    fs::write(&others, &other).unwrap();
    let leave = |port: u16, roots: &str| {
        let arguments = [
            "--beacon-node",
            &format!("https://localhost:{port}"),
            "--beacon-nodes-tls-certs",
            roots,
            "--keystore",
            &key,
            "--password-file",
            &format!("{dir}/password.txt"),
        ]
        .map(str::to_string);
        let (is_done, _, said) = exit_command(&arguments, "");
        assert!(!is_done);
        said
    };

    // The server's answer comes, though it isn't a node's.
    let (port, server) = serve(identity.clone(), None, false);
    let said = leave(port, &roots);
    assert!(
        said.contains("the genesis of localhost") && said.contains("can't be read"),
        "{said}"
    );
    assert!(server.join().unwrap());

    // Roots that didn't sign the certificate
    let (port, server) = serve(identity, None, false);
    let said = leave(port, &others);
    assert!(said.contains("TLS: the certificate"), "{said}");
    assert!(!server.join().unwrap());

    // A file that isn't there stops it before it connects.
    let said = leave(1, &format!("{dir}/none.pem"));
    assert!(said.contains("none.pem"), "{said}");
    let _ = fs::remove_dir_all(&dir);
}
