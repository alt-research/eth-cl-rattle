// Made-up builders of Gloas that the node asks itself, through its couriers: one that takes
// what it is told, one that refuses, and ones that say nothing, answer a byte at a time, send
// garbage or far too much, or hang up.

use crate::clock::{milliseconds, pause};
use crate::connection::Reach;
use crate::direct::{Courier, Direct, SUBMIT_MS};
use beacon_api::Refusal;
use builder::BuilderUrl;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use types::builder::{BuilderPreferences, BuilderPreferencesRequest, SignedBuilderRequestAuth};
use types::{Fork, Spec, Ssz};

/// How a builder answers.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Way {
    /// 202 for preferences and blocks, and its bid if it has one.
    Takes,
    Refuses,
    /// Never says anything, but keeps the connection.
    Silent,
    /// A byte of a good answer now and then.
    Trickles,
    Garbage,
    /// An answer that is far too long.
    Huge,
    /// Hangs up before it answers.
    Closes,
    /// Hangs up in the middle of its answer.
    Cuts,
    /// Answers after this many milliseconds.
    Late(u64),
}

/// What a made-up builder was asked, and how it answers.
pub(super) struct Made {
    pub(super) way: Way,
    /// The first line, the head and the body of each request.
    pub(super) asked: Vec<(String, String, Vec<u8>)>,
    /// The body of its answer to a request for a bid, which is 204 without one.
    pub(super) bid: Option<Vec<u8>>,
}

impl Made {
    pub(super) fn new(way: Way) -> Arc<Mutex<Made>> {
        Arc::new(Mutex::new(Made {
            way,
            asked: Vec::new(),
            bid: None,
        }))
    }
}

fn answer_of(status: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Reads requests one after the other, and answers each in its way.
fn serve(mut stream: TcpStream, made: Arc<Mutex<Made>>) {
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let head = text[..end].to_string();
            let lower = head.to_lowercase();
            let length: usize = match lower.split("content-length:").nth(1) {
                Some(length) => length.lines().next().unwrap().trim().parse().unwrap(),
                None => 0,
            };
            if bytes.len() >= end + 4 + length {
                let body = bytes[end + 4..end + 4 + length].to_vec();
                let line = head.lines().next().unwrap().to_string();
                bytes.drain(..end + 4 + length);
                let (way, bid) = {
                    let mut made = made.lock().unwrap();
                    made.asked.push((line.clone(), head, body));
                    (made.way, made.bid.clone())
                };
                let good = if line.contains("/execution_payload_bid/") {
                    match bid {
                        Some(bid) => answer_of(200, &bid),
                        None => answer_of(204, b""),
                    }
                } else {
                    answer_of(202, b"")
                };
                let sent = match way {
                    Way::Takes => stream.write_all(&good),
                    Way::Refuses => {
                        stream.write_all(&answer_of(400, br#"{"code":400,"message":"no"}"#))
                    }
                    Way::Silent => {
                        pause(10_000);
                        return;
                    }
                    Way::Trickles => {
                        for byte in good {
                            if stream.write_all(&[byte]).is_err() {
                                return;
                            }
                            pause(300);
                        }
                        Ok(())
                    }
                    Way::Garbage => stream.write_all(b"\x00\xffNOT HTTP\r\n\r\n\x01\x02"),
                    Way::Huge => {
                        let head = "HTTP/1.1 200 X\r\nContent-Length: 100000000\r\n\r\n";
                        if stream.write_all(head.as_bytes()).is_err() {
                            return;
                        }
                        let zeros = vec![b'0'; 1 << 16];
                        while stream.write_all(&zeros).is_ok() {}
                        return;
                    }
                    Way::Closes => return,
                    Way::Cuts => {
                        let _ = stream.write_all(&good[..good.len() / 2]);
                        return;
                    }
                    Way::Late(wait) => {
                        pause(wait);
                        stream.write_all(&good)
                    }
                };
                if sent.is_err() {
                    return;
                }
                continue;
            }
        }
        match stream.read(&mut buffer) {
            Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
            _ => return,
        }
    }
}

/// Serves on a port of its own, and gives the address.
pub(super) fn listen(made: &Arc<Mutex<Made>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let shared = Arc::clone(made);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let made = Arc::clone(&shared);
            std::thread::spawn(move || serve(stream.unwrap(), made));
        }
    });
    url
}

/// Lets the couriers go, each on a thread of its own. They end once `Direct` is gone.
pub(super) fn start(couriers: Vec<Courier>) {
    for courier in couriers {
        std::thread::spawn(move || courier.run());
    }
}

fn request(s: &Spec, url: &BuilderUrl, slot: u64) -> Vec<u8> {
    let mut auth = SignedBuilderRequestAuth::zero(s);
    auth.message.data = types::Seq::new(url.default_auth_data());
    auth.message.slot = slot;
    let request = BuilderPreferencesRequest {
        preferences: BuilderPreferences {
            max_execution_payment: 7,
        },
        auth,
    };
    url.submit_preferences(s, &[0xa; 48], &request)
}

/// Waits for what became of a submission. Gives the failures and how long that took.
fn wait(direct: &mut Direct, ticket: u64) -> (Vec<(u64, String)>, u64) {
    let start = milliseconds();
    loop {
        if let Some(failures) = direct.submitted(ticket).unwrap() {
            return (failures, milliseconds() - start);
        }
        assert!(milliseconds() - start < 20_000, "no answer");
        pause(5);
    }
}

#[test]
fn builders_get_preferences_and_bad_ones_cost_little() {
    let s = Spec::minimal(Fork::Gloas);
    let ways = [
        Way::Takes,
        Way::Refuses,
        Way::Silent,
        Way::Trickles,
        Way::Garbage,
        Way::Huge,
        Way::Closes,
        Way::Cuts,
        Way::Late(SUBMIT_MS + 1000),
        Way::Late(100),
    ];
    let mut builders = Vec::new();
    for way in ways {
        let made = Made::new(way);
        let url = BuilderUrl::parse(&listen(&made)).unwrap();
        builders.push((made, url));
    }
    let (mut direct, couriers) = Direct::new(Reach::Any, None);
    start(couriers);
    let mut entries = Vec::new();
    for (at, (_, url)) in builders.iter().enumerate() {
        entries.push((at as u64, Ok((url.clone(), request(&s, url, 9)))));
    }
    entries.push((10, Err("the url isn't UTF-8".to_string())));
    let ticket = direct.submit(entries).unwrap().unwrap();
    let (failures, took) = wait(&mut direct, ticket);
    // All are asked at once, and none takes longer than its time.
    assert!(took < SUBMIT_MS + 1500, "{took} ms");
    let failed: Vec<u64> = failures.iter().map(|(at, _)| *at).collect();
    assert_eq!(failed, [1, 2, 3, 4, 5, 6, 7, 8, 10], "{failures:?}");
    let reason = |at: u64| &failures.iter().find(|(place, _)| *place == at).unwrap().1;
    assert_eq!(reason(1), "it answered 400: no");
    assert_eq!(reason(10), "the url isn't UTF-8");
    for (made, url) in &builders {
        let made = made.lock().unwrap();
        assert_eq!(made.asked.len(), 1, "{:?}", made.way);
        let (line, head, body) = &made.asked[0];
        let path = format!(
            "POST /eth/v1/builder/builder_preferences/0x{} HTTP/1.1",
            "0a".repeat(48)
        );
        assert_eq!(*line, path);
        assert!(head.contains(&format!("Host: {}", url.host())));
        assert!(head.contains("Eth-Consensus-Version: gloas"));
        let body = String::from_utf8(body.clone()).unwrap();
        assert!(
            body.starts_with(
                r#"{"preferences":{"max_execution_payment":"7"},"auth":{"message":{"data":"0x"#
            ),
            "{body}"
        );
    }
    // A ticket is answered once.
    assert!(matches!(direct.submitted(ticket), Err(Refusal::Failed(_))));
}

#[test]
fn builders_in_private_networks_need_leave() {
    let s = Spec::minimal(Fork::Gloas);
    let made = Made::new(Way::Takes);
    let url = BuilderUrl::parse(&listen(&made)).unwrap();
    let (mut direct, couriers) = Direct::new(Reach::Public, None);
    start(couriers);
    let ticket = direct
        .submit(vec![(0, Ok((url.clone(), request(&s, &url, 9))))])
        .unwrap()
        .unwrap();
    let (failures, _) = wait(&mut direct, ticket);
    assert_eq!(failures.len(), 1);
    assert!(
        failures[0].1.contains("--allow-private-builder-urls"),
        "{failures:?}"
    );
    assert!(made.lock().unwrap().asked.is_empty());
    let local = BuilderUrl::parse("http://localhost:9").unwrap();
    let ticket = direct
        .submit(vec![(0, Ok((local.clone(), request(&s, &local, 9))))])
        .unwrap()
        .unwrap();
    let (failures, _) = wait(&mut direct, ticket);
    assert!(
        failures[0].1.contains("--allow-private-builder-urls"),
        "{failures:?}"
    );
}

#[test]
fn submissions_are_few_at_once() {
    let s = Spec::minimal(Fork::Gloas);
    let made = Made::new(Way::Silent);
    let url = BuilderUrl::parse(&listen(&made)).unwrap();
    let (mut direct, couriers) = Direct::new(Reach::Any, None);
    start(couriers);
    let mut tickets = Vec::new();
    for _ in 0..4 {
        let entry = (0, Ok((url.clone(), request(&s, &url, 9))));
        tickets.push(direct.submit(vec![entry]).unwrap().unwrap());
    }
    let entry = (0, Ok((url.clone(), request(&s, &url, 9))));
    assert!(matches!(
        direct.submit(vec![entry]),
        Err(Refusal::Failed(_))
    ));
    // Nothing to wait for: the answer comes at once.
    let failures = direct.submit(vec![(3, Err("no".to_string()))]);
    assert!(matches!(failures, Err(Refusal::Failed(_))));
    for ticket in tickets {
        let (failures, took) = wait(&mut direct, ticket);
        assert!(failures.len() == 1 && took < SUBMIT_MS + 1500);
    }
    let failures = direct.submit(vec![(3, Err("no".to_string()))]).unwrap();
    assert_eq!(failures, Err(vec![(3, "no".to_string())]));
}
