// Tests with an execution client that comes and goes.

use super::desk::with_engine;
use crate::clock::milliseconds;
use crate::execution::{Engine, Trouble, Watcher};
use crate::node::Payloads;
use crate::queue::Queue;
use engine::{GET_OLD_BODIES, PayloadAttributes};
use fork_choice::{Execution, Verdict};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use types::{Fork, NewPayloadRequest, Spec, Ssz};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mood {
    Well,
    /// It answers, but with an error to all that matters.
    Confused,
    Silent,
    /// It sends its answers a byte at a time, and never gets to their end.
    Dripping,
    /// It closes each connection.
    Gone,
    /// It says that each payload is invalid, after so many milliseconds.
    Refusing(u64),
    /// It takes so many milliseconds for each payload.
    Slow(u64),
    /// It fails a call for the bodies of more than so many payloads, as with an answer that
    /// would be too large.
    Few(usize),
}

/// Bodies of old payloads in JSON, by their block hashes.
pub(super) type Bodies = Vec<([u8; 32], String)>;

/// A made-up execution client on a port of its own.
pub struct Client {
    pub url: String,
    pub secret: String,
    mood: Arc<Mutex<Mood>>,
    /// How often it was told a head, and answered.
    pub heads: Arc<AtomicUsize>,
    /// The last call that told it a head.
    last: Arc<Mutex<String>>,
    /// The answer to a call for blobs, if it has that method.
    pub blobs: Arc<Mutex<Option<String>>>,
    /// When it was handed each payload, and when it answered.
    pub payloads: Arc<Mutex<Vec<(u64, u64)>>>,
    /// The bodies of old payloads by their block hashes, in JSON, if it has that method.
    pub bodies: Arc<Mutex<Option<Bodies>>>,
    /// How many bodies it was asked for.
    pub asked_bodies: Arc<AtomicUsize>,
    /// The same two for the method that gives the bodies from before Gloas.
    pub old_bodies: Arc<Mutex<Option<Bodies>>>,
    pub asked_old: Arc<AtomicUsize>,
    /// How many requests came while it was gone.
    pub missed: Arc<AtomicUsize>,
}

impl Client {
    pub fn new(name: &str) -> Client {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let file = format!("engine-{name}-{}.hex", std::process::id());
        let secret = std::env::temp_dir().join(file);
        std::fs::write(&secret, "11".repeat(32)).unwrap();
        let mood = Arc::new(Mutex::new(Mood::Well));
        let heads = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new(String::new()));
        let blobs = Arc::new(Mutex::new(None));
        let payloads = Arc::new(Mutex::new(Vec::new()));
        let bodies: Arc<Mutex<Option<Bodies>>> = Arc::new(Mutex::new(None));
        let asked_bodies = Arc::new(AtomicUsize::new(0));
        let body_count = Arc::clone(&asked_bodies);
        let kept = Arc::clone(&bodies);
        let old_bodies: Arc<Mutex<Option<Bodies>>> = Arc::new(Mutex::new(None));
        let asked_old = Arc::new(AtomicUsize::new(0));
        let (old_kept, old_count) = (Arc::clone(&old_bodies), Arc::clone(&asked_old));
        let missed = Arc::new(AtomicUsize::new(0));
        let missed_count = Arc::clone(&missed);
        let pool: Arc<Mutex<Option<String>>> = Arc::clone(&blobs);
        let (shared, counter, told) = (Arc::clone(&mood), Arc::clone(&heads), Arc::clone(&last));
        let handed = Arc::clone(&payloads);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mood, heads) = (Arc::clone(&shared), Arc::clone(&counter));
                let (last, pool) = (Arc::clone(&told), Arc::clone(&pool));
                let handed = Arc::clone(&handed);
                let (kept, body_count) = (Arc::clone(&kept), Arc::clone(&body_count));
                let (old_kept, old_count) = (Arc::clone(&old_kept), Arc::clone(&old_count));
                let missed = Arc::clone(&missed_count);
                std::thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    let mut buffer = vec![0; 1 << 16];
                    while let Ok(count) = stream.read(&mut buffer) {
                        let now = *mood.lock().unwrap();
                        if count == 0 || now == Mood::Gone {
                            missed.fetch_add(count.min(1), SeqCst);
                            return;
                        }
                        if now == Mood::Silent {
                            continue;
                        }
                        let asked = String::from_utf8_lossy(&buffer[..count]).into_owned();
                        if now == Mood::Dripping {
                            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
                            let _ = stream.write_all(head);
                            while stream.write_all(b" ").is_ok() {
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            return;
                        }
                        let status = "{\"status\":\"VALID\",\"latestValidHash\":null,\"validationError\":null}";
                        let mut code = "200 OK";
                        let result = if asked.contains("exchangeCapabilities") {
                            let mut more = match *pool.lock().unwrap() {
                                Some(_) => ",\"engine_getBlobsV2\"".to_string(),
                                None => String::new(),
                            };
                            if kept.lock().unwrap().is_some() {
                                more.push_str(",\"engine_getPayloadBodiesByHashV2\"");
                            }
                            if old_kept.lock().unwrap().is_some() {
                                more.push_str(",\"engine_getPayloadBodiesByHashV1\"");
                            }
                            format!("\"result\":[\"engine_newPayloadV4\"{more}]")
                        } else if asked.contains("getClientVersion") {
                            "\"result\":[{\"code\":\"XX\",\"name\":\"made up\",\"version\":\"1\",\"commit\":\"0x01020304\"}]"
                                .to_string()
                        } else if now == Mood::Confused {
                            "\"error\":{\"code\":-32603,\"message\":\"I'm confused\"}".to_string()
                        } else if asked.contains("getPayloadBodiesByHashV") {
                            let is_old = asked.contains("getPayloadBodiesByHashV1");
                            let (kept, count) = match is_old {
                                true => (&old_kept, &old_count),
                                false => (&kept, &body_count),
                            };
                            let kept = kept.lock().unwrap().clone().expect("it has no such method");
                            let hashes = hashes_in(&asked);
                            count.fetch_add(hashes.len(), SeqCst);
                            if let Mood::Few(most) = now
                                && hashes.len() > most
                            {
                                code = "500 Internal Server Error";
                            }
                            let mut items = Vec::new();
                            for hash in hashes {
                                let body = kept.iter().find(|(other, _)| *other == hash);
                                items.push(
                                    body.map_or("null".to_string(), |(_, body)| body.clone()),
                                );
                            }
                            format!("\"result\":[{}]", items.join(","))
                        } else if asked.contains("getBlobsV2") {
                            pool.lock().unwrap().clone().expect("it has no such method")
                        } else if asked.contains("forkchoiceUpdated") {
                            heads.fetch_add(1, SeqCst);
                            *last.lock().unwrap() = asked;
                            format!("\"result\":{{\"payloadStatus\":{status},\"payloadId\":null}}")
                        } else if asked.contains("newPayload") {
                            let start = crate::clock::milliseconds();
                            if let Mood::Slow(wait) | Mood::Refusing(wait) = now {
                                std::thread::sleep(Duration::from_millis(wait));
                            }
                            let end = crate::clock::milliseconds();
                            handed.lock().unwrap().push((start, end));
                            if let Mood::Refusing(_) = now {
                                format!("\"result\":{}", status.replace("VALID", "INVALID"))
                            } else {
                                format!("\"result\":{status}")
                            }
                        } else {
                            format!("\"result\":{status}")
                        };
                        let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,{result}}}");
                        let head =
                            format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\n\r\n", body.len());
                        let _ = stream.write_all(format!("{head}{body}").as_bytes());
                    }
                });
            }
        });
        Client {
            url,
            secret: secret.to_str().unwrap().to_string(),
            mood,
            heads,
            last,
            blobs,
            payloads,
            bodies,
            asked_bodies,
            old_bodies,
            asked_old,
            missed,
        }
    }

    pub(super) fn be(&self, mood: Mood) {
        *self.mood.lock().unwrap() = mood;
    }

    fn connect(&self, wait_ms: u64) -> Engine {
        Engine::connect(&self.url, &self.secret, wait_ms).unwrap()
    }
}

/// The hashes in a call, in their order.
fn hashes_in(asked: &str) -> Vec<[u8; 32]> {
    let body = &asked[asked.find("params").unwrap_or(0)..];
    let mut hashes = Vec::new();
    for part in body.split("\"0x").skip(1) {
        if let Some(digits) = part.get(..64)
            && let Some(bytes) = json::hex(&format!("0x{digits}"))
            && let Ok(hash) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            hashes.push(hash);
        }
    }
    hashes
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.secret);
    }
}

#[test]
fn a_client_that_is_away_is_no_flaw_of_the_payload() {
    let client = Client::new("flaw");
    let s = Spec::minimal(Fork::Electra);
    let request = NewPayloadRequest::zero(&s);
    let mut payloads = Payloads::new(Some(client.connect(300)));
    assert!(payloads.new_payload(&s, &request) == Some(Verdict::Valid));
    assert!(!payloads.lacks_answer && !payloads.is_away());

    // It is still there, so that other payloads can go on.
    client.be(Mood::Confused);
    assert!(payloads.new_payload(&s, &request).is_none());
    assert!(payloads.lacks_answer && !payloads.is_away());
    assert!(payloads.complaint.is_empty());

    client.be(Mood::Gone);
    assert!(payloads.new_payload(&s, &request).is_none());
    assert!(payloads.lacks_answer && payloads.is_away());
    assert!(!payloads.is_back() && payloads.is_away());

    client.be(Mood::Well);
    assert!(payloads.is_back() && !payloads.is_away());
    // It only comes back once.
    assert!(!payloads.is_back());
    assert!(payloads.new_payload(&s, &request) == Some(Verdict::Valid));
    assert!(!payloads.lacks_answer);
}

#[test]
fn a_silent_client_is_not_waited_for_twice() {
    let client = Client::new("silent");
    let mut engine = client.connect(400);
    client.be(Mood::Silent);
    let begin = Instant::now();
    let s = Spec::minimal(Fork::Electra);
    let answer = engine.forkchoice(&s, &[1; 32], &[0; 32], &[0; 32]);
    assert!(matches!(answer, Err(Trouble::Away(_))));
    let time = begin.elapsed();
    assert!(time >= Duration::from_millis(400) && time < Duration::from_millis(780));
}

/// A whole answer in the log would fill it, and a line end in it would look like another entry.
#[test]
fn an_error_page_of_the_client_is_one_short_line() {
    let client = Client::new("page");
    let mut engine = client.connect(1000);
    let hash = [7; 32];
    *client.old_bodies.lock().unwrap() = Some(vec![(hash, "no\n".repeat(5_000))]);
    client.be(Mood::Few(0));
    let s = Spec::minimal(Fork::Electra);
    let Err(Trouble::Away(reason)) = engine.bodies(&s, GET_OLD_BODIES, &[hash]) else {
        panic!("it answered");
    };
    assert!(reason.contains(" answered 500: {"), "{reason}");
    assert!(reason.len() < 300 && !reason.contains('\n'), "{reason}");
}

/// The node does nothing else while it waits for a payload, so an answer that comes a byte at
/// a time mustn't take it past the time at which the proposal gives up.
#[test]
fn a_client_that_drags_out_its_answers_holds_up_a_proposal_only_until_it_gives_up() {
    let client = Client::new("dripping");
    let mut engine = client.connect(8000);
    client.be(Mood::Dripping);
    let s = Spec::minimal(Fork::Electra);
    let attributes = PayloadAttributes {
        timestamp: 1,
        prev_randao: [2; 32],
        suggested_fee_recipient: [3; 20],
        withdrawals: Vec::new(),
        parent_beacon_block_root: [4; 32],
        slot_number: 1,
        target_gas_limit: 36_000_000,
    };
    let heads = [[1; 32], [0; 32], [0; 32]];
    for is_order in [true, false] {
        let begin = Instant::now();
        let until = milliseconds() + 400;
        let trouble = if is_order {
            engine.order_payload(&s, &heads, &attributes, until).err()
        } else {
            engine.fetch_payload(&s, &[5; 8], until).err()
        };
        assert!(matches!(trouble, Some(Trouble::Away(_))));
        let time = begin.elapsed();
        assert!(time >= Duration::from_millis(390) && time < Duration::from_millis(780));
    }
    // A client that is only asked too late isn't away.
    let late = engine.fetch_payload(&s, &[5; 8], milliseconds());
    assert!(matches!(late, Err(Trouble::Call(_))));
}

#[test]
fn a_watcher_finds_the_client_and_stops_with_the_node() {
    let client = Client::new("watcher");
    let engine = client.connect(300);
    let (lost, found) = (Queue::new(), Queue::new());
    let watcher = Watcher::new(engine.twin(), lost.other_end(), found.other_end());
    let thread = std::thread::spawn(move || watcher.run());
    std::thread::sleep(Duration::from_millis(400));
    // Nobody has asked yet.
    assert!(found.take().is_empty());
    client.be(Mood::Gone);
    lost.put(());
    std::thread::sleep(Duration::from_millis(900));
    assert!(found.take().is_empty());
    client.be(Mood::Well);
    let begin = Instant::now();
    let mut versions = found.take();
    while versions.is_empty() {
        assert!(begin.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
        versions = found.take();
    }
    assert_eq!(versions[0].as_ref().unwrap().name, "made up");
    drop((lost, found));
    thread.join().unwrap();
}

#[test]
fn the_head_is_told_again_when_the_client_is_back() {
    let client = Client::new("head");
    with_engine("head", Some((&client.url, &client.secret)), |node| {
        assert_eq!(node.payloads.client.as_ref().unwrap().code, "XX");
        node.store.entries[0].block_hash = [5; 32];
        node.settle().unwrap();
        let first = client.heads.load(SeqCst);
        assert_eq!(first, 1);
        client.be(Mood::Gone);
        node.told = None;
        // The node goes on, and says the truth about it.
        node.settle().unwrap();
        assert!(node.is_engine_away());
        node.settle().unwrap();
        assert!(!node.finds_engine());
        client.be(Mood::Well);
        assert!(node.finds_engine());
        node.settle().unwrap();
        assert!(!node.is_engine_away());
        assert_eq!(client.heads.load(SeqCst), first + 1);
    });
}

#[test]
fn the_client_hears_which_columns_are_kept_from_gloas_on() {
    let client = Client::new("columns");
    let mut engine = client.connect(1000);
    engine.custody = Some(engine::custody_columns(&[0, 9, 127]));
    let last = || client.last.lock().unwrap().clone();
    let s = Spec::minimal(Fork::Gloas);
    assert!(engine.forkchoice(&s, &[1; 32], &[0; 32], &[0; 32]).is_ok());
    assert!(last().contains("engine_forkchoiceUpdatedV4"));
    assert!(last().contains(",null,\"0x01020000000000000000000000000080\"]"));
    // Before, the call has no such parameter.
    let s = Spec::minimal(Fork::Fulu);
    assert!(engine.forkchoice(&s, &[1; 32], &[0; 32], &[0; 32]).is_ok());
    assert!(last().contains("engine_forkchoiceUpdatedV3") && !last().contains("0x0102"));
    // A node that keeps no columns says nothing about them.
    engine.custody = None;
    let s = Spec::minimal(Fork::Gloas);
    assert!(engine.forkchoice(&s, &[1; 32], &[0; 32], &[0; 32]).is_ok());
    assert!(last().ends_with("null]}"));
}
