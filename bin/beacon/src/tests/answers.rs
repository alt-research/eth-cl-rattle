// When the answers of the Beacon API go out, if the server's thread sleeps until its bell rings,
// as the chain's thread does. Whatever needs another round without a ring comes too late here.

use super::explorer::{Rest, genesis, spec, with_client};
use super::free_port;
use crate::beside::Answerers;
use crate::commands::{hosts, options};
use crate::queue::{Bell, Queue};
use crate::server::Server;
use beacon_api::Event;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use types::{Checkpoint, Fork};

/// How long the server's thread sleeps if nothing rings, in milliseconds.
const SLEEP: u64 = 20_000;
/// How long a client waits for each piece of its answer, in seconds.
const PATIENCE: u64 = 5;

const VERSION: &str = "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n";
const LAST: &str = "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
const EVENTS: &str = "GET /eth/v1/events?topics=head,finalized_checkpoint HTTP/1.1\r\n\
                      Host: x\r\n\r\n";
const STATE: &str = "GET /eth/v2/debug/beacon/states/head HTTP/1.1\r\nHost: x\r\n\
                     Accept: application/octet-stream\r\n\r\n";

pub fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let patience = Some(Duration::from_secs(PATIENCE));
    stream.set_read_timeout(patience).unwrap();
    stream
}

/// Reads one answer whose length its head says, and gives its status and body.
pub fn answer(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap();
    let mut body = vec![0; length.parse().unwrap()];
    stream.read_exact(&mut body).unwrap();
    (head.lines().next().unwrap().to_string(), body)
}

/// Runs a client beside a server for `most_clients` at once, whose thread sleeps.
fn beside(name: &str, most_clients: usize, client: impl FnOnce(u16) + Send + 'static) {
    beside_with(
        name,
        2000,
        |server| server.most_clients = most_clients,
        client,
    );
}

/// The same with so many more validators, and a server that `set` sets up.
fn beside_with(
    name: &str,
    more: u32,
    set: impl FnOnce(&mut Server),
    client: impl FnOnce(u16) + Send + 'static,
) {
    let s = spec(Fork::Altair);
    // Enough validators that the state is larger than what goes with a head.
    let mut state = genesis(&s, 34);
    let first = state.validators.get(0).unwrap().clone();
    for index in 0..more {
        let mut validator = first.clone();
        validator.pubkey[..4].copy_from_slice(&index.to_be_bytes());
        validator.pubkey[4] = 0xee;
        state.validators.push(validator);
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    with_client(name, &s, &state, None, |node| {
        let mut rest = Rest::new();
        let bell = Bell::new();
        let port = free_port();
        let mut server = Server::new("127.0.0.1", Some(port), None, None, &bell).unwrap();
        set(&mut server);
        let done = Queue::new();
        done.ring(&bell);
        let done_there = done.other_end();
        let thread = std::thread::spawn(move || {
            client(port);
            done_there.put(());
        });
        let (answerers, mut others) = Answerers::new(&s);
        others.ring(&bell);
        std::thread::scope(|scope| {
            scope.spawn(move || answerers.run());
            while done.take_one().is_none() && !done.is_alone() {
                others.run();
                let mut api = rest.api(node);
                api.beside = Some(&mut others);
                server.round(&mut api, &|_| Some(String::new()), 0);
                if !server.has_more() {
                    bell.listen(SLEEP);
                }
            }
            drop(others);
        });
        thread.join().unwrap();
    });
}

#[test]
fn small_and_large_answers_need_no_other_ring() {
    beside("answers", 8, |port| {
        let mut stream = connect(port);
        for _ in 0..3 {
            stream.write_all(VERSION.as_bytes()).unwrap();
            assert_eq!(answer(&mut stream).0, "HTTP/1.1 200 OK");
            stream.write_all(STATE.as_bytes()).unwrap();
            let (status, body) = answer(&mut stream);
            assert_eq!(status, "HTTP/1.1 200 OK");
            assert!(body.len() > 1 << 16, "{}", body.len());
        }
        stream.write_all(LAST.as_bytes()).unwrap();
        assert!(!answer(&mut stream).1.is_empty());
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    });
}

#[test]
fn requests_that_come_together_are_all_answered() {
    beside("together", 8, |port| {
        let mut stream = connect(port);
        stream.write_all(VERSION.repeat(50).as_bytes()).unwrap();
        for _ in 0..50 {
            assert_eq!(answer(&mut stream).0, "HTTP/1.1 200 OK");
        }
    });
}

#[test]
fn clients_are_let_in_once_there_is_room() {
    beside("clients", 1, |port| {
        // Each gets in only once the one before is gone, and then nobody rings for it.
        let mut streams: Vec<TcpStream> = (0..5).map(|_| connect(port)).collect();
        for stream in &mut streams {
            stream.write_all(LAST.as_bytes()).unwrap();
        }
        for mut stream in streams {
            assert_eq!(answer(&mut stream).0, "HTTP/1.1 200 OK");
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        }
    });
}

/// Clients that say nothing, or only the start of a request, keep their places until others
/// want them.
#[test]
fn silent_clients_make_room_for_others() {
    let s = spec(Fork::Altair);
    with_client("silent", &s, &genesis(&s, 34), None, |node| {
        let mut rest = Rest::new();
        let port = free_port();
        let mut server = Server::new("127.0.0.1", Some(port), None, None, &Bell::new()).unwrap();
        // The stream of events doesn't count.
        server.most_clients = 2;
        let mut rounds = |now: u64| {
            for _ in 0..60 {
                server.round(&mut rest.api(node), &|_| Some(String::new()), now);
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        let ask = || {
            let mut stream = connect(port);
            stream.write_all(LAST.as_bytes()).unwrap();
            stream
        };
        let mut events = connect(port);
        events.write_all(EVENTS.as_bytes()).unwrap();
        rounds(0);
        let mut half = connect(port);
        half.write_all(b"GET /eth/v1/node").unwrap();
        rounds(1);
        let mut silent = connect(port);
        rounds(2);
        // While nobody else comes, they stay.
        rounds(10);
        assert!(is_silent(&mut half) && is_silent(&mut silent));
        // The one that said something last goes last, and the stream of events stays.
        let mut other = ask();
        rounds(10);
        assert_eq!(answer(&mut other).0, "HTTP/1.1 200 OK");
        drop(other);
        assert_eq!(half.read(&mut [0]).unwrap_or(0), 0);
        assert!(is_silent(&mut silent));
        // One that came just now has its time.
        let mut new = connect(port);
        rounds(11);
        let mut other = ask();
        rounds(11);
        assert_eq!(answer(&mut other).0, "HTTP/1.1 200 OK");
        drop(other);
        assert_eq!(silent.read(&mut [0]).unwrap_or(0), 0);
        let mut last = connect(port);
        rounds(11);
        let mut other = ask();
        rounds(12);
        assert!(is_silent(&mut other) && is_silent(&mut last));
        rounds(13);
        assert_eq!(answer(&mut other).0, "HTTP/1.1 200 OK");
        assert_eq!(new.read(&mut [0]).unwrap_or(0), 0);
        let mut head = [0; 12];
        events.read_exact(&mut head).unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
    });
}

/// Clients that get events don't take the places of the others, and have a limit of their own.
#[test]
fn streams_of_events_leave_room_for_others() {
    let set = |server: &mut Server| {
        server.most_clients = 1;
        server.most_listeners = 3;
    };
    beside_with("streams", 0, set, |port| {
        let listen = || {
            let mut stream = connect(port);
            stream.write_all(EVENTS.as_bytes()).unwrap();
            stream
        };
        let begins = |stream: &mut TcpStream| {
            let mut head = [0; 12];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(&head, b"HTTP/1.1 200");
        };
        let mut streams: Vec<TcpStream> = (0..3).map(|_| listen()).collect();
        for stream in &mut streams {
            begins(stream);
        }
        assert_eq!(answer(&mut listen()).0, "HTTP/1.1 503 Service Unavailable");
        let mut other = connect(port);
        other.write_all(LAST.as_bytes()).unwrap();
        assert_eq!(answer(&mut other).0, "HTTP/1.1 200 OK");
        drop(other);
        // Once one has gone, another may come.
        drop(streams.pop());
        std::thread::sleep(Duration::from_millis(300));
        begins(&mut listen());
    });
}

/// A stream gets a comment once nothing was sent for 15 seconds, also after an event.
#[test]
fn a_stream_of_events_is_kept_alive() {
    let s = spec(Fork::Altair);
    with_client("alive", &s, &genesis(&s, 34), None, |node| {
        let mut rest = Rest::new();
        let port = free_port();
        let mut server = Server::new("127.0.0.1", Some(port), None, None, &Bell::new()).unwrap();
        let mut rounds = |server: &mut Server, now: u64| {
            for _ in 0..60 {
                server.round(&mut rest.api(node), &|_| Some(String::new()), now);
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        let hear = |stream: &mut TcpStream, until: &str| {
            let mut heard = Vec::new();
            let mut byte = [0];
            while !heard.ends_with(until.as_bytes()) {
                stream.read_exact(&mut byte).unwrap();
                heard.push(byte[0]);
            }
            String::from_utf8(heard).unwrap()
        };
        let mut stream = connect(port);
        stream.write_all(EVENTS.as_bytes()).unwrap();
        rounds(&mut server, 100);
        hear(&mut stream, ":\n\n");
        rounds(&mut server, 105);
        let checkpoint = Checkpoint {
            epoch: 3,
            root: [7; 32],
        };
        server.publish(&Event::finalized_checkpoint(&checkpoint, &[8; 32], false));
        server.send_events();
        assert!(hear(&mut stream, "\n\n").contains("finalized_checkpoint"));
        rounds(&mut server, 119);
        assert!(is_silent(&mut stream));
        rounds(&mut server, 120);
        assert_eq!(hear(&mut stream, "\n\n"), ":\n\n");
    });
}

/// Whether nothing comes for a while.
pub fn is_silent(stream: &mut TcpStream) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let silent = stream.read(&mut [0]).is_err();
    let patience = Some(Duration::from_secs(PATIENCE));
    stream.set_read_timeout(patience).unwrap();
    silent
}

#[test]
fn a_round_that_has_taken_long_enough_leaves_the_others_for_the_next() {
    let s = spec(Fork::Altair);
    let state = genesis(&s, 2);
    with_client("budget", &s, &state, None, |node| {
        let mut rest = Rest::new();
        let bell = Bell::new();
        let port = free_port();
        let mut server = Server::new("127.0.0.1", Some(port), None, None, &bell).unwrap();
        // Each answer takes all of a round's time, as a state can.
        server.round_ms = 0;
        let mut round = |server: &mut Server| {
            server.round(&mut rest.api(node), &|_| Some(String::new()), 0);
        };
        let mut first = connect(port);
        let mut second = connect(port);
        // One comes in in each round.
        for _ in 0..20 {
            round(&mut server);
            std::thread::sleep(Duration::from_millis(10));
        }
        first.write_all(VERSION.repeat(3).as_bytes()).unwrap();
        second.write_all(VERSION.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        round(&mut server);
        assert_eq!(answer(&mut first).0, "HTTP/1.1 200 OK");
        assert!(is_silent(&mut second));
        assert!(is_silent(&mut first));
        // The one that had to wait comes first now.
        round(&mut server);
        assert_eq!(answer(&mut second).0, "HTTP/1.1 200 OK");
        assert!(is_silent(&mut first));
        round(&mut server);
        round(&mut server);
        for _ in 0..2 {
            assert_eq!(answer(&mut first).0, "HTTP/1.1 200 OK");
        }
    });
}

const VALIDATORS: &str = "GET /eth/v1/beacon/states/head/validators HTTP/1.1\r\nHost: x\r\n\r\n";

#[test]
fn large_answers_wait_while_others_are_sent() {
    let set = |server: &mut Server| {
        server.most_unsent = 1;
        server.large = 1 << 16;
    };
    beside_with("unsent", 40_000, set, |port| {
        // Some megabytes, which a client that reads slowly keeps.
        let mut first = connect(port);
        first.write_all(VALIDATORS.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(1000));
        let mut second = connect(port);
        second.write_all(VALIDATORS.as_bytes()).unwrap();
        assert_eq!(answer(&mut second).0, "HTTP/1.1 503 Service Unavailable");
        second.write_all(VERSION.as_bytes()).unwrap();
        assert_eq!(answer(&mut second).0, "HTTP/1.1 200 OK");
        let (status, body) = answer(&mut first);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(body.len() > 4 << 20, "{}", body.len());
        // Now there is room again.
        second.write_all(VALIDATORS.as_bytes()).unwrap();
        assert_eq!(answer(&mut second).0, "HTTP/1.1 200 OK");
    });
}

/// The chain's thread answers others while another thread is at a long answer, and doesn't make
/// it for a client that has hung up.
#[test]
fn others_are_answered_while_a_long_answer_is_made() {
    let s = spec(Fork::Altair);
    with_client("meanwhile", &s, &genesis(&s, 2), None, |node| {
        let mut rest = Rest::new();
        let bell = Bell::new();
        let port = free_port();
        let mut server = Server::new("127.0.0.1", Some(port), None, None, &bell).unwrap();
        let (answerers, mut others) = Answerers::new(&s);
        let go = Queue::new();
        let go_there = go.other_end();
        let thread = std::thread::spawn(move || {
            let mut asked: Vec<TcpStream> = (0..3).map(|_| connect(port)).collect();
            for stream in &mut asked {
                stream.write_all(VALIDATORS.as_bytes()).unwrap();
                assert!(is_silent(stream));
            }
            let mut other = connect(port);
            other.write_all(LAST.as_bytes()).unwrap();
            assert_eq!(answer(&mut other).0, "HTTP/1.1 200 OK");
            // The thread has the first question already, but not the second.
            drop(asked.remove(1));
            std::thread::sleep(Duration::from_millis(300));
            go_there.put(());
            for stream in &mut asked {
                assert_eq!(answer(stream).0, "HTTP/1.1 200 OK");
            }
        });
        let mut may_work = false;
        let mut count = 0;
        while !thread.is_finished() {
            others.run();
            let mut api = rest.api(node);
            api.beside = Some(&mut others);
            server.round(&mut api, &|_| Some(String::new()), 0);
            may_work |= go.take_one().is_some();
            if may_work {
                count += answerers.work();
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        thread.join().unwrap();
        assert_eq!(count, 2);
    });
}

#[test]
fn hosts_as_the_options_say() {
    let limits = |words: &str, has_tls: bool| {
        // An underscore is a space inside of a word.
        let words = format!("node --api-port 5052 {words}");
        let words = words.split_whitespace();
        let words = words.map(|word| word.replace('_', " ")).collect();
        hosts(&options(words).unwrap(), has_tls)
    };
    let names = |names: &[&str]| Some(names.iter().map(|name| name.to_string()).collect());
    assert_eq!(limits("", false), names(&[]));
    assert_eq!(limits("--http-address 127.0.0.2", false), names(&[]));
    assert_eq!(limits("", true), None);
    assert_eq!(limits("--http-address 0.0.0.0", false), None);
    let list = "--http-host-allowlist a.example,_b";
    assert_eq!(limits(list, false), names(&["a.example", "b"]));
    assert_eq!(limits(list, true), names(&["a.example", "b"]));
    let elsewhere = "--http-address 10.0.0.1 --http-host-allowlist=*";
    assert_eq!(limits(elsewhere, false), names(&["*"]));
}

#[test]
fn a_server_refuses_other_hosts() {
    let set = |server: &mut Server| server.hosts = Some(vec!["beacon".to_string()]);
    beside_with("hosts", 0, set, |port| {
        for (host, status) in [
            ("beacon", "HTTP/1.1 200 OK"),
            ("example.com", "HTTP/1.1 403 Forbidden"),
        ] {
            let mut stream = connect(port);
            let request = VERSION.replace("Host: x", &format!("Host: {host}"));
            stream.write_all(request.as_bytes()).unwrap();
            assert_eq!(answer(&mut stream).0, status);
        }
    });
}
