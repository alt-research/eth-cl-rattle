// The thread that talks with the API's clients, beside a thread that plays the chain's and has
// its rounds only when the test says so.

use super::answers::{answer, connect, is_silent};
use super::explorer::{Rest, extend, genesis, spec, with_client};
use super::free_port;
use crate::api::Api;
use crate::beside::{Answerers, Beside};
use crate::clock::milliseconds;
use crate::node::Node;
use crate::queue::Bell;
use crate::reception::{Front, Reception};
use crate::server::Server;
use crate::telling::Teller;
use beacon_api::{Event, Identity, MetaData, Parsed, Peer, Topic, Topics, parse_request, respond};
use json::{Json, to_hex};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;
use types::{Checkpoint, Fork};

/// What needs only the board.
const SIMPLE: [&str; 13] = [
    "/eth/v1/node/version",
    "/eth/v2/node/version",
    "/eth/v1/node/syncing",
    "/eth/v1/node/health",
    "/eth/v1/node/identity",
    "/eth/v1/node/peers",
    "/eth/v1/node/peers/somebody",
    "/eth/v1/node/peer_count",
    "/eth/v1/config/spec",
    "/eth/v1/config/fork_schedule",
    "/eth/v1/beacon/genesis",
    "/eth/v1/beacon/headers/head",
    "/eth/v1/beacon/blocks/head/root",
];
const FORK: &str = "/eth/v1/beacon/states/head/fork";
const VALIDATORS: &str = "/eth/v1/beacon/states/head/validators";
const OK: &str = "HTTP/1.1 200 OK";

fn request(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")
}

fn asked(port: u16, path: &str) -> TcpStream {
    let mut stream = connect(port);
    stream.write_all(request(path).as_bytes()).unwrap();
    stream
}

fn somebody(peer_id: &str) -> Peer {
    Peer {
        peer_id: peer_id.to_string(),
        enr: None,
        address: "/ip4/1.2.3.4/tcp/9000".to_string(),
        is_inbound: false,
    }
}

/// What the chain's thread has.
struct Play<'p, 'a> {
    node: &'p mut Node<'a>,
    rest: Rest,
    front: Front,
    port: u16,
    metrics: u16,
}

impl Play<'_, '_> {
    /// Does something with what the API sees.
    fn with<T>(
        &mut self,
        beside: Option<&mut Beside>,
        act: impl FnOnce(&mut Front, &mut Api) -> T,
    ) -> T {
        let identity = Arc::clone(self.front.identity());
        let peers = Arc::clone(self.front.peers());
        let mut api = self.rest.api(self.node);
        api.identity = identity.as_ref();
        api.peers = peers.as_slice();
        api.beside = beside;
        act(&mut self.front, &mut api)
    }

    fn write(&mut self) {
        self.with(None, |front, api| front.write(api));
    }

    fn serve(&mut self) {
        self.with(None, |front, api| {
            front.serve(api, &|api: &Api| format!("slot {}\n", api.final_slot()));
        });
    }

    /// Serves until a client has its answer.
    fn serve_until(&mut self, stream: &mut TcpStream) -> (String, Vec<u8>) {
        for _ in 0..100 {
            self.serve();
            std::thread::sleep(Duration::from_millis(5));
        }
        answer(stream)
    }
}

fn beside(name: &str, set: impl FnOnce(&mut Reception), play: impl FnOnce(&mut Play)) {
    let s = spec(Fork::Altair);
    with_client(name, &s, &genesis(&s, 34), None, |node| {
        let bell = Bell::new();
        let (port, metrics) = (free_port(), free_port());
        let server = Server::new("127.0.0.1", Some(port), Some(metrics), None, &bell).unwrap();
        let identity = Identity {
            peer_id: "me".to_string(),
            enr: String::new(),
            p2p_addresses: Vec::new(),
            discovery_addresses: Vec::new(),
            metadata: MetaData {
                sequence_number: 0,
                attestation_subnets: [0; 8],
                sync_subnets: 0,
                custody_group_count: 4,
            },
        };
        let (mut reception, mut front) = Reception::new(server, &bell, &s, Json::Null, identity);
        set(&mut reception);
        assert!(!front.has_begun());
        front.change(|identity| identity.enr = "enr:-made-up".to_string());
        assert!(front.has_begun());
        std::thread::scope(|scope| {
            scope.spawn(move || reception.run());
            // Its end lets the other thread end, also if the test fails.
            let mut all = Play {
                node,
                rest: Rest::new(),
                front,
                port,
                metrics,
            };
            play(&mut all);
        });
    });
}

#[test]
fn simple_questions_need_no_round_of_the_chain() {
    beside(
        "simple",
        |_| {},
        |play| {
            let mut early = asked(play.port, SIMPLE[0]);
            assert!(is_silent(&mut early));
            for (number, peer_id) in [(7, "nobody"), (9, "somebody"), (8, "another")] {
                play.front.meet(number, somebody(peer_id));
            }
            play.front.meet(6, somebody("nobody"));
            for number in [7, 5, 6] {
                play.front.part(number);
            }
            assert_eq!(play.front.peers().len(), 2);
            // The fixture starts 34 slots behind. Bring it to the head
            // before expecting a healthy response from the board.
            let slot = play.node.store.current_slot();
            extend(play.node, slot);
            play.write();
            assert_eq!(answer(&mut early).0, OK);
            for path in SIMPLE {
                let (status, body) = answer(&mut asked(play.port, path));
                assert_eq!(status, OK, "{path}");
                // It is what the chain's thread would say.
                let Parsed::Done { request, .. } = parse_request(request(path).as_bytes()) else {
                    panic!("{path}");
                };
                let own = play.with(None, |_, api| respond(api, &request));
                assert_eq!(body, own.body, "{path}");
            }
            let (_, body) = answer(&mut asked(play.port, "/eth/v1/node/peers"));
            let text = String::from_utf8(body).unwrap();
            assert!(
                text.contains("somebody") && text.contains("another") && !text.contains("nobody")
            );
            // What can't be the id of a peer is wrong, and not just unknown.
            let id = "16Uiu2HAmBwbPCq6rjTCQeVicWWjWmmJcU2vHRCXFa6PpbHx6UBx8";
            let short = &id[..id.len() - 1];
            for (id, wanted) in [(id, "404"), (short, "400"), ("localhost", "400")] {
                let path = format!("/eth/v1/node/peers/{id}");
                let (status, _) = answer(&mut asked(play.port, &path));
                assert!(status.contains(wanted), "{id}: {status}");
            }
            // The others wait for it, also those about another block than the head.
            for path in [
                "/eth/v1/beacon/headers",
                "/eth/v1/beacon/headers/genesis",
                "/eth/v1/beacon/blocks/genesis/root",
            ] {
                let mut stream = asked(play.port, path);
                assert!(is_silent(&mut stream), "{path}");
                assert_eq!(play.serve_until(&mut stream).0, OK, "{path}");
            }
            let mut fork = asked(play.port, FORK);
            assert!(is_silent(&mut fork));
            let (status, body) = play.serve_until(&mut fork);
            assert_eq!(status, OK);
            assert!(String::from_utf8(body).unwrap().contains("current_version"));
            // One connection can have both kinds.
            let both = [FORK, SIMPLE[0], FORK].map(request).concat();
            fork.write_all(both.as_bytes()).unwrap();
            assert!(is_silent(&mut fork));
            for _ in 0..3 {
                assert_eq!(play.serve_until(&mut fork).0, OK);
            }
        },
    );
}

/// A node whose chain stands still doesn't say that all is well.
#[test]
fn an_old_board_counts_for_nothing() {
    beside(
        "old",
        |reception| reception.fresh_ms = 1000,
        |play| {
            play.front.meet(1, somebody("somebody"));
            play.write();
            // The board is fresh, but the head is still at genesis.
            assert_eq!(
                answer(&mut asked(play.port, SIMPLE[3])).0,
                "HTTP/1.1 206 Partial Content"
            );
            let slot = play.node.store.current_slot();
            extend(play.node, slot);
            std::thread::sleep(Duration::from_millis(1200));
            // Once the board expires, health must come from the caught-up chain.
            for path in SIMPLE {
                let mut stream = asked(play.port, path);
                assert!(is_silent(&mut stream), "{path}");
                assert_eq!(play.serve_until(&mut stream).0, OK);
            }
            play.write();
            assert_eq!(answer(&mut asked(play.port, SIMPLE[3])).0, OK);
        },
    );
}

/// Whatever is kept of a head goes once there is another.
#[test]
fn a_new_head_has_its_own_header() {
    beside(
        "heads",
        |_| {},
        |play| {
            play.write();
            for slot in [1, 2, 4] {
                let root = to_hex(&extend(play.node, slot));
                play.write();
                let mut is_new = false;
                for _ in 0..50 {
                    let (status, body) =
                        answer(&mut asked(play.port, "/eth/v1/beacon/headers/head"));
                    assert_eq!(status, OK);
                    let body = json::parse(&body).unwrap();
                    let data = body.get("data").unwrap();
                    let message = data.get("header").unwrap().get("message").unwrap();
                    is_new = data.get("root").unwrap().text() == Some(root.as_str());
                    if is_new {
                        let slot = slot.to_string();
                        assert_eq!(message.get("slot").unwrap().text(), Some(slot.as_str()));
                        break;
                    }
                    // A round that had begun before may still say what was.
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(is_new, "{slot}");
            }
        },
    );
}

#[test]
fn a_round_that_has_taken_long_enough_leaves_requests_for_the_next() {
    beside(
        "rounds",
        |_| {},
        |play| {
            play.write();
            play.front.round_ms = 0;
            let mut streams: Vec<TcpStream> = (0..3).map(|_| asked(play.port, FORK)).collect();
            std::thread::sleep(Duration::from_millis(500));
            for left in [2, 1, 0] {
                play.serve();
                assert_eq!(play.front.is_behind(), left > 0);
                let mut answered = Vec::new();
                for (place, stream) in streams.iter_mut().enumerate() {
                    if !is_silent(stream) {
                        answered.push(place);
                    }
                }
                assert_eq!(answered.len(), 1, "{left}");
                streams.remove(answered[0]);
            }
            play.serve();
            assert!(!play.front.is_behind());
        },
    );
}

/// Questions about states go on to the threads beside the chain, and those whose clients have
/// hung up are forgotten.
#[test]
fn long_answers_wait_only_for_clients_that_are_there() {
    let s = spec(Fork::Altair);
    beside(
        "gone",
        |_| {},
        |play| {
            play.write();
            let (answerers, mut others) = Answerers::new(&s);
            let mut streams: Vec<TcpStream> =
                (0..3).map(|_| asked(play.port, VALIDATORS)).collect();
            let mut rounds = |play: &mut Play, count: usize| {
                for _ in 0..count {
                    others.run();
                    play.with(Some(&mut others), |front, api| {
                        front.serve(api, &|_: &Api| String::new());
                    });
                    std::thread::sleep(Duration::from_millis(5));
                }
            };
            rounds(play, 60);
            // The thread has one of them already, which may be this one.
            drop(streams.remove(1));
            drop(streams.remove(1));
            rounds(play, 60);
            // Others are served meanwhile.
            let mut fork = asked(play.port, FORK);
            rounds(play, 60);
            assert_eq!(answer(&mut fork).0, OK);
            assert_eq!(answer(&mut asked(play.port, SIMPLE[2])).0, OK);
            let mut made = 0;
            for _ in 0..10 {
                made += answerers.work();
                rounds(play, 5);
            }
            assert!(made == 1 || made == 2, "{made}");
            let (status, body) = answer(&mut streams[0]);
            assert_eq!(status, OK);
            assert!(body.len() > 10_000);
        },
    );
}

/// An event that can be told from others by its number.
fn event(epoch: u64) -> Event {
    let checkpoint = Checkpoint {
        epoch,
        root: [7; 32],
    };
    Event::finalized_checkpoint(&checkpoint, &[8; 32], false)
}

/// Reads events until some text comes, or the stream ends. Gives all that came.
fn hear(stream: &mut TcpStream, heard: &mut String, until: &str) -> bool {
    let mut buffer = [0; 4096];
    while !heard.contains(until) {
        let count = stream.read(&mut buffer).unwrap();
        if count == 0 {
            return false;
        }
        heard.push_str(std::str::from_utf8(&buffer[..count]).unwrap());
    }
    true
}

#[test]
fn events_go_to_those_who_want_them() {
    beside(
        "events",
        |_| {},
        |play| {
            play.write();
            let teller = Arc::clone(play.front.teller());
            let final_one = Topic::FinalizedCheckpoint;
            // Nobody would hear this one, so it isn't even made.
            teller.tell(final_one, || panic!("nobody wants it"));
            let mut stream = asked(play.port, "/eth/v1/events?topics=finalized_checkpoint,head");
            let mut heard = String::new();
            assert!(hear(&mut stream, &mut heard, "text/event-stream"));
            // Whoever is told that they get events gets all from then on, but only what they
            // want is made.
            assert!(teller.is_wanted(final_one) && teller.is_wanted(Topic::Head));
            teller.tell(Topic::SingleAttestation, || panic!("nobody wants votes"));
            teller.tell(final_one, || event(222));
            teller.tell(final_one, || event(333));
            assert!(hear(&mut stream, &mut heard, "333"));
            assert!(heard.contains("222"), "{heard}");
            // A second client has other wishes.
            let mut other = asked(play.port, "/eth/v1/events?topics=block");
            let mut others = String::new();
            assert!(hear(&mut other, &mut others, "text/event-stream"));
            teller.block(444, &[4; 32], None, false);
            teller.tell(final_one, || event(555));
            assert!(hear(&mut other, &mut others, "444"));
            assert!(hear(&mut stream, &mut heard, "555"));
            assert!(!others.contains("555") && !heard.contains("444"));
            drop(stream);
            // With a stream open, the others have their answers as before.
            assert_eq!(answer(&mut asked(play.port, SIMPLE[0])).0, OK);
            // Once a client has hung up, nothing is made for it. The server sees that when it
            // reads from it or writes to it.
            let end = milliseconds() + 5000;
            while teller.is_wanted(final_one) && milliseconds() < end {
                teller.tell(final_one, || event(666));
                std::thread::sleep(Duration::from_millis(5));
            }
            teller.tell(final_one, || panic!("it has hung up"));
            assert!(teller.is_wanted(Topic::Block));
        },
    );
}

/// If the thread that passes events on can't keep up, they don't fill the memory. Clients that
/// lack some then see their streams end, and others go on.
#[test]
fn events_that_wait_have_a_limit() {
    let mut topics = Topics::default();
    topics.add(Topic::FinalizedCheckpoint);
    topics.add(Topic::Block);
    let (mut teller, audience) = Teller::new(&Bell::new());
    let one = event(100).as_bytes().len();
    teller.most_unheard = 3 * one;
    audience.want(topics);
    for epoch in 100..103 {
        teller.tell(Topic::FinalizedCheckpoint, || event(epoch));
    }
    teller.tell(Topic::FinalizedCheckpoint, || event(103));
    // No more are made until the other side knows.
    teller.tell(Topic::FinalizedCheckpoint, || panic!("there is no room"));
    let (events, lost) = audience.take();
    assert_eq!(events, [event(100), event(101), event(102)]);
    assert!(lost.has(Topic::FinalizedCheckpoint) && !lost.has(Topic::Block));
    // There is room again.
    teller.tell(Topic::FinalizedCheckpoint, || event(104));
    let (events, lost) = audience.take();
    assert_eq!((events, lost), (vec![event(104)], Topics::default()));

    beside(
        "limit",
        |_| {},
        |play| {
            play.write();
            let teller = Arc::clone(play.front.teller());
            let mut stream = asked(play.port, "/eth/v1/events?topics=finalized_checkpoint,head");
            let mut other = asked(play.port, "/eth/v1/events?topics=block");
            let (mut heard, mut others) = (String::new(), String::new());
            assert!(hear(&mut stream, &mut heard, "text/event-stream"));
            assert!(hear(&mut other, &mut others, "text/event-stream"));
            // One that no queue has room for.
            let huge = Event::new(Topic::FinalizedCheckpoint, &vec![b' '; 17 << 20]);
            teller.tell(Topic::FinalizedCheckpoint, || event(222));
            teller.tell(Topic::FinalizedCheckpoint, || huge);
            assert!(!hear(&mut stream, &mut heard, "never"));
            assert!(heard.contains("222"), "{heard}");
            teller.block(444, &[4; 32], None, false);
            assert!(hear(&mut other, &mut others, "444"));
        },
    );
}

#[test]
fn metrics_are_made_when_they_are_asked_for() {
    beside(
        "metrics",
        |_| {},
        |play| {
            play.write();
            for text in ["first", "second"] {
                let mut stream = connect(play.metrics);
                stream.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
                assert!(is_silent(&mut stream));
                for _ in 0..20 {
                    play.with(None, |front, api| {
                        front.serve(api, &|_: &Api| text.to_string());
                    });
                    std::thread::sleep(Duration::from_millis(5));
                }
                let mut all = String::new();
                stream.read_to_string(&mut all).unwrap();
                assert!(all.starts_with(OK) && all.ends_with(text), "{all}");
            }
            let mut stream = connect(play.metrics);
            stream.write_all(b"GET /other HTTP/1.1\r\n\r\n").unwrap();
            let mut all = String::new();
            stream.read_to_string(&mut all).unwrap();
            assert!(all.starts_with("HTTP/1.1 404"), "{all}");
        },
    );
}
