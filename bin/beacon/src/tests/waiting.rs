// What waits for other nodes, and what waits of theirs: answers that they don't take, long
// messages without an end, and connections on which nobody says who they are. Each has a limit,
// and none of them keeps other nodes out.

use super::free_port;
use super::network::{Ends, clock, dialing_node, genesis_status, metadata, node, record_of};
use crate::clock::{microseconds, milliseconds, pause};
use crate::network::rules::pack;
use crate::network::{Event, Order, Random, run, udp};
use crate::threads::both;
use gossip::Topic;
use link::{LONGEST_RPC, Link};
use noise::Entropy;
use p2p_address::SecretKey;
use p2p_connection::Event as Happened;
use p2p_quic::Connection;
use p2p_wire::put_framed;
use reqresp::{
    BlocksByHead, BlocksByRange, ColumnsByRange, Request, SlotRange, StatusV2, write_request,
};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;
use types::{Seq, Spec};

const MIB: usize = 1 << 20;

/// The windows that nodes like this one give.
const WINDOW: u32 = 1 << 20;

pub(super) fn rules() -> Spec {
    clock().rules(milliseconds())
}

/// What a node says that has the genesis block and nothing else.
fn status() -> StatusV2 {
    let clock = clock();
    StatusV2 {
        fork_digest: clock.digest(clock.epoch(milliseconds())),
        finalized_root: [0; 32],
        finalized_epoch: 0,
        head_root: [0; 32],
        head_slot: 0,
        earliest_available_slot: 0,
    }
}

pub(super) fn key(secret: u8) -> SecretKey {
    SecretKey::new(&[secret; 32], &[9; 32]).unwrap()
}

/// One request of each of a few kinds, all of them for the chain.
fn requests() -> Vec<Request> {
    let range = SlotRange {
        start_slot: 1,
        count: 1,
    };
    vec![
        Request::BlocksByRange(BlocksByRange {
            start_slot: 1,
            count: 1,
            step: 1,
        }),
        Request::BlocksByHead(BlocksByHead {
            beacon_root: [3; 32],
            count: 1,
        }),
        Request::BlobsByRange(range),
        Request::ColumnsByRange(ColumnsByRange {
            start_slot: 1,
            count: 1,
            columns: Seq::new(vec![1]),
        }),
    ]
}

/// Plays the chain: answers all that was asked with so many bytes, and gives how many those
/// were together.
fn serve(ends: &Ends, size: usize) -> usize {
    let mut given = 0;
    for event in ends.events.take() {
        match event {
            Event::Asked { peer, stream, .. } => {
                given += size;
                ends.orders.put(Order::Answer {
                    peer,
                    stream,
                    chunks: vec![vec![7; size]],
                });
            }
            Event::Failed(reason) => panic!("{reason}"),
            _ => {}
        }
    }
    given
}

/// A node over QUIC that this test plays. It says what it has, and asks for what the test
/// wants, but takes an answer only as fast as the test lets it.
struct Asker {
    socket: UdpSocket,
    connection: Connection,
    /// Its streams, those of them that were cut off, and the bytes that came on each.
    streams: Vec<u32>,
    cut: Vec<u32>,
    came: Vec<(u32, usize)>,
    /// What came and wasn't taken yet.
    untaken: Vec<(u32, usize)>,
}

impl Asker {
    /// Dials a node, and tells it what this one has.
    fn new(secret: u8, port: u16) -> Asker {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(2)))
            .unwrap();
        let mut random = Random::new().unwrap();
        let [first, second, third] = [(); 3].map(|()| random.take().unwrap());
        let config = quic::Config {
            stream_window: 256 * 1024,
            ..udp::CONFIG
        };
        let connection = Connection::dial(
            &p2p_quic::identity(&key(secret), &first, &second, &third).unwrap(),
            None,
            &udp::entropy(&mut random).unwrap(),
            Link::protocols(&rules()),
            config,
            udp::new_cid(&mut random).unwrap(),
            udp::new_cid(&mut random).unwrap(),
            microseconds(),
        );
        let mut asker = Asker {
            socket,
            connection: connection.unwrap(),
            streams: Vec::new(),
            cut: Vec::new(),
            came: Vec::new(),
            untaken: Vec::new(),
        };
        assert!(asker.run(9000, |asker| asker.connection.is_ready()));
        asker.ask(&Request::StatusV2(status()));
        asker.run(200, |_| false);
        asker
    }

    fn ask(&mut self, request: &Request) -> u32 {
        let name = request.protocol().id().as_bytes().to_vec();
        let stream = self.connection.open(vec![name]).unwrap();
        let bytes = write_request(&rules(), request);
        assert!(self.connection.send(stream, &bytes));
        self.connection.finish(stream);
        self.streams.push(stream);
        stream
    }

    fn note(&mut self, happened: Vec<Happened>) {
        for event in happened {
            match event {
                Happened::Data(stream, data) => {
                    self.untaken.push((stream, data.len()));
                    match self.came.iter_mut().find(|(other, _)| *other == stream) {
                        Some((_, size)) => *size += data.len(),
                        None => self.came.push((stream, data.len())),
                    }
                }
                // The node gives up on its own requests, too, as nobody answers them.
                Happened::Reset(stream) if self.streams.contains(&stream) => {
                    self.cut.push(stream);
                }
                _ => {}
            }
        }
    }

    /// Takes at most so many bytes of what came, so that as many more may come.
    fn take(&mut self, most: usize) {
        let mut left = most;
        for (stream, size) in &mut self.untaken {
            let taken = left.min(*size);
            self.connection.consumed(*stream, taken);
            *size -= taken;
            left -= taken;
        }
        self.untaken.retain(|(_, size)| *size > 0);
    }

    fn size_of(&self, stream: u32) -> usize {
        let found = self.came.iter().find(|(other, _)| *other == stream);
        found.map_or(0, |(_, size)| *size)
    }

    /// Goes on for so many milliseconds, or until there is what is waited for.
    fn run(&mut self, ms: u64, is_done: impl Fn(&Asker) -> bool) -> bool {
        let end = milliseconds() + ms;
        let mut buffer = [0; 2048];
        while milliseconds() < end {
            let happened = self.connection.tick(microseconds());
            self.note(happened.unwrap_or_default());
            while let Some(datagram) = self.connection.transmit(microseconds()) {
                let _ = self.socket.send(&datagram);
            }
            if let Ok(size) = self.socket.recv(&mut buffer) {
                let happened = self.connection.receive(&buffer[..size], microseconds());
                self.note(happened.unwrap_or_default());
            }
            if is_done(self) {
                return true;
            }
        }
        false
    }

    fn is_here(&self) -> bool {
        self.connection.is_ready() && !self.connection.is_closed()
    }
}

/// A node may ask for much and take nothing of it. What waits for it has a limit, and doesn't
/// wait for long.
#[test]
fn answers_that_are_not_taken_have_a_limit() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut asker = Asker::new(7, port);
            let mut given = 0;
            let mut first = Vec::new();
            for _ in 0..2 {
                for request in requests() {
                    for _ in 0..2 {
                        first.push(asker.ask(&request));
                    }
                }
                for _ in 0..10 {
                    asker.run(100, |_| false);
                    given += serve(&ends, 16 * MIB);
                    assert!(given <= 64 * MIB, "{} MiB wait", given / MIB);
                }
            }
            assert_eq!(given, 64 * MIB);
            // It still answers, but takes nothing. So after a while its streams are cut off,
            // and only then others have room.
            let is_cut = |asker: &Asker| asker.cut.len() >= 4;
            assert!(asker.run(40_000, is_cut), "nothing is cut off");
            let mut more = 0;
            for _ in 0..20 {
                asker.run(100, |_| false);
                more += serve(&ends, 16 * MIB);
            }
            assert!(more > 0 && more <= 64 * MIB, "{} MiB", more / MIB);
            assert!(asker.is_here());
        },
    );
}

/// A node with a slow line gets its whole answer, though that takes longer than the ten seconds that
/// other clients give a chunk.
#[test]
fn slow_nodes_get_whole_answers() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut asker = Asker::new(7, port);
            let stream = asker.ask(&requests()[0]);
            let mut given = 0;
            let start = milliseconds();
            // A line of half a Mbit/s, which is 64 KiB a second.
            for _ in 0..40 {
                asker.run(1000, |asker| asker.size_of(stream) == MIB);
                given += serve(&ends, MIB);
                asker.take(64 * 1024);
                if asker.size_of(stream) == MIB {
                    break;
                }
            }
            assert_eq!((given, asker.size_of(stream)), (MIB, MIB));
            assert!(milliseconds() - start > 10_000);
            assert!(asker.cut.is_empty() && asker.is_here());
        },
    );
}

/// A node over TCP and yamux that this test plays.
pub(super) struct Caller {
    socket: TcpStream,
    connection: p2p_connection::Connection,
    out: Vec<u8>,
    /// How many of its last bytes it keeps for itself.
    keeps: usize,
    sent: usize,
    came: usize,
    /// Its streams, and those of them that were cut off.
    streams: Vec<u32>,
    cut: Vec<u32>,
    is_over: bool,
}

impl Caller {
    /// Connects with a node, and gives it so large a window for each stream.
    pub(super) fn new(secret: u8, port: u16, window: u32) -> Caller {
        let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut random = Random::new().unwrap();
        let entropy = Entropy {
            secret: random.take().unwrap(),
            ephemeral: random.take().unwrap(),
            mask: random.take().unwrap(),
        };
        let connection = p2p_connection::Connection::dial(
            &key(secret),
            None,
            &entropy,
            Link::protocols(&rules()),
            yamux::Config {
                window,
                most_streams: 128,
            },
        );
        Caller {
            socket,
            connection: connection.ok().unwrap(),
            out: Vec::new(),
            keeps: 0,
            sent: 0,
            came: 0,
            streams: Vec::new(),
            cut: Vec::new(),
            is_over: false,
        }
    }

    pub(super) fn is_ready(&self) -> bool {
        self.connection.is_ready()
    }

    /// Connects, and says what it has.
    fn met(secret: u8, port: u16, window: u32) -> Caller {
        let mut caller = Caller::new(secret, port, window);
        assert!(caller.run(3000, |caller| caller.connection.is_ready()));
        caller.ask(&Request::StatusV2(status()));
        caller.run(200, |_| false);
        caller
    }

    fn ask(&mut self, request: &Request) {
        let bytes = write_request(&rules(), request);
        let stream = self.send(request.protocol().id(), &bytes);
        self.connection.finish(stream);
    }

    /// Sends something on a new stream.
    fn send(&mut self, protocol: &str, bytes: &[u8]) -> u32 {
        let name = protocol.as_bytes().to_vec();
        let stream = self.connection.open(vec![name]).unwrap();
        assert!(self.connection.send(stream, bytes));
        self.streams.push(stream);
        stream
    }

    /// Goes on for so many milliseconds, or until there is what is waited for.
    pub(super) fn run(&mut self, ms: u64, is_done: impl Fn(&Caller) -> bool) -> bool {
        let end = milliseconds() + ms;
        let mut buffer = vec![0; 1 << 16];
        while milliseconds() < end {
            let mut is_idle = true;
            match self.socket.read(&mut buffer) {
                Ok(0) => self.is_over = true,
                Ok(size) => {
                    is_idle = false;
                    match self.connection.receive(&buffer[..size]) {
                        Ok(happened) => self.note(happened),
                        Err(_) => self.is_over = true,
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(_) => self.is_over = true,
            }
            self.out.extend_from_slice(&self.connection.take_output());
            let going = self.out.len().saturating_sub(self.keeps);
            match self.socket.write(&self.out[..going]) {
                Ok(0) => {}
                Ok(size) => {
                    is_idle = false;
                    self.sent += size;
                    self.out.drain(..size);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(_) => self.is_over = true,
            }
            if is_done(self) {
                return true;
            }
            if self.is_over {
                return false;
            }
            if is_idle {
                pause(1);
            }
        }
        false
    }

    fn note(&mut self, happened: Vec<Happened>) {
        for event in happened {
            match event {
                Happened::Data(stream, data) => {
                    self.came += data.len();
                    self.connection.consumed(stream, data.len());
                }
                Happened::Reset(stream) if self.streams.contains(&stream) => {
                    self.cut.push(stream);
                }
                _ => {}
            }
        }
    }

    /// Goes on until it has nothing to send for a while.
    fn run_until_quiet(&mut self) {
        let mut before = usize::MAX;
        while self.sent != before {
            before = self.sent;
            self.run(100, |_| false);
        }
    }

    /// Whether it is let in, and stays for a while.
    fn is_let_in(&mut self) -> bool {
        self.run(3000, |caller| caller.connection.is_ready())
            && !self.run(300, |caller| caller.is_over)
    }
}

/// A node with a large window gets all of its answers at once, though a socket can't take them
/// as fast. But if it reads nothing, they don't wait for ever.
#[test]
fn answers_on_their_way_to_a_socket_do_not_wait_for_long() {
    let port = free_port();
    let (settings, queues, ends) = node(2, port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.wait("metadata", metadata);
            let mut good = Caller::met(7, port, 100 * WINDOW);
            let mut bad = Caller::met(8, port, 100 * WINDOW);
            for request in requests() {
                good.ask(&request);
                bad.ask(&request);
            }
            good.run(100, |_| false);
            // The other one asks, and never reads again.
            bad.run(5, |_| false);
            let start = milliseconds();
            let mut given = 0;
            let mut left = None;
            while left.is_none() && milliseconds() - start < 45_000 {
                for event in ends.events.take() {
                    match event {
                        Event::Asked {
                            peer, stream, most, ..
                        } => {
                            given += most;
                            ends.orders.put(Order::Answer {
                                peer,
                                stream,
                                chunks: vec![vec![7; most]],
                            });
                        }
                        Event::Gone(_) => left = Some(milliseconds() - start),
                        _ => {}
                    }
                }
                good.run(10, |_| false);
            }
            assert_eq!(given, 2 * 64 * MIB);
            assert!(good.cut.is_empty() && !good.is_over);
            assert!(good.came >= 64 * MIB, "{} bytes came", good.came);
            let left = left.expect("it stays, and so do its answers");
            assert!(left > 25_000, "it left after {left} ms");
        },
    );
}

/// Connections on which nobody says anything keep no other nodes out.
#[test]
fn silent_connections_leave_room() {
    let port = free_port();
    let (settings, queues, ends) = node(2, port);
    let most = 2 * settings.target + 16;
    both(
        move || run(settings, queues),
        move || {
            ends.wait("metadata", metadata);
            let mut silent = Vec::new();
            for _ in 0..most + 4 {
                silent.push(TcpStream::connect(("127.0.0.1", port)).unwrap());
            }
            pause(300);
            assert!(Caller::new(7, port, WINDOW).is_let_in());
            // The oldest ones made room.
            let mut here = Vec::new();
            for mut socket in silent {
                socket.set_nonblocking(true).unwrap();
                let mut bytes = Vec::new();
                let error = socket.read_to_end(&mut bytes).err();
                here.push(error.is_some_and(|error| error.kind() == ErrorKind::WouldBlock));
            }
            assert!(here.iter().filter(|is_here| **is_here).count() <= 32);
            assert!(!here[0] && here[most]);
        },
    );
}

/// The same over QUIC, where nodes prove their address before there are too many.
#[test]
fn silent_connections_over_quic_leave_room() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    let most = 2 * settings.target + 16;
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.wait("metadata", metadata);
            let mut silent = Vec::new();
            for _ in 0..most + 4 {
                silent.push(start_over_quic(port));
            }
            let mut asker = Asker::new(7, port);
            assert!(!asker.run(300, |asker| !asker.is_here()));
            let mut here = Vec::new();
            for (socket, mut connection) in silent {
                let mut buffer = [0; 2048];
                socket.set_nonblocking(true).unwrap();
                while let Ok(size) = socket.recv(&mut buffer) {
                    let _ = connection.receive(&buffer[..size], microseconds());
                }
                here.push(connection.error().is_none());
            }
            assert!(here.iter().filter(|is_here| **is_here).count() <= 32);
            assert!(!here[0] && here[most]);
        },
    );
}

/// Who sends from an address that isn't its own can't take the place of another. So before that
/// happens, a node has to come back with what was sent to its address.
#[test]
fn only_nodes_that_prove_their_address_take_the_place_of_others() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, port);
    settings.quic = Some(port);
    both(
        move || run(settings, queues),
        move || {
            ends.wait("metadata", metadata);
            let mut silent = Vec::new();
            for _ in 0..24 {
                silent.push(TcpStream::connect(("127.0.0.1", port)).unwrap());
            }
            pause(300);
            for count in 0..20 {
                let (_, _, answer) = greet(port);
                let is_retry = answer.first().is_some_and(|first| first & 0xf0 == 0xf0);
                assert_eq!(is_retry, count >= 8, "{count}");
            }
            for mut socket in silent {
                socket.set_nonblocking(true).unwrap();
                let error = socket.read_to_end(&mut Vec::new()).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
            }
        },
    );
}

/// Sends the first datagram of a connection over QUIC, and gives what comes back.
fn greet(port: u16) -> (UdpSocket, Connection, Vec<u8>) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.connect(("127.0.0.1", port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut random = Random::new().unwrap();
    let [first, second, third] = [(); 3].map(|()| random.take().unwrap());
    let mut connection = Connection::dial(
        &p2p_quic::identity(&key(9), &first, &second, &third).unwrap(),
        None,
        &udp::entropy(&mut random).unwrap(),
        Link::protocols(&rules()),
        udp::CONFIG,
        udp::new_cid(&mut random).unwrap(),
        udp::new_cid(&mut random).unwrap(),
        microseconds(),
    )
    .unwrap();
    send_all(&socket, &mut connection);
    let mut buffer = [0; 2048];
    let size = socket.recv(&mut buffer).unwrap_or(0);
    (socket, connection, buffer[..size].to_vec())
}

pub(super) fn send_all(socket: &UdpSocket, connection: &mut Connection) {
    while let Some(datagram) = connection.transmit(microseconds()) {
        socket.send(&datagram).unwrap();
    }
}

/// Begins a handshake over QUIC, also with a token if the other side wants one, and says
/// nothing more.
fn start_over_quic(port: u16) -> (UdpSocket, Connection) {
    let (socket, mut connection, answer) = greet(port);
    if answer.first().is_some_and(|first| first & 0xf0 == 0xf0) {
        let _ = connection.receive(&answer, microseconds());
        send_all(&socket, &mut connection);
    }
    (socket, connection)
}

/// Long RPCs of gossip that began and don't end have a limit together. The one that began first
/// goes, so that others have room.
#[test]
fn long_rpcs_without_an_end_have_a_limit() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, port);
    settings.target = 20;
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut rpc = Vec::new();
            put_framed(&mut rpc, &vec![7; LONGEST_RPC - 10_000]);
            ends.wait("metadata", metadata);
            let mut callers = Vec::new();
            for secret in 10..22 {
                let mut caller = Caller::met(secret, port, WINDOW);
                caller.send("/meshsub/1.1.0", &rpc);
                caller.keeps = 1000;
                caller.run_until_quiet();
                assert!(caller.sent > rpc.len());
                callers.push(caller);
            }
            let mut is_over = Vec::new();
            for caller in callers.iter_mut() {
                is_over.push(caller.run(100, |caller| caller.is_over));
            }
            assert!(is_over[0], "all of them stay");
            assert!(is_over[2..].iter().all(|is_over| !is_over), "{is_over:?}");
        },
    );
}

/// All connections of a container can come from one private address. So many nodes at one don't
/// lose score, and what each of them says still counts.
#[test]
fn many_nodes_behind_a_private_address_are_heard() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, port);
    settings.target = 40;
    let digest = clock().digest(clock().epoch(milliseconds()));
    let name = Topic::Exit.name(digest);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.orders.put(Order::Follow(true));
            ends.wait("metadata", metadata);
            // It says that it has joined the topic, and then it sends an exit.
            let mut joined = vec![8, 1, 0x12];
            put_framed(&mut joined, &name);
            let mut hello = vec![0x0a];
            put_framed(&mut hello, &joined);
            let mut rpc = Vec::new();
            put_framed(&mut rpc, &hello);
            let mut callers = Vec::new();
            for secret in 10..45 {
                let mut caller = Caller::met(secret, port, WINDOW);
                let stream = caller.send("/meshsub/1.1.0", &rpc);
                assert!(!caller.run(100, |caller| caller.is_over));
                callers.push((caller, stream));
            }
            for (number, (caller, stream)) in callers.iter_mut().enumerate() {
                let (packed, _) = pack(&name, &[number as u8; 112]);
                let mut message = vec![0x12];
                put_framed(&mut message, &packed);
                message.push(0x22);
                put_framed(&mut message, &name);
                let mut hello = vec![0x12];
                put_framed(&mut hello, &message);
                let mut rpc = Vec::new();
                put_framed(&mut rpc, &hello);
                assert!(caller.connection.send(*stream, &rpc));
                caller.run(20, |_| false);
                let sent = ends.wait("exit", |event| match event {
                    Event::Message { data, .. } => Some(data),
                    _ => None,
                });
                assert_eq!(sent, [number as u8; 112]);
            }
        },
    );
}

/// While others take nothing of their answers, each node still gets something, and all of them
/// together have a limit.
#[test]
fn all_nodes_share_the_memory_for_answers() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    settings.target = 20;
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut askers = Vec::new();
            let mut given: Vec<(u64, usize)> = Vec::new();
            for secret in 10..22 {
                let mut asker = Asker::new(secret, port);
                for request in requests() {
                    for _ in 0..2 {
                        asker.ask(&request);
                    }
                }
                asker.run(300, |_| false);
                askers.push(asker);
                // The chain is busy, but what it was asked for counts already.
                for event in ends.events.take() {
                    if let Event::Asked { peer, most, .. } = event {
                        given.push((peer, most));
                    }
                }
            }
            let all: usize = given.iter().map(|(_, most)| most).sum();
            assert!(all > 300 * MIB && all <= 512 * MIB, "{} MiB", all / MIB);
            given.sort_unstable();
            given.dedup_by_key(|(peer, _)| *peer);
            assert_eq!(given.len(), askers.len());
        },
    );
}

/// A node gets two answers of a kind at a time. A request that it gave up on while it waited is
/// never answered.
#[test]
fn a_node_has_two_answers_of_a_kind_at_a_time() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut asker = Asker::new(7, port);
            let request = &requests()[0];
            let mut streams = Vec::new();
            for round in 0..2 {
                streams.push(asker.ask(request));
                streams.push(asker.ask(request));
                asker.run(300, |_| false);
                let count = serve(&ends, MIB) / MIB;
                assert_eq!(count, if round == 0 { 2 } else { 0 });
            }
            // A part of each is on its way, and the rest waits. Other kinds have their own two.
            asker.ask(&requests()[3]);
            asker.run(300, |_| false);
            assert_eq!(serve(&ends, 1), 1);
            asker.connection.reset(streams[2]);
            for _ in 0..40 {
                asker.take(usize::MAX);
                asker.run(50, |_| false);
            }
            assert_eq!(serve(&ends, MIB), MIB);
            for _ in 0..40 {
                asker.take(usize::MAX);
                asker.run(50, |_| false);
            }
            for (place, size) in [MIB, MIB, 0, MIB].into_iter().enumerate() {
                assert_eq!(asker.size_of(streams[place]), size);
            }
            // The quota is free again, too.
            asker.ask(request);
            asker.ask(request);
            asker.run(300, |_| false);
            assert_eq!(serve(&ends, 1), 2);
        },
    );
}

/// Connections that others opened don't stop this node from dialing until it knows what those
/// nodes have.
#[test]
fn silent_connections_do_not_stop_it_from_dialing() {
    let port = free_port();
    let (mut settings, queues, ends, contacts) =
        dialing_node(2, None, record_of(1, free_port(), None));
    settings.tcp = port;
    let target = settings.target;
    both(
        move || run(settings, queues),
        move || {
            ends.wait("metadata", metadata);
            let mut silent = Vec::new();
            for _ in 0..target + 4 {
                silent.push(TcpStream::connect(("127.0.0.1", port)).unwrap());
            }
            // These say who they are, but not what they have.
            let mut callers = Vec::new();
            for secret in 10..14 {
                let mut caller = Caller::new(secret, port, WINDOW);
                assert!(caller.is_let_in());
                callers.push(caller);
            }
            // It dials once it knows what it has itself.
            ends.orders.put(genesis_status());
            pause(1500);
            assert_eq!(contacts.take().len(), 1);
        },
    );
}

/// A node that takes all at once isn't held up, though it asks for more before it has confirmed the
/// last bytes. Requests that have to wait do so for 20 ms or more.
#[test]
fn requests_of_fast_nodes_do_not_wait() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    let size = 100 << 10;
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut asker = Asker::new(7, port);
            let mut times = Vec::new();
            for _ in 0..40 {
                let start = milliseconds();
                let streams = [(); 2].map(|()| asker.ask(&requests()[3]));
                let mut given = 0;
                while given < 2 * size {
                    asker.run(1, |_| false);
                    given += serve(&ends, size);
                    assert!(milliseconds() < start + 5000);
                }
                times.push(milliseconds() - start);
                let is_whole =
                    |asker: &Asker| streams.iter().all(|stream| asker.size_of(*stream) == size);
                while !is_whole(&asker) {
                    asker.run(1, is_whole);
                    asker.take(usize::MAX);
                    assert!(milliseconds() < start + 9000);
                }
            }
            times.sort_unstable();
            assert!(times[20] < 15, "{times:?}");
        },
    );
}
