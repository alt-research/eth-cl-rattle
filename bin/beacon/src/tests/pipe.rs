// Sockets that threads of their own read, write and accept on: they wake their owner at once,
// lose no byte, keep to their limits, and stop once the owner is gone.

use crate::network::udp::{Reader, blocking};
use crate::pipe::{Door, Pipe};
use crate::queue::{Bell, Queue};
use discv5::{Limits, Rate};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Longer than any test may take, so that a lost wake-up shows as a test that hangs for it.
const LONG_MS: u64 = 60_000;

/// What a test may take in all.
const LIMIT: Duration = Duration::from_secs(20);

/// A connection over this machine, and its other side.
fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let dialed = TcpStream::connect(address).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    (dialed, accepted)
}

/// Reads all that the pipe has now.
fn read_now(pipe: &mut Pipe, into: &mut Vec<u8>) -> Option<usize> {
    let mut buffer = vec![0; 5000];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return Some(0),
            Ok(count) => into.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => return None,
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
fn what_comes_wakes_the_owner_at_once() {
    let (ours, mut theirs) = pair();
    let bell = Bell::new();
    let mut pipe = Pipe::open(ours, &bell, 1 << 20).unwrap();
    let mut late = Vec::new();
    for round in 0..100u8 {
        let sender = thread::spawn(move || {
            // The owner is asleep by then.
            thread::sleep(Duration::from_millis(3));
            let sent = Instant::now();
            theirs.write_all(&[round]).unwrap();
            (theirs, sent)
        });
        let mut got = Vec::new();
        let start = Instant::now();
        while got.is_empty() {
            assert!(start.elapsed() < LIMIT);
            read_now(&mut pipe, &mut got);
            if got.is_empty() {
                bell.listen(LONG_MS);
            }
        }
        let (back, sent) = sender.join().unwrap();
        theirs = back;
        late.push(sent.elapsed());
        assert_eq!(got, [round]);
    }
    late.sort();
    // The network's thread looked every 2 ms at most, so it took 1 ms on average.
    assert!(late[50] < Duration::from_millis(2), "{:?}", late[50]);
    assert!(late[99] < Duration::from_millis(100), "{:?}", late[99]);
}

/// Bytes that tell where they are in the stream.
fn byte_at(place: usize) -> u8 {
    (place % 251) as u8
}

#[test]
fn no_byte_is_lost_either_way() {
    const SIZE: usize = 24 << 20;
    let (ours, theirs) = pair();
    let bell = Bell::new();
    let most = 1 << 20;
    let mut pipe = Pipe::open(ours, &bell, most).unwrap();
    let mut their_reader = theirs.try_clone().unwrap();
    let mut their_writer = theirs;
    // The other side writes in pieces of all sizes, and reads slowly at first.
    let writer = thread::spawn(move || {
        let mut place = 0;
        let mut size = 1;
        while place < SIZE {
            let end = (place + size).min(SIZE);
            let piece: Vec<u8> = (place..end).map(byte_at).collect();
            their_writer.write_all(&piece).unwrap();
            place = end;
            size = size * 7 % 100_003 + 1;
        }
        their_writer.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let reader = thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        let mut got = Vec::new();
        their_reader.read_to_end(&mut got).unwrap();
        got
    });
    let start = Instant::now();
    let mut got = Vec::new();
    let mut sent = 0;
    let mut has_waited = false;
    let mut is_shut = false;
    loop {
        assert!(start.elapsed() < LIMIT);
        let end = read_now(&mut pipe, &mut got);
        let mut moved = false;
        while sent < SIZE {
            let piece: Vec<u8> = (sent..(sent + 70_001).min(SIZE)).map(byte_at).collect();
            match pipe.write(&piece) {
                Ok(count) => {
                    assert!(count > 0 && count <= most);
                    sent += count;
                    moved = true;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    has_waited = true;
                    break;
                }
                Err(error) => panic!("{error}"),
            }
        }
        if sent == SIZE && !is_shut {
            pipe.shut().unwrap();
            is_shut = true;
        }
        if end == Some(0) && is_shut {
            break;
        }
        if !moved && !pipe.has_more() {
            // What comes rings, and so does room once a full pipe is half empty.
            bell.listen(LONG_MS);
        }
    }
    writer.join().unwrap();
    let theirs = reader.join().unwrap();
    assert_eq!(got.len(), SIZE);
    assert!(
        got.iter()
            .enumerate()
            .all(|(place, byte)| *byte == byte_at(place))
    );
    assert_eq!(theirs.len(), SIZE);
    assert!(
        theirs
            .iter()
            .enumerate()
            .all(|(place, byte)| *byte == byte_at(place))
    );
    // The other side read late, so the pipe was full for a while.
    assert!(has_waited);
}

#[test]
fn the_end_comes_after_all_bytes() {
    let (ours, mut theirs) = pair();
    let bell = Bell::new();
    let mut pipe = Pipe::open(ours, &bell, 1 << 20).unwrap();
    theirs.write_all(b"last words").unwrap();
    drop(theirs);
    let start = Instant::now();
    let mut got = Vec::new();
    while read_now(&mut pipe, &mut got) != Some(0) {
        assert!(start.elapsed() < LIMIT);
        bell.listen(LONG_MS);
    }
    assert_eq!(got, b"last words");
    // It stays at the end.
    assert_eq!(read_now(&mut pipe, &mut got), Some(0));
}

#[test]
fn a_pipe_closes_once_its_owner_is_gone() {
    let (ours, mut theirs) = pair();
    let pipe = Pipe::open(ours, &Bell::new(), 1 << 20).unwrap();
    let mut pipe = pipe;
    pipe.write(b"bye").unwrap();
    drop(pipe);
    let start = Instant::now();
    theirs.set_read_timeout(Some(LIMIT)).unwrap();
    let mut got = Vec::new();
    theirs.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"bye");
    // Both threads let go of the socket, the reading one at once.
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_door_wakes_its_owner_and_closes_once_it_is_gone() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let bell = Bell::new();
    let most = 4;
    let door = Door::open(listener, &bell, most).unwrap();
    let start = Instant::now();
    let mut dialed = Vec::new();
    for _ in 0..10 {
        dialed.push(TcpStream::connect(address).unwrap());
    }
    let mut taken = Vec::new();
    while taken.len() < 10 {
        assert!(start.elapsed() < LIMIT);
        match door.take() {
            Some(socket) => taken.push(socket),
            None => bell.listen(LONG_MS),
        }
    }
    assert!(door.take().is_none());
    drop(door);
    let start = Instant::now();
    while TcpStream::connect(address).is_ok() {
        assert!(start.elapsed() < LIMIT);
        thread::sleep(Duration::from_millis(1));
    }
    // The thread was woken, as other systems than Linux don't end `accept` in time.
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn datagrams_wake_their_reader_s_owner_and_it_stops_then() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address: SocketAddr = socket.local_addr().unwrap();
    blocking(&socket).unwrap();
    let socket = Arc::new(socket);
    let bell = Bell::new();
    let arrived = Queue::new();
    arrived.ring(&bell);
    let reader = Reader::new(&socket, &arrived, 100);
    let reading = thread::spawn(move || reader.run());
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut late = Vec::new();
    for round in 0..50u8 {
        thread::sleep(Duration::from_millis(3));
        let sent = Instant::now();
        sender.send_to(&[round], address).unwrap();
        let start = Instant::now();
        let got = loop {
            assert!(start.elapsed() < LIMIT);
            let got = arrived.take();
            if !got.is_empty() {
                break got;
            }
            bell.listen(LONG_MS);
        };
        late.push(sent.elapsed());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, [round]);
    }
    late.sort();
    // The reader slept 1 ms between looks at the socket.
    assert!(late[25] < Duration::from_millis(1), "{:?}", late[25]);
    // More than fit are lost, as in a socket.
    for round in 0..200u8 {
        sender.send_to(&[round], address).unwrap();
    }
    thread::sleep(Duration::from_millis(200));
    assert_eq!(arrived.take().len(), 100);
    let start = Instant::now();
    drop(arrived);
    reading.join().unwrap();
    // It looks every 250 ms whether the owner is gone.
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn one_address_can_not_fill_a_socket_s_queue() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address: SocketAddr = socket.local_addr().unwrap();
    blocking(&socket).unwrap();
    let socket = Arc::new(socket);
    let arrived = Queue::new();
    let each = Rate {
        burst: 50,
        pause: LONG_MS,
    };
    let all = Rate { burst: 1, pause: 0 };
    let limits = Limits::new(&[1; 32], each, all);
    let reader = Reader::new(&socket, &arrived, 1000).limited(limits);
    let reading = thread::spawn(move || reader.run());
    // Another port makes no difference, but another address does.
    for (from, count) in [("127.0.0.1", 40), ("127.0.0.1", 40), ("127.0.0.2", 45)] {
        let sender = UdpSocket::bind((from, 0)).unwrap();
        for round in 0..count {
            sender.send_to(&[round], address).unwrap();
        }
    }
    thread::sleep(Duration::from_millis(200));
    let mut counts = [0; 2];
    for (_, from) in arrived.take() {
        counts[(from.ip() != address.ip()) as usize] += 1;
    }
    assert_eq!(counts, [50, 45]);
    drop(arrived);
    reading.join().unwrap();
}
