// How often others may call, with real sockets. All of 127.0.0.0/8 is this machine, so here
// its addresses have the limits of those of the internet.

use super::free_port;
use super::network::{Ends, dialing_node, genesis_status, metadata, node, record_of};
use super::waiting::{Caller, key, rules, send_all};
use crate::clock::{microseconds, milliseconds, pause};
use crate::network::{Queues, Random, Settings, run, udp};
use crate::node::Journal;
use crate::threads::both;
use link::Link;
use p2p_quic::Connection;
use peers::{About, CallLimits};
use std::io::Read;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

const WINDOW: u32 = 256 * 1024;

fn strict_node(port: u16) -> (Settings, Queues, Ends) {
    let (mut settings, queues, ends) = node(2, port);
    settings.quic = Some(port);
    settings.limits = CallLimits {
        trusts_loopback: false,
        ..CallLimits::USUAL
    };
    (settings, queues, ends)
}

/// Somebody who calls over QUIC.
struct Visitor {
    socket: UdpSocket,
    connection: Connection,
}

impl Visitor {
    fn new(from: [u8; 4], port: u16) -> Visitor {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::from(from), 0)).unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut random = Random::new().unwrap();
        let [first, second, third] = [(); 3].map(|()| random.take().unwrap());
        let connection = Connection::dial(
            &p2p_quic::identity(&key(from[3]), &first, &second, &third).unwrap(),
            None,
            &udp::entropy(&mut random).unwrap(),
            Link::protocols(&rules()),
            udp::CONFIG,
            udp::new_cid(&mut random).unwrap(),
            udp::new_cid(&mut random).unwrap(),
            microseconds(),
        );
        Visitor {
            socket,
            connection: connection.unwrap(),
        }
    }

    fn go_on(&mut self) {
        let mut buffer = [0; 2048];
        while let Ok(size) = self.socket.recv(&mut buffer) {
            let _ = self.connection.receive(&buffer[..size], microseconds());
        }
        let _ = self.connection.tick(microseconds());
        send_all(&self.socket, &mut self.connection);
    }
}

/// How many of the calls over QUIC from these addresses get through a handshake.
fn visit(port: u16, from: impl Iterator<Item = [u8; 4]>) -> usize {
    let mut waiting: Vec<Visitor> = Vec::new();
    let mut count = 0;
    let mut go_on = |waiting: &mut Vec<Visitor>, ms: u64| {
        let end = milliseconds() + ms;
        while milliseconds() < end && !waiting.is_empty() {
            for visitor in waiting.iter_mut() {
                visitor.go_on();
            }
            let before = waiting.len();
            waiting.retain(|visitor| !visitor.connection.is_ready());
            count += before - waiting.len();
        }
    };
    for address in from {
        waiting.push(Visitor::new(address, port));
        go_on(&mut waiting, 3);
        // Those that got no answer for long are given up.
        if waiting.len() > 50 {
            waiting.remove(0);
        }
    }
    go_on(&mut waiting, 500);
    count
}

/// One address can only call so often, over TCP and QUIC together, from however many ports.
/// Others get in all the same.
#[test]
fn one_address_calls_again_and_again() {
    let port = free_port();
    let (settings, queues, ends) = strict_node(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.wait("metadata", metadata);
            let start = milliseconds();
            let mut taken = 0;
            for _ in 0..200 {
                let mut caller = Caller::new(7, port, WINDOW);
                taken += caller.run(3000, |caller| caller.is_ready()) as u64;
            }
            assert!(taken >= 16, "{taken}");
            assert!(taken <= 17 + (milliseconds() - start) / 5000, "{taken}");
            assert_eq!(visit(port, [[127, 0, 0, 1]; 20].into_iter()), 0);
            assert_eq!(visit(port, (1..=8).map(|i| [127, 0, i, 9])), 8);
        },
    );
}

#[test]
fn one_address_calls_again_and_again_over_quic() {
    let port = free_port();
    let (settings, queues, ends) = strict_node(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.wait("metadata", metadata);
            let start = milliseconds();
            // The first one counts, too, though it didn't have to prove its address before.
            let first = visit(port, [[127, 0, 0, 1]].into_iter()) as u64;
            let taken = first + visit(port, [[127, 0, 0, 1]; 200].into_iter()) as u64;
            assert!(taken >= 16, "{taken}");
            assert!(taken <= 16 + (milliseconds() - start) / 5000, "{taken}");
            // Over TCP, too, it isn't let in, but others are.
            let mut caller = Caller::new(7, port, WINDOW);
            assert!(!caller.run(500, |caller| caller.is_ready()));
            assert_eq!(visit(port, (1..=8).map(|i| [127, 0, i, 9])), 8);
        },
    );
}

/// The first datagram that a node over QUIC answers with.
fn first_answer(from: [u8; 4], port: u16) -> Vec<u8> {
    let mut visitor = Visitor::new(from, port);
    send_all(&visitor.socket, &mut visitor.connection);
    visitor.socket.set_nonblocking(false).unwrap();
    let time = Some(Duration::from_millis(2000));
    visitor.socket.set_read_timeout(time).unwrap();
    let mut buffer = vec![0; 2048];
    let size = visitor.socket.recv(&mut buffer).unwrap();
    buffer.truncate(size);
    buffer
}

/// Whoever calls again before it has proved its address has to do that first.
#[test]
fn second_calls_prove_their_address() {
    let port = free_port();
    let (settings, queues, ends) = strict_node(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.wait("metadata", metadata);
            // These bits of a packet's first byte say that it is a Retry.
            let is_retry = |answer: Vec<u8>| answer[0] & 0xf0 == 0xf0;
            assert!(!is_retry(first_answer([127, 0, 5, 1], port)));
            assert!(is_retry(first_answer([127, 0, 5, 1], port)));
            assert!(is_retry(first_answer([127, 0, 5, 1], port)));
            assert!(!is_retry(first_answer([127, 0, 6, 1], port)));
        },
    );
}

/// Anybody can send datagrams that say to come from another node's address. That doesn't keep
/// this node out.
#[test]
fn others_cannot_use_up_what_an_address_may_do() {
    let port = free_port();
    let (settings, queues, ends) = strict_node(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            ends.wait("metadata", metadata);
            for _ in 0..200 {
                let mut visitor = Visitor::new([127, 0, 5, 1], port);
                send_all(&visitor.socket, &mut visitor.connection);
            }
            pause(100);
            assert_eq!(visit(port, [[127, 0, 5, 1]].into_iter()), 1);
            assert_eq!(visit(port, [[127, 0, 6, 1]].into_iter()), 1);
        },
    );
}

/// However many have called and said who they are, some places are left for nodes that this one
/// dials itself.
#[test]
fn a_full_node_still_dials() {
    let there = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = there.local_addr().unwrap().port();
    let (mut settings, queues, ends, contacts) = dialing_node(2, None, record_of(50, port, None));
    settings.target = 1;
    let port = settings.tcp;
    both(
        move || run(settings, queues),
        move || {
            ends.wait("metadata", metadata);
            let mut callers = Vec::new();
            for secret in 100..120 {
                let mut caller = Caller::new(secret, port, WINDOW);
                if caller.run(1000, |caller| caller.is_ready()) {
                    callers.push(caller);
                }
            }
            assert_eq!(callers.len(), 18);
            ends.orders.put(genesis_status());
            let mut found = Vec::new();
            let end = milliseconds() + 5000;
            while found.is_empty() && milliseconds() < end {
                found = contacts.take();
                pause(10);
            }
            let contact = found.pop().unwrap();
            let socket = TcpStream::connect(("127.0.0.1", contact.port)).unwrap();
            let (mut other, _) = there.accept().unwrap();
            ends.dialed.put((contact, Some(socket)));
            other
                .set_read_timeout(Some(Duration::from_millis(2000)))
                .unwrap();
            // It begins its handshake.
            assert!(other.read(&mut [0; 64]).unwrap() > 0);
        },
    );
}

/// The seconds of the processor that this program has used.
fn processor_time() -> f64 {
    let text = std::fs::read_to_string("/proc/self/stat").unwrap();
    let fields: Vec<&str> = text
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    // Linux counts them in hundredths of a second.
    (fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()) as f64 / 100.0
}

/// A node with the usual target in a program of its own, for `crowds_call_a_node` in another:
/// CALLS_PORT, and how long it runs, CALLS_SECONDS.
#[test]
#[ignore]
fn a_node_for_crowds() {
    let port = std::env::var("CALLS_PORT").unwrap().parse().unwrap();
    let seconds: u64 = std::env::var("CALLS_SECONDS").unwrap().parse().unwrap();
    let (mut settings, queues, ends) = strict_node(port);
    settings.target = 64;
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let start = processor_time();
            for _ in 0..seconds * 10 {
                ends.events.take();
                ends.orders.take();
                pause(100);
            }
            println!("the node took {:.2} s", processor_time() - start);
        },
    );
}

/// How many calls to a node at CALLS_PORT get through a handshake, CALLS_NUMBER in 20 s, and how
/// many of 20 others that call once each meanwhile. CALLS_HOW says who calls: `tcp` or `quic` for
/// one address, `many` for 40 addresses of as many networks, `near` for 40 of one network.
#[test]
#[ignore]
fn crowds_call_a_node() {
    let port = std::env::var("CALLS_PORT").unwrap().parse().unwrap();
    let count: u64 = std::env::var("CALLS_NUMBER").unwrap().parse().unwrap();
    let how = std::env::var("CALLS_HOW").unwrap();
    let start = milliseconds();
    let due = |number: u64| start + number * 20_000 / count;
    let wait = |time: u64| pause(time.saturating_sub(milliseconds()));
    std::thread::scope(|scope| {
        let honest = scope.spawn(|| {
            let mut taken = 0;
            for i in 0..20u8 {
                wait(start + 500 + i as u64 * 1000);
                taken += visit(port, [[127, 1, i, 9]].into_iter());
            }
            taken
        });
        let taken = if how == "tcp" {
            let parts = (0..8u64).map(|part| {
                scope.spawn(move || {
                    let mut taken = 0;
                    for number in (part..count).step_by(8) {
                        wait(due(number));
                        let mut caller = Caller::new(7, port, WINDOW);
                        taken += caller.run(3000, |caller| caller.is_ready()) as usize;
                    }
                    taken
                })
            });
            let parts: Vec<_> = parts.collect();
            parts.into_iter().map(|part| part.join().unwrap()).sum()
        } else {
            let from = |number: u64| match how.as_str() {
                "quic" => [127, 0, 0, 1],
                "many" => [127, 2, (number % 40) as u8, 1],
                "near" => [127, 2, 0, 1 + (number % 40) as u8],
                other => panic!("{other}?"),
            };
            visit(
                port,
                (0..count).map(|number| {
                    wait(due(number));
                    from(number)
                }),
            )
        };
        println!(
            "{how}: {taken} of {count} calls got through in {} ms, and {} of 20 others",
            milliseconds() - start,
            honest.join().unwrap()
        );
    });
}

#[test]
fn lines_about_others_have_a_limit() {
    let mut journal = Journal::new();
    let mut say = |about| {
        (0..100)
            .filter(|_| journal.say(about, "A test says this."))
            .count()
    };
    // It could take so long that they begin to count anew, but not twice.
    assert!((16..=32).contains(&say(About::Blocks)));
    assert!((32..=64).contains(&say(About::Nodes)));
}
