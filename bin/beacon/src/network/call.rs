// A connection with another node: its socket, and what was said on it.

use crate::network::subnets::Joined;
use link::{Link, News, Side};
use noise::Entropy;
use p2p_address::{Multiaddr, Part, PeerId, SecretKey};
use peers::Ask;
use reqresp::{Limiter, Protocol, Request, StatusV2};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use types::{Root, Spec};

/// What this node calls itself.
const AGENT: &str = "eth-cl-rattle/0.1.0";

/// How many times the buffer is filled before others have their turn.
const READS: usize = 8;

/// A node that lets so many bytes wait is too slow.
const MOST_WAITING: usize = 32 * 1024 * 1024;

/// What a request of this node was for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Status,
    Metadata,
    Ping,
    Goodbye,
    /// The chain has asked, with this number.
    Chain(u64),
}

/// A request that has no whole answer yet.
pub struct Open {
    /// Its number on the connection.
    pub number: u64,
    pub purpose: Purpose,
    /// When the next part has to be here.
    pub until: u64,
}

pub struct Call {
    pub number: u64,
    pub link: Link,
    pub ip: Vec<u8>,
    pub address: Multiaddr,
    pub since: u64,
    /// Whom this node has dialed.
    pub dialed: Option<PeerId>,
    /// Who is on the other side, once that is proved.
    pub name: Option<PeerId>,
    /// Whether the other node was let in.
    pub has_arrived: bool,
    /// What it has, once it turned out to be on the same chain.
    pub status: Option<StatusV2>,
    /// When it was last asked for its status, and when for a ping.
    pub asked_status: u64,
    pub asked_ping: u64,
    /// The number of its metadata, and how many custody groups it has.
    pub metadata: Option<u64>,
    pub groups: u64,
    /// Whether it has said how many. Nodes may not do that before Fulu.
    pub knows_groups: bool,
    /// The subnets that it takes messages from.
    pub joined: Joined,
    pub open: Vec<Open>,
    /// Requests of this node that have to wait, and until when.
    pub waiting: Vec<(u64, Ask)>,
    /// What the chain's requests are for, by their numbers.
    pub protocols: Vec<(u64, Protocol)>,
    /// Requests of the other node that have to wait.
    pub asked: Vec<(u64, u32, Request)>,
    pub to_them: Limiter,
    pub to_us: Limiter,
    /// When to hang up, after a goodbye.
    pub closes_at: Option<u64>,
    /// For how long not to dial it again.
    pub rest: u64,
    pub error: Option<String>,
    socket: TcpStream,
    output: Vec<u8>,
    sent: usize,
}

/// The address of a socket's other side.
fn multiaddr(ip: IpAddr, port: u16) -> Multiaddr {
    let ip = match ip {
        IpAddr::V4(ip) => Part::Ip4(ip.octets()),
        IpAddr::V6(ip) => Part::Ip6(ip.octets()),
    };
    Multiaddr {
        parts: vec![ip, Part::Tcp(port)],
    }
}

pub fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

impl Call {
    pub fn new(
        s: &Spec,
        number: u64,
        socket: TcpStream,
        side: Side,
        key: &SecretKey,
        entropy: &Entropy,
        now: u64,
    ) -> Option<Call> {
        socket.set_nonblocking(true).ok()?;
        socket.set_nodelay(true).ok()?;
        let other = socket.peer_addr().ok()?;
        let address = multiaddr(other.ip(), other.port());

        Some(Call {
            number,
            link: Link::new(s, side, key, entropy, address.clone(), AGENT)?,
            address,
            ip: ip_bytes(other.ip()),
            since: now,
            dialed: match side {
                Side::Dialed(name) => name,
                Side::Accepted => None,
            },
            name: None,
            has_arrived: false,
            status: None,
            asked_status: 0,
            asked_ping: now,
            metadata: None,
            groups: s.custody_requirement,
            knows_groups: false,
            joined: Joined::new(),
            open: Vec::new(),
            waiting: Vec::new(),
            protocols: Vec::new(),
            asked: Vec::new(),
            to_them: Limiter::new(),
            to_us: Limiter::new(),
            closes_at: None,
            rest: 0,
            error: None,
            socket,
            output: Vec::new(),
            sent: 0,
        })
    }

    pub fn fail(&mut self, reason: &str) {
        if self.error.is_none() {
            self.error = Some(reason.to_string());
        }
    }

    /// Reads what has come.
    pub fn read(&mut self, s: &Spec, root: Root, buffer: &mut [u8]) -> Vec<News> {
        let mut all = Vec::new();
        for _ in 0..READS {
            let count = match self.socket.read(buffer) {
                Ok(0) => {
                    self.fail("it has hung up");
                    break;
                }
                Ok(count) => count,
                Err(error) => {
                    match error.kind() {
                        ErrorKind::WouldBlock | ErrorKind::Interrupted => {}
                        _ => self.fail(&error.to_string()),
                    }
                    break;
                }
            };
            let news = self
                .link
                .receive(s, root, buffer.get(..count).unwrap_or(&[]));
            for item in news {
                all.push(item);
            }
            if let Some(error) = self.link.error() {
                self.fail(error);
                break;
            }
        }
        all
    }

    /// Writes what can be written now. Gives whether there was anything.
    pub fn write(&mut self) -> bool {
        self.output.extend_from_slice(&self.link.take_output());
        let mut has_written = false;
        while let Some(rest) = self.output.get(self.sent..)
            && !rest.is_empty()
        {
            match self.socket.write(rest) {
                Ok(count) if count > 0 => {
                    self.sent = self.sent.saturating_add(count);
                    has_written = true;
                }
                Ok(_) => {
                    self.fail("nothing can be sent");
                    break;
                }
                Err(error) => {
                    match error.kind() {
                        ErrorKind::WouldBlock | ErrorKind::Interrupted => {}
                        _ => self.fail(&error.to_string()),
                    }
                    break;
                }
            }
        }
        let left = self.output.len().saturating_sub(self.sent);
        if left == 0 {
            self.output.clear();
            self.sent = 0;
        } else if self.sent > MOST_WAITING / 8 {
            self.output = self.output.get(self.sent..).unwrap_or(&[]).to_vec();
            self.sent = 0;
        }
        if left > MOST_WAITING {
            self.fail("it is too slow");
        }
        has_written
    }

    /// Makes a request. The best version comes first.
    pub fn ask(&mut self, purpose: Purpose, requests: Vec<Request>, until: u64) -> bool {
        match self.link.ask(requests) {
            Some(number) => {
                self.open.push(Open {
                    number,
                    purpose,
                    until,
                });
                true
            }
            None => false,
        }
    }

    /// Takes a request out of the list.
    pub fn close(&mut self, number: u64) -> Option<Purpose> {
        let mut found = None;
        let all = std::mem::take(&mut self.open);
        for open in all {
            if open.number == number {
                found = Some(open.purpose);
            } else {
                self.open.push(open);
            }
        }
        found
    }

    /// The purpose of a request that goes on until some later time.
    pub fn extend(&mut self, number: u64, until: u64) -> Option<Purpose> {
        for open in self.open.iter_mut() {
            if open.number == number {
                open.until = until;
                return Some(open.purpose);
            }
        }
        None
    }

    /// Takes out what a request of the chain was for.
    pub fn protocol_of(&mut self, number: u64) -> Option<Protocol> {
        let mut found = None;
        let all = std::mem::take(&mut self.protocols);
        for (other, protocol) in all {
            if other == number {
                found = Some(protocol);
            } else {
                self.protocols.push((other, protocol));
            }
        }
        found
    }

    pub fn is_asking(&self, purpose: Purpose) -> bool {
        for open in &self.open {
            if open.purpose == purpose {
                return true;
            }
        }
        false
    }
}
