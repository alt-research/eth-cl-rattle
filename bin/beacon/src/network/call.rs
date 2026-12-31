// A connection with another node: its socket, and what was said on it.

use crate::network::listen;
use crate::network::room::{MOST_FOR_ONE, Prepared};
use crate::network::subnets::Joined;
use crate::pipe::Pipe;
use crate::queue::Bell;
use link::{Link, News, Progress, Side};
use noise::Entropy;
use p2p_address::{Multiaddr, Part, PeerId, SecretKey};
use peers::{Ask, Contact};
use reqresp::{Limiter, Protocol, Request, StatusV2};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream};
use types::{Root, Spec};

/// What this node calls itself.
pub const AGENT: &str = "eth-cl-rattle/0.5.5";

/// How many times the buffer is filled before others have their turn.
const READS: usize = 8;

/// How many bytes wait at most for the thread that writes to a socket, about as many as
/// Linux keeps for a socket by itself. The others wait here.
const MOST_GOING: usize = 4 * 1024 * 1024;

/// How many datagrams a connection over QUIC may send before others have their turn.
const DATAGRAMS: usize = 64;

/// Where the bytes go.
enum Wire {
    /// Over a socket of TCP, which threads of its own read and write.
    Tcp {
        socket: Pipe,
        output: Vec<u8>,
        sent: usize,
        /// How many bytes there were for the socket since the first one, and how the other node
        /// takes them.
        given: u64,
        progress: Progress,
    },
    /// Over the UDP socket of QUIC, to this address.
    Quic(SocketAddr),
}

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
    decoded: usize,
    limit: u64,
}

impl Open {
    fn new(number: u64, purpose: Purpose, until: u64) -> Self {
        Self {
            number,
            purpose,
            until,
            decoded: 0,
            limit: until.saturating_add(4 * super::PATIENCE),
        }
    }

    /// A large block may span several timeout intervals. Require at least
    /// 64 KiB of new decoded data per extension and cap the time per chunk.
    pub fn still_receiving(&mut self, now: u64, decoded: usize) -> bool {
        if !matches!(self.purpose, Purpose::Chain(_))
            || decoded.saturating_sub(self.decoded) < 64 * 1024
            || now >= self.limit
        {
            return false;
        }
        self.decoded = decoded;
        self.until = self.until.saturating_add(super::PATIENCE).min(self.limit);
        now < self.until
    }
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
    /// Those that the chain has now.
    pub preparing: Vec<Prepared>,
    pub to_them: Limiter,
    pub to_us: Limiter,
    /// Whether it counts for how often others may call from there. Over QUIC the address may
    /// have to be proved first.
    pub is_counted: bool,
    /// When to hang up, after a goodbye.
    pub closes_at: Option<u64>,
    /// For how long not to dial it again.
    pub rest: u64,
    pub error: Option<String>,
    /// The node to dial over TCP if QUIC gets no answer from it.
    pub fallback: Option<Contact>,
    wire: Wire,
}

/// The address of a socket's other side.
fn multiaddr(ip: IpAddr, port: u16, is_quic: bool) -> Multiaddr {
    let ip = match ip {
        IpAddr::V4(ip) => Part::Ip4(ip.octets()),
        IpAddr::V6(ip) => Part::Ip6(ip.octets()),
    };
    Multiaddr {
        parts: if is_quic {
            vec![ip, Part::Udp(port), Part::QuicV1]
        } else {
            vec![ip, Part::Tcp(port)]
        },
    }
}

/// The earlier of two times.
fn earlier(due: Option<u64>, time: u64) -> Option<u64> {
    match due {
        Some(due) => Some(due.min(time)),
        None => Some(time),
    }
}

pub fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

impl Call {
    /// A connection over TCP. What comes over it rings `bell`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        s: &Spec,
        number: u64,
        socket: TcpStream,
        side: Side,
        key: &SecretKey,
        entropy: &Entropy,
        now: u64,
        bell: &Bell,
    ) -> Option<Call> {
        socket.set_nodelay(true).ok()?;
        let other = listen::canonical(socket.peer_addr().ok()?);
        let address = multiaddr(other.ip(), other.port(), false);
        let link = Link::new(s, side, key, entropy, address.clone(), AGENT)?;
        let wire = Wire::Tcp {
            socket: Pipe::open(socket, bell, MOST_GOING)?,
            output: Vec::new(),
            sent: 0,
            given: 0,
            progress: Progress::NONE,
        };
        Some(Call::with(s, number, link, address, other, side, wire, now))
    }

    /// A connection over QUIC with the node at `to`.
    pub fn quic(
        s: &Spec,
        number: u64,
        connection: p2p_quic::Connection,
        to: SocketAddr,
        side: Side,
        key: &SecretKey,
        now: u64,
    ) -> Call {
        let address = multiaddr(to.ip(), to.port(), true);
        let link = Link::quic(s, connection, key, address.clone(), AGENT);
        Call::with(s, number, link, address, to, side, Wire::Quic(to), now)
    }

    #[allow(clippy::too_many_arguments)]
    fn with(
        s: &Spec,
        number: u64,
        link: Link,
        address: Multiaddr,
        other: SocketAddr,
        side: Side,
        wire: Wire,
        now: u64,
    ) -> Call {
        Call {
            number,
            link,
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
            preparing: Vec::new(),
            to_them: Limiter::new(),
            to_us: Limiter::new(),
            is_counted: true,
            closes_at: None,
            rest: 0,
            error: None,
            fallback: None,
            wire,
        }
    }

    /// Where its datagrams go, if it is over QUIC.
    pub fn quic_address(&self) -> Option<SocketAddr> {
        match self.wire {
            Wire::Tcp { .. } => None,
            Wire::Quic(to) => Some(to),
        }
    }

    /// Takes in a datagram that came over QUIC, at `now` in microseconds.
    pub fn take_datagram(&mut self, s: &Spec, root: Root, datagram: &[u8], now: u64) -> Vec<News> {
        let news = self.link.receive_datagram(s, root, datagram, now);
        self.note_error();
        news
    }

    /// Whether something came over TCP that isn't read yet.
    pub fn has_input(&self) -> bool {
        match &self.wire {
            Wire::Tcp { socket, .. } => socket.has_more(),
            Wire::Quic(_) => false,
        }
    }

    /// When something is due on the connection next, in milliseconds: QUIC's timers, the
    /// requests that wait, an answer or the end after a goodbye.
    pub fn next_due(&self) -> Option<u64> {
        let mut due = self
            .link
            .deadline()
            .map(|micros| micros.saturating_add(999) / 1000);
        for (at, _) in &self.waiting {
            due = earlier(due, *at);
        }
        for (at, _, _) in &self.asked {
            due = earlier(due, *at);
        }
        for open in &self.open {
            due = earlier(due, open.until);
        }
        if let Some(until) = self.closes_at {
            due = earlier(due, until);
        }
        due
    }

    /// Lets QUIC's timers run, if they are due.
    pub fn tick(&mut self, s: &Spec, root: Root, now: u64) -> Vec<News> {
        let mut news = Vec::new();
        if let Some(deadline) = self.link.deadline()
            && deadline <= now
        {
            news = self.link.tick(s, root, now);
            self.note_error();
        }
        news
    }

    /// The datagrams to send now over QUIC.
    pub fn transmit(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        for _ in 0..DATAGRAMS {
            match self.link.transmit(now) {
                Some(datagram) => datagrams.push(datagram),
                None => break,
            }
        }
        datagrams
    }

    fn note_error(&mut self) {
        if let Some(error) = self.link.error() {
            self.fail(error);
        }
    }

    pub fn fail(&mut self, reason: &str) {
        if self.error.is_none() {
            self.error = Some(reason.to_string());
        }
    }

    /// Reads what has come over TCP, as far as it is its turn.
    pub fn read(&mut self, s: &Spec, root: Root, buffer: &mut [u8]) -> Vec<News> {
        let mut all = Vec::new();
        for _ in 0..READS {
            let read = match &mut self.wire {
                Wire::Tcp { socket, .. } => socket.read(buffer),
                Wire::Quic(_) => break,
            };
            let count = match read {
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

    /// Hands the writing thread what it has room for. Gives whether there was anything.
    pub fn write(&mut self) -> bool {
        let more = self.link.take_output();
        let Wire::Tcp {
            socket,
            output,
            sent,
            given,
            ..
        } = &mut self.wire
        else {
            return false;
        };
        output.extend_from_slice(&more);
        *given = given.saturating_add(more.len() as u64);
        let mut has_written = false;
        let mut failure = None;
        while let Some(rest) = output.get(*sent..)
            && !rest.is_empty()
        {
            match socket.write(rest) {
                Ok(count) if count > 0 => {
                    *sent = sent.saturating_add(count);
                    has_written = true;
                }
                Ok(_) => {
                    failure = Some("nothing can be sent".to_string());
                    break;
                }
                Err(error) => {
                    match error.kind() {
                        ErrorKind::WouldBlock | ErrorKind::Interrupted => {}
                        _ => failure = Some(error.to_string()),
                    }
                    break;
                }
            }
        }
        let left = output.len().saturating_sub(*sent);
        if left == 0 {
            output.clear();
            *sent = 0;
        } else if *sent > MOST_FOR_ONE / 8 {
            *output = output.get(*sent..).unwrap_or(&[]).to_vec();
            *sent = 0;
        }
        if left > MOST_FOR_ONE {
            failure = Some("it is too slow".to_string());
        }
        if let Some(reason) = failure {
            self.fail(&reason);
        }
        has_written
    }

    /// How many bytes are on their way to the socket: here, or in the thread that writes.
    pub fn on_the_way(&self) -> usize {
        match &self.wire {
            Wire::Tcp {
                socket,
                output,
                sent,
                ..
            } => output
                .len()
                .saturating_sub(*sent)
                .saturating_add(socket.waiting()),
            Wire::Quic(_) => 0,
        }
    }

    /// Looks about once a second how far the other node is with what waits for it. Gives how many
    /// answers were cut off because it takes hardly anything of them.
    pub fn look(&mut self, now: u64) -> usize {
        let late = self.link.look(now);
        self.note_error();
        let waiting = self.on_the_way();
        let mut is_stuck = false;
        if let Wire::Tcp {
            given, progress, ..
        } = &mut self.wire
        {
            is_stuck = progress.is_stuck(*given, waiting, now);
        }
        if is_stuck {
            self.fail("it is too slow");
        }
        late
    }

    /// Makes a request. The best version comes first.
    pub fn ask(&mut self, purpose: Purpose, requests: Vec<Request>, until: u64) -> bool {
        match self.link.ask(requests) {
            Some(number) => {
                self.open.push(Open::new(number, purpose, until));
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
                *open = Open::new(number, open.purpose, until);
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

#[test]
fn only_progress_on_the_current_chain_chunk_buys_more_time() {
    use super::PATIENCE as window;
    let frame = 64 * 1024;
    let mut open = Open::new(1, Purpose::Chain(7), window);
    assert!(!open.still_receiving(window, frame - 1));
    assert!(open.still_receiving(window, frame));
    assert_eq!(open.until, 2 * window);
    assert!(!open.still_receiving(2 * window, frame));
    assert!(open.still_receiving(2 * window, 2 * frame));
    assert_eq!(open.until, 3 * window);
    assert!(open.still_receiving(3 * window, 3 * frame));
    assert!(open.still_receiving(4 * window, 4 * frame));
    assert!(!open.still_receiving(5 * window, 5 * frame));
    assert!(!Open::new(2, Purpose::Ping, window).still_receiving(window, frame));
}
