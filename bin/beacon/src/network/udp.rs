// The UDP socket of QUIC beside the TCP one: the datagrams of all connections over QUIC
// go through it, and the endpoint says which connection each is for. A thread of its own
// takes them from the socket as they come, since the network's thread may be busy for
// longer than they take to come, and wakes the network's thread. The socket asks Linux to
// keep 7 MiB of them, since its default holds only about 90. Discovery's socket has such a
// thread too.

use crate::clock::{milliseconds, pause};
use crate::network::Random;
use crate::network::listen::{self, Families};
use crate::node::log;
use crate::queue::{Bell, Queue};
use discv5::Limits;
use enr::Address;
use p2p_address::SecretKey;
use quic::{CID_LENGTH, Config, ConnectionId, Endpoint};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tls::{Entropy, Identity};

/// How long nothing may come, and how often to send something when nothing else goes, in
/// microseconds: rust-libp2p's numbers, which most other nodes have.
const IDLE: u64 = 10_000_000;
const KEEP_ALIVE: u64 = 5_000_000;

/// The connections' limits. The windows bound what each stream and each connection may have on its
/// way to this node, as yamux's window does over TCP. Each connection may use the whole of its own
/// at once, if parts are missing, so with many connections each has less.
pub const CONFIG: Config = Config {
    idle_timeout: IDLE,
    keep_alive: KEEP_ALIVE,
    stream_window: 1024 * 1024,
    connection_window: CONNECTION_WINDOW,
    most_streams: 128,
    datagram_size: 1350,
};

const CONNECTION_WINDOW: u64 = 4 * 1024 * 1024;

/// All connections together may have so many bytes on their way. It is enough for the whole window
/// of 160 connections, more than the usual target of 64 allows. With a target of 200 each still
/// has 1.4 MiB, which is more than one stream may have.
const ALL_WINDOWS: u64 = 640 * 1024 * 1024;

/// The limits of each connection if there may be so many.
pub fn config_for(most: usize) -> Config {
    let share = ALL_WINDOWS
        .checked_div(most as u64)
        .unwrap_or(CONNECTION_WINDOW);
    // A stream can always use its own window.
    let enough = share.max(CONFIG.stream_window);
    Config {
        connection_window: enough.min(CONNECTION_WINDOW),
        ..CONFIG
    }
}

/// The most datagrams that wait for the network's thread, about 11 MB. More are lost, as
/// they would be in the socket.
const MOST_WAITING: usize = 8192;

/// How long the reading thread blocks at most before it looks whether the network's thread
/// is still there, in milliseconds.
const LOOK: u64 = 250;

/// How long a datagram may wait to be sent while the socket's buffer is full, in
/// milliseconds. Then it is lost, as it was at once while the socket didn't block.
const SEND_WAIT: u64 = 10;

/// How long the reading thread waits after an error that isn't about one datagram, in
/// milliseconds.
const AFTER_ERROR: u64 = 10;

pub struct Quic {
    socket: Arc<UdpSocket>,
    /// The families that the socket takes.
    pub families: Families,
    /// The datagrams that came, and from where.
    arrived: Queue<(Vec<u8>, SocketAddr)>,
    pub endpoint: Endpoint,
    /// This node's certificate, with its key for libp2p in it.
    pub identity: Identity,
}

/// The bytes that a token of a Retry packet is bound to: the address and the port.
pub fn address_bytes(address: SocketAddr) -> Vec<u8> {
    let mut bytes = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    bytes.extend_from_slice(&address.port().to_be_bytes());
    bytes
}

/// A new connection id of this side.
pub fn new_cid(random: &mut Random) -> Result<ConnectionId, String> {
    let bytes = random.take()?;
    ConnectionId::new(bytes.get(..CID_LENGTH).unwrap_or(&[]))
        .ok_or_else(|| "a connection id can't be made".to_string())
}

/// Has a socket block while it reads and sends, but not for long.
pub fn blocking(socket: &UdpSocket) -> io::Result<()> {
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_millis(LOOK)))?;
    socket.set_write_timeout(Some(Duration::from_millis(SEND_WAIT)))
}

pub fn entropy(random: &mut Random) -> Result<Entropy, String> {
    Ok(Entropy {
        random: random.take()?,
        share: random.take()?,
        signing: random.take()?,
    })
}

impl Quic {
    /// The datagrams that come ring `bell`.
    pub fn open(
        ip: IpAddr,
        port: u16,
        key: &SecretKey,
        random: &mut Random,
        bell: &Bell,
    ) -> Result<Quic, String> {
        let fail = |error: std::io::Error| format!("UDP port {port} for QUIC: {error}");
        let (socket, families) = listen::udp(ip, port).map_err(fail)?;
        blocking(&socket).map_err(fail)?;
        if let Some(warning) = listen::enlarge(&socket, "QUIC") {
            log(&warning);
        }
        let identity = p2p_quic::identity(key, &random.take()?, &random.take()?, &random.take()?)
            .ok_or_else(|| "the certificate for QUIC can't be made".to_string())?;
        let arrived = Queue::new();
        arrived.ring(bell);
        Ok(Quic {
            socket: Arc::new(socket),
            families,
            arrived,
            endpoint: Endpoint::new(random.take()?, random.take()?),
            identity,
        })
    }

    /// What takes the datagrams from the socket, on a thread of its own. It stops when this
    /// is gone.
    pub fn reader(&self) -> Reader {
        Reader::new(&self.socket, &self.arrived, MOST_WAITING)
    }

    /// The datagrams that have come, the oldest first, and from where.
    pub fn take(&self) -> Vec<(Vec<u8>, SocketAddr)> {
        self.arrived.take()
    }

    /// Sends a datagram. One that can't go soon is lost, as any datagram can be.
    pub fn send(&self, datagram: &[u8], to: SocketAddr) {
        let _ = self
            .socket
            .send_to(datagram, listen::to_send(to, self.families.v6));
    }

    /// Whether the socket can send to an address.
    pub fn takes(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.families.v4,
            IpAddr::V6(_) => self.families.v6,
        }
    }
}

/// Takes the datagrams from a socket as they come.
pub struct Reader {
    socket: Arc<UdpSocket>,
    arrived: Queue<(Vec<u8>, SocketAddr)>,
    /// How many datagrams may wait. More are lost, as they would be in the socket.
    most: usize,
    /// How many may come from each address, if there is a limit.
    limits: Option<Limits>,
}

impl Reader {
    /// Puts the datagrams in `arrived`, for the other end, until that end is gone. The socket
    /// has to be `blocking`.
    pub fn new(
        socket: &Arc<UdpSocket>,
        arrived: &Queue<(Vec<u8>, SocketAddr)>,
        most: usize,
    ) -> Reader {
        Reader {
            socket: Arc::clone(socket),
            arrived: arrived.other_end(),
            most,
            limits: None,
        }
    }

    /// Drops the datagrams of an address that sends too many. They neither take the places
    /// of others nor wake the owner.
    pub fn limited(mut self, limits: Limits) -> Reader {
        self.limits = Some(limits);
        self
    }

    /// Counts a datagram, and says whether there is room for it.
    fn takes(&mut self, from: SocketAddr) -> bool {
        let address = match from.ip() {
            IpAddr::V4(ip) => Address::V4(ip.octets()),
            IpAddr::V6(ip) => Address::V6(ip.octets()),
        };
        match &mut self.limits {
            Some(limits) => limits.takes(milliseconds(), &address),
            None => true,
        }
    }

    pub fn run(mut self) {
        let mut buffer = vec![0; 1 << 16];
        while !self.arrived.is_alone() {
            match self.socket.recv_from(&mut buffer) {
                Ok((size, from)) => {
                    let from = listen::canonical(from);
                    if self.takes(from) {
                        let datagram = buffer.get(..size).unwrap_or(&[]).to_vec();
                        self.arrived.offer((datagram, from), self.most);
                    }
                }
                // Nothing came in time, or a datagram that couldn't get there came back as an
                // error.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock
                            | ErrorKind::TimedOut
                            | ErrorKind::Interrupted
                            | ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => pause(AFTER_ERROR),
            }
        }
    }
}
