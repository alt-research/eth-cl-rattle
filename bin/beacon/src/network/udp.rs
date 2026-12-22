// The UDP socket of QUIC beside the TCP one: the datagrams of all connections over QUIC
// go through it, and the endpoint says which connection each is for. A thread of its own
// takes them from the socket as they come, since the network's thread may be busy for
// longer than they take to come. The socket asks Linux to keep 7 MiB of them, since its
// default holds only about 90.

use crate::clock::pause;
use crate::network::Random;
use crate::network::listen::{self, Families};
use crate::node::log;
use crate::queue::Queue;
use p2p_address::SecretKey;
use quic::{CID_LENGTH, Config, ConnectionId, Endpoint};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use tls::{Entropy, Identity};

/// How long nothing may come, and how often to send something when nothing else goes, in
/// microseconds: rust-libp2p's numbers, which most other nodes have.
const IDLE: u64 = 10_000_000;
const KEEP_ALIVE: u64 = 5_000_000;

/// The connections' limits. The windows bound what each stream and each connection may
/// have on its way to this node, as yamux's window does over TCP.
pub const CONFIG: Config = Config {
    idle_timeout: IDLE,
    keep_alive: KEEP_ALIVE,
    stream_window: 1024 * 1024,
    connection_window: 4 * 1024 * 1024,
    most_streams: 128,
    datagram_size: 1350,
};

/// The most datagrams that wait for the network's thread, about 11 MB. More are lost, as
/// they would be in the socket.
const MOST_WAITING: usize = 8192;

/// The most datagrams that the reader takes from the socket before it hands them on.
const BATCH: usize = 256;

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

pub fn entropy(random: &mut Random) -> Result<Entropy, String> {
    Ok(Entropy {
        random: random.take()?,
        share: random.take()?,
        signing: random.take()?,
    })
}

impl Quic {
    pub fn open(
        ip: IpAddr,
        port: u16,
        key: &SecretKey,
        random: &mut Random,
    ) -> Result<Quic, String> {
        let fail = |error: std::io::Error| format!("UDP port {port} for QUIC: {error}");
        let (socket, families) = listen::udp(ip, port).map_err(fail)?;
        socket.set_nonblocking(true).map_err(fail)?;
        if let Some(warning) = listen::enlarge(&socket, "QUIC") {
            log(&warning);
        }
        let identity = p2p_quic::identity(key, &random.take()?, &random.take()?, &random.take()?)
            .ok_or_else(|| "the certificate for QUIC can't be made".to_string())?;
        Ok(Quic {
            socket: Arc::new(socket),
            families,
            arrived: Queue::new(),
            endpoint: Endpoint::new(random.take()?, random.take()?),
            identity,
        })
    }

    /// What takes the datagrams from the socket, on a thread of its own. It stops when this
    /// is gone.
    pub fn reader(&self) -> Reader {
        Reader {
            socket: Arc::clone(&self.socket),
            arrived: self.arrived.other_end(),
        }
    }

    /// The datagrams that have come, the oldest first, and from where.
    pub fn take(&self) -> Vec<(Vec<u8>, SocketAddr)> {
        self.arrived.take()
    }

    /// Sends a datagram. One that can't go now is lost, as any datagram can be.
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

pub struct Reader {
    socket: Arc<UdpSocket>,
    arrived: Queue<(Vec<u8>, SocketAddr)>,
}

impl Reader {
    pub fn run(self) {
        let mut buffer = vec![0; 1 << 16];
        while !self.arrived.is_alone() {
            let mut batch = Vec::new();
            for _ in 0..BATCH {
                match self.socket.recv_from(&mut buffer) {
                    Ok((size, from)) => {
                        let from = listen::canonical(from);
                        batch.push((buffer.get(..size).unwrap_or(&[]).to_vec(), from));
                    }
                    // A datagram that couldn't get there may come back as an error: there is
                    // more.
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {}
                    Err(_) => break,
                }
            }
            if batch.is_empty() {
                pause(1);
            } else {
                self.arrived.put_below(batch, MOST_WAITING);
            }
        }
    }
}
