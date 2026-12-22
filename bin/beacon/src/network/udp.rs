// The UDP socket of QUIC beside the TCP one: the datagrams of all connections over QUIC
// go through it, and the endpoint says which connection each is for.

use crate::network::Random;
use p2p_address::SecretKey;
use quic::{CID_LENGTH, Config, ConnectionId, Endpoint};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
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

pub struct Quic {
    socket: UdpSocket,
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
    pub fn open(port: u16, key: &SecretKey, random: &mut Random) -> Result<Quic, String> {
        let fail = |error: std::io::Error| format!("UDP port {port} for QUIC: {error}");
        let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port))).map_err(fail)?;
        socket.set_nonblocking(true).map_err(fail)?;
        let identity = p2p_quic::identity(key, &random.take()?, &random.take()?, &random.take()?)
            .ok_or_else(|| "the certificate for QUIC can't be made".to_string())?;
        Ok(Quic {
            socket,
            endpoint: Endpoint::new(random.take()?, random.take()?),
            identity,
        })
    }

    /// The next datagram that has come, if there is one.
    pub fn receive(&self, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
        match self.socket.recv_from(buffer) {
            Ok(got) => Some(got),
            // A datagram that couldn't get there may come back as an error: there is more.
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => self.receive_once(buffer),
            Err(_) => None,
        }
    }

    fn receive_once(&self, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
        self.socket.recv_from(buffer).ok()
    }

    /// Sends a datagram. One that can't go now is lost, as any datagram can be.
    pub fn send(&self, datagram: &[u8], to: SocketAddr) {
        let _ = self.socket.send_to(datagram, to);
    }
}
