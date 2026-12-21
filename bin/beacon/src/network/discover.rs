// Finds other nodes with discv5, and tells them where this one is.

use discv5::{Discovery, Family, Found, Settings};
use enr::{Address, Builder, Endpoint, ForkId, Record, fork_id};
use p2p_address::{PeerId, PublicKey};
use peers::Contact;
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// How many milliseconds there are between two lookups if nodes are missing, and if not.
const SOON: u64 = 2000;
const LATER: u64 = 60_000;
const TICK: u64 = 100;

/// How many packets are taken in before others have their turn.
const READS: usize = 64;

pub struct Finder {
    socket: UdpSocket,
    discovery: Discovery,
    next_tick: u64,
    next_lookup: u64,
    buffer: Vec<u8>,
}

fn endpoint(address: SocketAddr) -> Option<Endpoint> {
    let ip = match address.ip() {
        IpAddr::V4(ip) => Address::read(&ip.octets())?,
        IpAddr::V6(ip) => Address::read(&ip.octets())?,
    };
    Some(Endpoint {
        address: ip,
        port: address.port(),
    })
}

fn socket_address(endpoint: &Endpoint) -> SocketAddr {
    let ip = match endpoint.address {
        Address::V4(bytes) => IpAddr::from(bytes),
        Address::V6(bytes) => IpAddr::from(bytes),
    };
    SocketAddr::new(ip, endpoint.port)
}

/// The name that a node with this record has for libp2p.
fn peer_id(record: &Record) -> Option<PeerId> {
    let (x, y) = record.public_key().split_at(32);
    let is_odd = y.last().is_some_and(|byte| byte & 1 == 1);
    let mut short = [0; 33];
    let (sign, rest) = short.split_first_mut()?;
    *sign = if is_odd { 3 } else { 2 };
    for (place, byte) in rest.iter_mut().zip(x) {
        *place = *byte;
    }
    Some(PublicKey::from_short(&short)?.peer_id())
}

/// Where a node can be dialed, if it is on this fork and takes connections over TCP.
pub fn contact(record: &Record, digest: [u8; 4]) -> Option<Contact> {
    if fork_id(record)?.digest != digest {
        return None;
    }
    let (ip, port) = match (record.endpoint4(), record.port(b"tcp")) {
        (Some(endpoint), Some(port)) => (endpoint.address, port),
        _ => (record.endpoint6()?.address, record.port(b"tcp6")?),
    };
    if ip.is_special() || port == 0 {
        return None;
    }
    Some(Contact {
        name: peer_id(record)?,
        ip: ip.to_vec(),
        port,
    })
}

/// What this node says of itself on the network.
pub struct Card {
    pub fork: ForkId,
    pub next_digest: [u8; 4],
    pub groups: u64,
    pub ip: Option<IpAddr>,
    pub tcp: u16,
    pub udp: u16,
}

impl Card {
    /// Fills in a record. Its address is left alone if it isn't given.
    fn write(&self, builder: &mut Builder) {
        builder.set(b"eth2", &self.fork.write());
        builder.set(b"nfd", &self.next_digest);
        builder.set(b"attnets", &[0; 8]);
        builder.set(b"syncnets", &[0]);
        builder.set_number(b"cgc", self.groups);
        builder.set_number(b"tcp", self.tcp as u64);
        if let Some(ip) = self.ip
            && let Some(endpoint) = endpoint(SocketAddr::new(ip, self.udp))
        {
            builder.set_endpoint(&endpoint);
        }
    }
}

impl Finder {
    /// `sequence` has to be higher than in an earlier run with the same key.
    pub fn new(
        secret: &[u8; 32],
        seed: &[u8; 32],
        sequence: u64,
        card: &Card,
        bootnodes: Vec<Record>,
    ) -> Result<Finder, String> {
        let mut builder = Builder::new(sequence);
        card.write(&mut builder);
        let record = builder
            .sign(secret, seed)
            .ok_or_else(|| "the node's key isn't in the range for keys".to_string())?;
        let address = SocketAddr::from(([0, 0, 0, 0], card.udp));
        let fail = |error: std::io::Error| format!("UDP port {}: {error}", card.udp);
        let socket = UdpSocket::bind(address).map_err(fail)?;
        socket.set_nonblocking(true).map_err(fail)?;
        let settings = Settings {
            family: Family::V4,
            bootnodes,
            protocols: Vec::new(),
            may_move: card.ip.is_none(),
        };
        Ok(Finder {
            socket,
            discovery: Discovery::new(secret, &record, seed, settings),
            next_tick: 0,
            next_lookup: 0,
            buffer: vec![0; 2048],
        })
    }

    pub fn text(&self) -> String {
        self.discovery.record().to_text()
    }

    /// Changes what other nodes hear of this one.
    pub fn change(&mut self, card: &Card) {
        let mut builder = self.discovery.record().to_builder();
        card.write(&mut builder);
        self.discovery.change_record(&builder);
    }

    /// Goes on with everything that is to do, and gives the records that were found.
    pub fn run(&mut self, now: u64, needs_more: bool) -> Vec<Record> {
        for _ in 0..READS {
            let Ok((length, from)) = self.socket.recv_from(&mut self.buffer) else {
                break;
            };
            if let Some(from) = endpoint(from) {
                let packet = self.buffer.get(..length).unwrap_or(&[]).to_vec();
                self.discovery.receive(now, &from, &packet);
            }
        }
        if now >= self.next_tick {
            self.next_tick = now.saturating_add(TICK);
            self.discovery.tick(now);
        }
        if now >= self.next_lookup && self.discovery.lookup_count() == 0 {
            self.next_lookup = now.saturating_add(if needs_more { SOON } else { LATER });
            self.discovery.random_lookup(now);
        }
        for (to, packet) in self.discovery.take_packets() {
            // A packet that gets lost is sent again.
            let _ = self.socket.send_to(&packet, socket_address(&to));
        }
        let mut records = Vec::new();
        for found in self.discovery.take_found() {
            match found {
                Found::Node(record) | Found::Live(record) => records.push(record),
                Found::Lookup { closest, .. } => {
                    for record in closest {
                        records.push(record);
                    }
                }
                _ => {}
            }
        }
        records
    }
}
