// Finds other nodes with discv5, and tells them where this one is.

use crate::network::custody_columns;
use crate::network::mapping::Outside;
use crate::network::subnets::Subnets;
use discv5::{Discovery, Family, Found, Settings};
use enr::{Address, Builder, Endpoint, ForkId, Record, count, fork_id};
use p2p_address::{PeerId, PublicKey};
use peers::Contact;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use types::Spec;

/// How many milliseconds there are between two lookups if nodes are missing, if only some
/// subnets lack them, and if none are missing. Small networks never have enough nodes for
/// all subnets.
pub const SOON: u64 = 2000;
pub const SOME_TIME: u64 = 10_000;
pub const LATER: u64 = 60_000;
const TICK: u64 = 100;

/// How many milliseconds there are at least between the starts of two lookups. In a small
/// network one is over after a few, and a search would keep a core busy.
const APART: u64 = 250;

/// How many packets are taken in before others have their turn.
const READS: usize = 64;

pub struct Finder {
    socket: UdpSocket,
    discovery: Discovery,
    next_tick: u64,
    last_lookup: u64,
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

/// How many custody groups a node keeps, by its record. Without `cgc` it keeps as few as
/// any node may.
pub fn groups_of(s: &Spec, record: &Record) -> u64 {
    let most = s.number_of_custody_groups;
    let least = s.custody_requirement.min(most);
    count(record, b"cgc").unwrap_or(least).clamp(least, most)
}

/// Where a node can be dialed, if it is on this fork and takes connections over TCP. The
/// subnets of its columns are only those of forks from Fulu on, which `s` has the rules of.
pub fn contact(s: &Spec, record: &Record, digest: [u8; 4]) -> Option<Contact> {
    if fork_id(record)?.digest != digest {
        return None;
    }
    let (ip, port, quic) = match (record.endpoint4(), record.port(b"tcp")) {
        (Some(endpoint), Some(port)) => (endpoint.address, port, record.port(b"quic")),
        _ => (
            record.endpoint6()?.address,
            record.port(b"tcp6")?,
            record.port(b"quic6"),
        ),
    };
    if ip.is_special() || port == 0 {
        return None;
    }
    let votes = record.bytes(b"attnets").and_then(|bits| bits.first_chunk());
    let sync = record.bytes(b"syncnets").and_then(|bits| bits.first());
    let mut columns = 0;
    if s.has(types::Fork::Fulu) {
        let kept = custody_columns(s, record.id(), groups_of(s, record));
        columns = Subnets::of_columns(&kept, s.data_column_sidecar_subnet_count).columns;
    }
    Some(Contact {
        name: peer_id(record)?,
        ip: ip.to_vec(),
        port,
        quic: quic.unwrap_or(0),
        votes: u64::from_le_bytes(votes.copied().unwrap_or([0; 8])),
        sync: sync.copied().unwrap_or(0),
        columns,
    })
}

/// What this node says of itself on the network.
pub struct Card {
    pub fork: ForkId,
    pub next_digest: [u8; 4],
    pub subnets: Subnets,
    pub groups: u64,
    pub ip: Option<IpAddr>,
    pub tcp: u16,
    pub udp: u16,
    /// The UDP port of QUIC, unless it is off.
    pub quic: Option<u16>,
    /// What the router passes on to this node, if it maps ports.
    pub outside: Option<Outside>,
}

impl Card {
    /// Fills in a record. Its address is left alone if it isn't given. The router's
    /// address outside is taken if the user gave none, and its ports outside always.
    pub fn write(&self, builder: &mut Builder) {
        let outside = self.outside.unwrap_or(Outside::NONE);
        builder.set(b"eth2", &self.fork.write());
        builder.set(b"nfd", &self.next_digest);
        builder.set(b"attnets", &self.subnets.votes.to_le_bytes());
        builder.set(b"syncnets", &[self.subnets.sync]);
        builder.set_number(b"cgc", self.groups);
        builder.set_number(b"tcp", outside.tcp.unwrap_or(self.tcp) as u64);
        if let Some(quic) = self.quic {
            builder.set_number(b"quic", outside.quic.unwrap_or(quic) as u64);
        }
        let ip = match (self.ip, outside.ip) {
            (Some(ip), _) => Some(ip),
            (None, Some(ip)) => Some(IpAddr::V4(ip)),
            (None, None) => None,
        };
        let udp = outside.udp.unwrap_or(self.udp);
        if let Some(ip) = ip
            && let Some(endpoint) = endpoint(SocketAddr::new(ip, udp))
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
            last_lookup: 0,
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

    /// Goes on with everything that is to do, and gives the records that were found. There
    /// is `wait` between two lookups, but while nodes of some subnets are searched for,
    /// there are `searches` at once.
    pub fn run(&mut self, now: u64, wait: u64, searches: usize) -> Vec<Record> {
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
        if now.saturating_sub(self.last_lookup) >= wait && self.discovery.lookup_count() == 0 {
            self.last_lookup = now;
            self.discovery.random_lookup(now);
        }
        if self.discovery.lookup_count() < searches && now.saturating_sub(self.last_lookup) >= APART
        {
            self.last_lookup = now;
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
