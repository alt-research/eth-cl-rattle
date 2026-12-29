// Finds other nodes with discv5, and tells them where this one is.

use crate::network::custody_columns;
use crate::network::listen::{self, Families};
use crate::network::mapping::Outside;
use crate::network::subnets::Subnets;
use crate::network::udp::{self, Reader};
use crate::queue::{Bell, Queue};
use discv5::{Discovery, Family, Found, Limits, Rate, Settings};
use enr::{Address, Builder, Endpoint, ForkId, Record, count, fork_id};
use p2p_address::{PeerId, PublicKey};
use peers::{Contact, Elsewhere};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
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

/// How many packets wait at most for the network's thread. More are lost, as they would be in
/// the socket.
const MOST_WAITING: usize = 1024;
/// How many of them may come from one address: half of the places at once, and then 500 in a
/// second. Discovery has a lower limit of its own, but looks at the answers to what it asked
/// all the same, which it can only if they get this far. All together have no limit here but
/// the places.
const FROM_ONE: Rate = Rate {
    burst: 512,
    pause: 2,
};
const FROM_ALL: Rate = Rate { burst: 1, pause: 0 };

pub struct Finder {
    socket: Arc<UdpSocket>,
    /// Whether the socket is of IPv6, for both families or for IPv6 alone.
    is_v6: bool,
    /// The packets that came, and from where.
    arrived: Queue<(Vec<u8>, SocketAddr)>,
    discovery: Discovery,
    next_tick: u64,
    last_lookup: u64,
}

fn endpoint(address: SocketAddr) -> Option<Endpoint> {
    let ip = match listen::canonical(address).ip() {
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

/// Where a node takes connections over TCP in one family, if it does, and its QUIC there.
fn reach(endpoint: Option<Endpoint>, tcp: Option<u16>, quic: Option<u16>) -> Option<Elsewhere> {
    let endpoint = endpoint?;
    let address = endpoint.address;
    if address.is_special() || listen::is_mapped(socket_address(&endpoint)) {
        return None;
    }
    Some(Elsewhere {
        ip: address.to_vec(),
        port: tcp?,
        quic: quic.unwrap_or(0),
    })
}

/// Where a node can be dialed, if it is on this fork and takes connections over TCP: at
/// its IPv4 address first, and else at its IPv6 one. Without `tcp6` and `quic6`, `tcp` and
/// `quic` count for IPv6 too, as EIP-778 says of `tcp6`. The subnets of its columns are
/// only those of forks from Fulu on, which `s` has the rules of.
pub fn contact(s: &Spec, record: &Record, digest: [u8; 4]) -> Option<Contact> {
    if fork_id(record)?.digest != digest {
        return None;
    }
    let four = reach(
        record.endpoint4(),
        record.port(b"tcp"),
        record.port(b"quic"),
    );
    let six = reach(
        record.endpoint6(),
        record.port(b"tcp6").or(record.port(b"tcp")),
        record.port(b"quic6").or(record.port(b"quic")),
    );
    let (first, elsewhere) = match four {
        Some(four) => (four, six),
        None => (six?, None),
    };
    let votes = record.bytes(b"attnets").and_then(|bits| bits.first_chunk());
    let sync = record.bytes(b"syncnets").and_then(|bits| bits.first());
    let mut columns = 0;
    if s.has(types::Fork::Fulu) {
        let kept = custody_columns(s, record.id(), groups_of(s, record));
        columns = Subnets::of_columns(&kept, s.data_column_sidecar_subnet_count).columns;
    }
    Some(Contact {
        name: peer_id(record)?,
        sequence: record.sequence(),
        ip: first.ip,
        port: first.port,
        quic: first.quic,
        elsewhere,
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
    /// Whether there are sync committees.
    pub has_sync: bool,
    pub groups: u64,
    /// Where others reach this node, if that is known: over IPv4 from the user, and over
    /// IPv6 from the user or by this machine's address.
    pub ip: Option<Ipv4Addr>,
    pub ip6: Option<Ipv6Addr>,
    /// Whether it listens over IPv4, and over IPv6, on the same ports.
    pub v4: bool,
    pub v6: bool,
    pub tcp: u16,
    pub udp: u16,
    /// The UDP port of QUIC, unless it is off.
    pub quic: Option<u16>,
    /// What the router passes on to this node, if it maps ports.
    pub outside: Option<Outside>,
}

impl Card {
    /// Fills in a record. Its addresses are left alone if they aren't given. The router's
    /// address outside is taken if the user gave none, and its ports outside always. The
    /// router maps nothing of IPv6, whose ports are the same as inside.
    pub fn write(&self, builder: &mut Builder) {
        let outside = self.outside.unwrap_or(Outside::NONE);
        builder.set(b"eth2", &self.fork.write());
        builder.set(b"nfd", &self.next_digest);
        builder.set(b"attnets", &self.subnets.votes.to_le_bytes());
        if self.has_sync {
            builder.set(b"syncnets", &[self.subnets.sync]);
        } else {
            builder.remove(b"syncnets");
        }
        builder.set_number(b"cgc", self.groups);
        builder.set_number(b"tcp", outside.tcp.unwrap_or(self.tcp) as u64);
        if let Some(quic) = self.quic {
            builder.set_number(b"quic", outside.quic.unwrap_or(quic) as u64);
        }
        let udp = outside.udp.unwrap_or(self.udp);
        if self.v4
            && let Some(ip) = self.ip.or(outside.ip)
            && let Some(endpoint) = endpoint(SocketAddr::new(IpAddr::V4(ip), udp))
        {
            builder.set_endpoint(&endpoint);
        }
        if !self.v6 {
            return;
        }
        builder.set_number(b"tcp6", self.tcp as u64);
        if let Some(quic) = self.quic {
            builder.set_number(b"quic6", quic as u64);
        }
        if let Some(ip) = self.ip6
            && let Some(endpoint) = endpoint(SocketAddr::new(IpAddr::V6(ip), self.udp))
        {
            builder.set_endpoint(&endpoint);
        }
    }
}

impl Finder {
    /// `sequence` has to be higher than in an earlier run with the same key. The socket
    /// takes `families`, and others are reached in `reached`. Votes of other nodes move
    /// this node's address if `may_move`. The packets that come ring `bell`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        secret: &[u8; 32],
        seed: &[u8; 32],
        sequence: u64,
        card: &Card,
        bootnodes: Vec<Record>,
        socket: UdpSocket,
        families: Families,
        reached: Families,
        may_move: bool,
        bell: &Bell,
    ) -> Result<Finder, String> {
        let mut builder = Builder::new(sequence);
        card.write(&mut builder);
        let record = builder
            .sign(secret, seed)
            .ok_or_else(|| "the node's key isn't in the range for keys".to_string())?;
        udp::blocking(&socket).map_err(|error| format!("UDP port {}: {error}", card.udp))?;
        let arrived = Queue::new();
        arrived.ring(bell);
        let family = match (reached.v4, reached.v6) {
            (true, true) => Family::Both,
            (false, true) => Family::V6,
            _ => Family::V4,
        };
        let settings = Settings {
            family,
            bootnodes,
            protocols: Vec::new(),
            may_move,
        };
        Ok(Finder {
            socket: Arc::new(socket),
            is_v6: families.v6,
            arrived,
            discovery: Discovery::new(secret, &record, seed, settings),
            next_tick: 0,
            last_lookup: 0,
        })
    }

    /// What takes the packets from the socket, on a thread of its own. It stops when this is
    /// gone. `secret` is a random number.
    pub fn reader(&self, secret: &[u8; 32]) -> Reader {
        Reader::new(&self.socket, &self.arrived, MOST_WAITING)
            .limited(Limits::new(secret, FROM_ONE, FROM_ALL))
    }

    /// Whether a node has answered from the address in this record. It may have a newer one that
    /// only others have shown, with another address.
    fn has_answered(&self, record: &Record) -> bool {
        match self.discovery.table().get(record.id()) {
            Some(node) => node.checks > 0 && record.has_endpoint(&node.endpoint),
            None => false,
        }
    }

    /// When `run` has to look at the timers of discovery next, in milliseconds.
    pub fn next_tick(&self) -> u64 {
        self.next_tick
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

    /// Goes on with everything that is to do, and gives the records that were found, and whether
    /// each of those nodes has answered from an address in its record. There is `wait` between two
    /// lookups, but while nodes of some subnets are searched for, there are `searches` at once.
    pub fn run(&mut self, now: u64, wait: u64, searches: usize) -> Vec<(Record, bool)> {
        for (packet, from) in self.arrived.take() {
            if let Some(from) = endpoint(from) {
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
            let to = socket_address(&to);
            if listen::is_mapped(to) {
                continue;
            }
            // A packet that gets lost is sent again.
            let _ = self
                .socket
                .send_to(&packet, listen::to_send(to, self.is_v6));
        }
        let mut records = Vec::new();
        for found in self.discovery.take_found() {
            match found {
                // Only another one says so.
                Found::Node(record) => records.push((record, false)),
                Found::Live(record) => {
                    let has_answered = self.has_answered(&record);
                    records.push((record, has_answered));
                }
                Found::Lookup { closest, .. } => {
                    for record in closest {
                        records.push((record, true));
                    }
                }
                _ => {}
            }
        }
        records
    }
}
