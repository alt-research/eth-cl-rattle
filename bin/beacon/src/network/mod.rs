// The thread with the network. It finds other nodes, keeps connections with them, passes
// gossip on, and answers what doesn't need the chain, so that others don't give this node
// up while the chain waits for the execution client.

pub mod call;
mod clock;
mod dialers;
pub mod discover;
pub mod listen;
pub mod mapping;
mod messages;
pub mod place;
pub mod prune;
pub mod room;
pub mod rules;
pub mod subnets;
pub mod udp;

pub use clock::Clock;
pub use dialers::{Dialer, run_with};
pub use messages::{Event, Order};

use crate::clock::{microseconds, milliseconds, pause};
use crate::node::{Journal, log};
use crate::pipe::Door;
use crate::queue::{Bell, Queue};
use crate::threads::both;
use beacon_api::Peer;
use call::{Call, Purpose, ip_bytes};
use discover::{Finder, LATER, SOME_TIME, SOON, contact};
use discv5_secp256k1::expand;
use enr::{Record, node_id};
use gossip::Topic;
use gossipsub::{Gossipsub, TopicConfig, Verdict};
use link::{Link, News, Reason, Side};
use listen::Families;
use mapping::Outside;
use noise::Entropy;
use p2p_address::{PeerId, SecretKey};
use peers::{
    About, Ask, Book, CallLimits, Calls, Contact, Elsewhere, Fault, Search, is_of_internet, judge,
};
use place::Place;
use quic::{Accepted, Route};
use reqresp::{
    Answer, Chunk, Code, Protocol, Request, StatusV1, StatusV2, goodbye, write_answer, write_error,
};
use rules::{Beacon, pack, rating, topics};
use sidecars::{columns_of_group, custody_groups};
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use subnets::{FEW, Subnets, long_lived};
use types::{Fork, Root, Spec};
use udp::{Quic, address_bytes};

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;

/// How often to look whether this machine's address of IPv6 changed.
const IP6_CHECK: u64 = 10 * MINUTE;

/// How long the handshakes may take, and how long to wait for the other node's status.
const HANDSHAKE: u64 = 10 * SECOND;

/// How long a node dialed over QUIC has to prove who it is before it is dialed over TCP,
/// and for how long it is then dialed over TCP only. Lodestar and Lighthouse before v8.3
/// wait about 5 s; this is shorter, since an answer over QUIC takes two round trips.
const QUIC_PATIENCE: u64 = 2 * SECOND;
const QUIC_REST: u64 = HOUR;

/// How many nodes are remembered as having no QUIC.
const MOST_WITHOUT_QUIC: usize = 1024;

/// How long no new connection over QUIC is looked at from the address of a node that wasn't
/// let in, in milliseconds, and how many such addresses are remembered. Not for longer, as
/// another node could have the address by then.
const AWAY_REST: u64 = 60 * SECOND;
const MOST_TURNED_AWAY: usize = 256;

/// The same rest is for a node that dials and hangs up so many times in a row, each time
/// before it was here for `GLIMPSE`. One of ethlambda did so about once a second for hours.
const MOST_GLIMPSES: u64 = 3;
const GLIMPSE: u64 = SECOND;

/// With more handshakes over QUIC than this at once, new clients have to come back with a
/// token, which proves that they are at their address (RFC 9000, section 8.1).
const MOST_HANDSHAKES: usize = 16;
const GREETING: u64 = 20 * SECOND;

/// How long the next part of an answer may take.
const PATIENCE: u64 = 10 * SECOND;

/// How often nodes are asked for their status, and how often for a sign of life.
const STATUS_TIME: u64 = MINUTE;
/// The same while this node lacks the block of the last slot, as others may know a newer one
/// that came by while it wasn't in the gossip yet. Lighthouse answers 5 in 15 seconds.
const SOON_STATUS_TIME: u64 = 5 * SECOND;
const PING_TIME: u64 = 20 * SECOND;

/// How often this node looks for others to dial while hardly any is here.
const HASTE: u64 = 100;

/// The log says why a node left, if it was here for less than this.
const SHORT_STAY: u64 = 10_000;

/// How long a goodbye may take to get there.
const FAREWELL: u64 = SECOND;

const HEARTBEAT: u64 = 700;

/// How long the network's thread sleeps at most while nothing comes and no timer is due, in
/// milliseconds. Discovery and the requests that wait have timers so fine, and other timers
/// tell when they are due.
const REST: u64 = 100;

/// How many connections that came may wait for the network's thread. The others wait in
/// Linux.
const MOST_ARRIVING: usize = 64;

/// How often the chain hears how many nodes are in each subnet.
const COUNT_TIME: u64 = 10 * SECOND;

/// How often to say goodbye to nodes if there are too many, as Lighthouse and Lodestar do;
/// how long a node is here before it may have to go; and how long it isn't dialed again
/// then, as in Prysm and Lodestar.
const PRUNE_TIME: u64 = 30 * SECOND;
const GRACE: u64 = MINUTE;
const PRUNED_REST: u64 = 5 * MINUTE;

/// How many messages may wait for a verdict, and how many bytes they may have together.
/// Others are dropped then, and can come again. Each can have 10 MiB, though it takes less
/// than half a megabyte on the network. Neither one node nor the messages that aren't of
/// blocks can take all of this.
const MOST_PENDING: usize = 2048;
const MOST_PENDING_BYTES: usize = 256 << 20;

/// For how many epochs before a change and after it the topics of both forks are joined.
const EARLY: u64 = 1;
const LATE: u64 = 2;

/// How many more nodes than usual are taken in if they are in a subnet that lacks some.
const EXTRA: usize = 8;

const NO_ROOT: Root = [0; 32];

pub struct Settings {
    pub clock: Clock,
    /// The node's secret key, and the number of its first record and of its first metadata
    /// in this run.
    pub secret: [u8; 32],
    pub sequence: u64,
    pub tcp: u16,
    pub udp: u16,
    /// The UDP port of QUIC, unless it is off.
    pub quic: Option<u16>,
    /// Where to listen: `::` for all addresses of both families.
    pub listen: IpAddr,
    /// The addresses that others can reach this node at, if the user knows them.
    pub ip: Option<Ipv4Addr>,
    pub ip6: Option<Ipv6Addr>,
    pub bootnodes: Vec<Record>,
    /// How often others may call. Tests have limits of their own, as they are all on this machine.
    pub limits: CallLimits,
    /// How many nodes to be connected with.
    pub target: usize,
    /// How many custody groups this node keeps, as it tells others.
    pub groups: u64,
    /// Where the router's mappings are told, if ports are mapped.
    pub outside: Option<Queue<Outside>>,
}

/// Where the network's thread hears from the others, and where it tells them.
pub struct Queues {
    pub orders: Queue<Order>,
    pub events: Queue<Event>,
    pub contacts: Vec<Queue<Contact>>,
    pub dialed: Queue<(Contact, Option<TcpStream>)>,
}

/// Random bytes from Linux.
pub struct Random(File);

impl Random {
    pub fn new() -> Result<Random, String> {
        match File::open("/dev/urandom") {
            Ok(file) => Ok(Random(file)),
            Err(error) => Err(format!("/dev/urandom: {error}")),
        }
    }

    pub fn take(&mut self) -> Result<[u8; 32], String> {
        let mut bytes = [0; 32];
        match self.0.read_exact(&mut bytes) {
            Ok(()) => Ok(bytes),
            Err(error) => Err(format!("/dev/urandom: {error}")),
        }
    }

    fn entropy(&mut self) -> Result<Entropy, String> {
        Ok(Entropy {
            secret: self.take()?,
            ephemeral: self.take()?,
            mask: self.take()?,
        })
    }
}

/// The name of a node for custody, from the one that it has for libp2p. Only the names of
/// secp256k1 keys have the key in them.
pub fn custody_name(name: &PeerId) -> Option<Root> {
    let short = name.as_bytes().last_chunk::<33>()?;
    Some(node_id(&expand(short)?))
}

/// The columns that are a node's part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// Those without which it takes no block, or from Gloas on no payload.
    pub checked: Vec<u64>,
    /// Those of them that it saves and has for others.
    pub kept: Vec<u64>,
}

impl Share {
    /// The columns of a node that keeps as many custody groups. Of each block it checks at
    /// least those of `SAMPLES_PER_SLOT` groups (Fulu, `das-core.md`), which is more than it
    /// has to keep.
    pub fn new(s: &Spec, name: &Root, groups: u64) -> Share {
        Share {
            checked: custody_columns(s, name, groups.max(s.samples_per_slot)),
            kept: custody_columns(s, name, groups),
        }
    }

    /// Leaves out what was only needed to check a block. Before Fulu, a block comes with its
    /// blobs, and all of them are kept.
    pub fn drop_unkept(&self, s: &Spec, data: &mut Vec<(u64, Vec<u8>)>) {
        if s.has(Fork::Fulu) {
            data.retain(|(column, _)| self.kept.contains(column));
        }
    }
}

/// The columns of a node's first custody groups.
pub fn custody_columns(s: &Spec, name: &Root, groups: u64) -> Vec<u64> {
    let mut columns = Vec::new();
    for group in custody_groups(s, name, groups).unwrap_or_default() {
        for column in columns_of_group(s, group).unwrap_or_default() {
            columns.push(column);
        }
    }
    columns
}

/// Subnets in words, for the log.
fn describe(subnets: Subnets) -> String {
    let mut words = Vec::new();
    for topic in subnets.topics() {
        words.push(match topic {
            Topic::Vote(subnet) => format!("votes {subnet}"),
            Topic::SyncMessage(subnet) => format!("sync {subnet}"),
            Topic::Column(subnet) => format!("columns {subnet}"),
            _ => continue,
        });
    }
    let count = words.len();
    words.truncate(8);
    let mut text = words.join(", ");
    if count > 8 {
        text += &format!(" and {} more", count.saturating_sub(8));
    }
    text
}

/// The subnets that a node says to be in.
fn subnets_of(contact: &Contact) -> Subnets {
    Subnets {
        votes: contact.votes,
        sync: contact.sync,
        columns: contact.columns,
    }
}

/// What a goodbye means, if it isn't an everyday one.
fn meaning(code: u64) -> Option<&'static str> {
    match code {
        goodbye::SHUTDOWN | goodbye::TOO_MANY_PEERS => None,
        goodbye::OTHER_NETWORK | goodbye::CANT_VERIFY_NETWORK => Some("another network"),
        goodbye::FAULT => Some("a fault"),
        goodbye::BAD_SCORE => Some("a bad score"),
        goodbye::BANNED | goodbye::BANNED_ADDRESS => Some("a ban"),
        _ => Some("an unknown reason"),
    }
}

/// For how long to leave a node alone that says goodbye.
fn rest_after(code: u64) -> u64 {
    match code {
        goodbye::SHUTDOWN => 10 * MINUTE,
        goodbye::TOO_MANY_PEERS => 5 * MINUTE,
        goodbye::OTHER_NETWORK | goodbye::CANT_VERIFY_NETWORK => 24 * HOUR,
        goodbye::BANNED | goodbye::BANNED_ADDRESS => 2 * HOUR,
        // A bad score may only mean that the network was cut between the two for a while.
        _ => 10 * MINUTE,
    }
}

fn old_status(status: &StatusV2) -> StatusV1 {
    StatusV1 {
        fork_digest: status.fork_digest,
        finalized_root: status.finalized_root,
        finalized_epoch: status.finalized_epoch,
        head_root: status.head_root,
        head_slot: status.head_slot,
    }
}

/// Older nodes don't say since when they have blocks.
fn new_status(status: &StatusV1) -> StatusV2 {
    StatusV2 {
        fork_digest: status.fork_digest,
        finalized_root: status.finalized_root,
        finalized_epoch: status.finalized_epoch,
        head_root: status.head_root,
        head_slot: status.head_slot,
        earliest_available_slot: 0,
    }
}

struct Network {
    clock: Clock,
    /// The rules of now.
    s: Spec,
    /// Those for gossip.
    rules: Beacon,
    epoch: u64,
    key: SecretKey,
    /// The node's name for discovery, which decides about its subnets.
    name: Root,
    random: Random,
    /// Random bytes for the next answer to a datagram that belongs to no connection.
    chance: [u8; 32],
    place: Place,
    /// The subnets that validators here need.
    needed: Subnets,
    /// The last epoch in which the log says that a message of this node had no takers.
    warned: Option<u64>,
    target: usize,
    finder: Finder,
    journal: Journal,
    book: Book,
    /// Who has called lately, over TCP and QUIC.
    visitors: Calls,
    gossip: Gossipsub,
    calls: Vec<Call>,
    /// How many connections there were.
    count: u64,
    queues: Queues,
    /// Whose turn it is to dial, and how many are dialing.
    turn: usize,
    dialing: usize,
    /// How long to wait between two lookups.
    lookup_time: u64,
    /// The search for nodes in subnets that lack them, and how many lookups it has now.
    search: Search,
    searches: usize,
    status: Option<StatusV2>,
    follows: bool,
    columns: Share,
    /// The last record that the chain was told.
    record: String,
    /// The UDP socket of QUIC, unless QUIC is off.
    quic: Option<Quic>,
    /// The nodes whose QUIC didn't answer, and until when they are dialed over TCP only.
    without_quic: Vec<(PeerId, u64)>,
    /// The addresses over QUIC of nodes that dialed but weren't let in, and until when no
    /// new connection from there is looked at, unless the node would be let in again.
    turned_away: Vec<(SocketAddr, PeerId, u64)>,
    /// The addresses over QUIC of nodes that dialed and hung up at once: how many times in a
    /// row, and until when that counts.
    glimpses: Vec<(SocketAddr, u64, u64)>,
    /// What the router passes on to this node, when it says.
    outside: Option<Queue<Outside>>,
    /// What all that comes rings: orders, dialed and accepted connections, what comes over
    /// them, and datagrams.
    bell: Bell,
    /// The connections that came over TCP.
    door: Door,
    /// The families that the sockets take, and those in which this node reaches others.
    taken: Families,
    reached: Families,
    /// Whether the user gave the address of IPv6, and when to look at this machine's next.
    keeps_ip6: bool,
    next_ip6: u64,
}

/// Runs the network until the chain's thread is gone.
pub fn run(settings: Settings, queues: Queues) {
    let events = queues.events.other_end();
    if let Err(reason) = start(settings, queues) {
        events.put(Event::Failed(reason));
    }
}

fn start(settings: Settings, queues: Queues) -> Result<(), String> {
    let mut random = Random::new()?;
    let key = SecretKey::new(&settings.secret, &random.take()?)
        .ok_or_else(|| "the node's key isn't in the range for keys".to_string())?;
    let now = milliseconds();
    let clock = settings.clock;
    let epoch = clock.epoch(now);
    let s = clock.rules(now);
    let times = gossipsub::Clock {
        slot: s.slot_duration_ms,
        slots_per_epoch: s.slots_per_epoch,
    };
    let name = custody_name(&key.public().peer_id())
        .ok_or_else(|| "the node's key has no name".to_string())?;
    let columns = Share::new(&s, &name, settings.groups);
    // The network's thread sleeps until one of these rings it, or a timer is due.
    let bell = queues.orders.bell();
    queues.dialed.ring(&bell);
    let (discovery, families) = listen::udp(settings.listen, settings.udp)
        .map_err(|error| format!("UDP port {}: {error}", settings.udp))?;
    let (listener, mut taken) = listen::tcp(settings.listen, settings.tcp)
        .map_err(|error| format!("TCP port {}: {error}", settings.tcp))?;
    let door = Door::open(listener, &bell, MOST_ARRIVING)
        .map_err(|error| format!("TCP port {}: {error}", settings.tcp))?;
    let quic = match settings.quic {
        Some(port) => Some(Quic::open(settings.listen, port, &key, &mut random, &bell)?),
        None => None,
    };
    // A family is there if all sockets take it.
    taken.v4 = taken.v4 && families.v4;
    taken.v6 = taken.v6 && families.v6;
    if let Some(quic) = &quic {
        taken.v4 = taken.v4 && quic.families.v4;
        taken.v6 = taken.v6 && quic.families.v6;
    }
    let mut reached = listen::reachable(taken);
    // A family of an address that the user gives is reached, as on a private network
    // without a way to the internet.
    reached.v4 = reached.v4 || (taken.v4 && settings.ip.is_some());
    reached.v6 = reached.v6 || (taken.v6 && settings.ip6.is_some());
    let ip6 = match settings.ip6 {
        Some(ip) => Some(ip),
        None if reached.v6 => listen::public6(),
        None => None,
    };
    let place = Place {
        sequence: settings.sequence,
        subnets: Subnets {
            votes: long_lived(&s, &name, epoch),
            sync: 0,
            columns: 0,
        },
        groups: settings.groups,
        ip: settings.ip,
        ip6,
        v4: taken.v4,
        v6: reached.v6,
        tcp: settings.tcp,
        udp: settings.udp,
        quic: settings.quic,
        outside: None,
    };
    let card = place.card(&clock, epoch);
    let bootnodes = settings.bootnodes;
    let mut book = Book::new();
    for record in &bootnodes {
        if let Some(contact) = contact(&s, record, card.fork.digest) {
            // The user has named these, so they count as much as those that have answered.
            book.meet(contact, true, now);
        }
    }
    let finder = Finder::new(
        &settings.secret,
        &random.take()?,
        settings.sequence,
        &card,
        bootnodes,
        discovery,
        families,
        reached,
        settings.ip.is_none() && settings.ip6.is_none(),
        &bell,
    )?;
    log(&format!("This node is {}", key.public().peer_id().text()));
    log(&format!(
        "It listens over {}, and dials over {}",
        taken.text(),
        reached.text()
    ));
    log(&format!("Its record is {}", finder.text()));
    let mut config = gossipsub::Config::ethereum(&times);
    // A block that comes late loses its votes, so this node's own messages take no detour.
    config.flood_publish = true;
    config.most_pending = MOST_PENDING;
    config.most_pending_bytes = MOST_PENDING_BYTES;
    let gossip = Gossipsub::new(config, &random.take()?, now);
    let mut network = Network {
        rules: Beacon::new(&clock, epoch),
        clock,
        s,
        epoch,
        key,
        name,
        chance: random.take()?,
        random,
        place,
        needed: Subnets::NONE,
        warned: None,
        target: settings.target,
        finder,
        journal: Journal::new(),
        book,
        visitors: Calls::new(settings.limits),
        gossip,
        calls: Vec::new(),
        count: 0,
        queues,
        turn: 0,
        dialing: 0,
        lookup_time: SOON,
        search: Search::new(),
        searches: 0,
        status: None,
        follows: false,
        columns,
        record: String::new(),
        quic,
        without_quic: Vec::new(),
        turned_away: Vec::new(),
        glimpses: Vec::new(),
        outside: settings.outside,
        bell,
        door,
        taken,
        reached,
        keeps_ip6: settings.ip6.is_some(),
        next_ip6: now.saturating_add(IP6_CHECK),
    };
    network.tell(Event::MetaData(network.place.metadata()));
    // Discovery's packets and QUIC's datagrams are read on threads of their own.
    let finding = network.finder.reader(&network.random.take()?);
    let reading = network.quic.as_ref().map(Quic::reader);
    let run = move || both(move || finding.run(), move || network.run(now)).1;
    match reading {
        Some(reader) => both(move || reader.run(), run).1,
        None => run(),
    }
}

impl Network {
    fn run(&mut self, start: u64) -> Result<(), String> {
        let mut buffer = vec![0; 1 << 16];
        let mut now = start;
        let mut next_beat = start;
        let mut next_second = start;
        let mut next_count = start;
        let mut next_prune = start.saturating_add(PRUNE_TIME);
        let mut next_look = start;
        loop {
            now = now.max(milliseconds());
            let Some(count) = self.take_orders(now) else {
                self.leave(now);
                return Ok(());
            };
            let mut is_idle = count == 0;
            // At once, since others leave a node whose status still has the old fork.
            self.follow_clock(now);
            self.accept(now)?;
            self.take_dialed(now)?;
            if self.take_datagrams(now)? {
                is_idle = false;
            }
            for (record, has_answered) in self.finder.run(now, self.lookup_time, self.searches) {
                if let Some(contact) = contact(&self.s, &record, self.clock.digest(self.epoch))
                    && contact.name != self.key.public().peer_id()
                {
                    self.book.meet(contact, has_answered, now);
                }
            }
            let micros = microseconds();
            for place in 0..self.calls.len() {
                let mut news = Vec::new();
                if let Some(call) = self.calls.get_mut(place) {
                    let root = self.clock.genesis_validators_root;
                    news = call.read(&self.s, root, &mut buffer);
                    for item in call.tick(&self.s, root, micros) {
                        news.push(item);
                    }
                }
                for item in news {
                    is_idle = false;
                    self.handle(place, item, now);
                }
            }
            if now >= next_beat {
                next_beat = now.saturating_add(HEARTBEAT);
                self.gossip.heartbeat(now);
            }
            if now >= next_second {
                // At the start, every other node helps.
                let is_alone = self.here() < FEW;
                next_second = now.saturating_add(if is_alone { HASTE } else { SECOND });
                self.look_for_nodes(now);
                if now >= next_look {
                    next_look = now.saturating_add(SECOND);
                    self.look_at_waiting(now);
                }
                self.journal.renew(now);
                self.take_outside();
                self.check_ip6(now);
                if now >= next_prune {
                    next_prune = now.saturating_add(PRUNE_TIME);
                    self.prune(now);
                }
                if now >= next_count {
                    next_count = now.saturating_add(COUNT_TIME);
                    self.count_subnet_peers();
                }
                let record = self.finder.text();
                if record != self.record {
                    self.record = record.clone();
                    self.tell(Event::Record(record));
                }
            }
            let status_time = if self.is_late(now) {
                SOON_STATUS_TIME
            } else {
                STATUS_TIME
            };
            for place in 0..self.calls.len() {
                self.look_after(place, status_time, now);
            }
            self.pass_gossip(now);
            self.check_unfinished(now);
            for call in self.calls.iter_mut() {
                if call.write() || call.has_input() {
                    is_idle = false;
                }
            }
            if self.send_datagrams() {
                is_idle = false;
            }
            self.clean(now);
            if is_idle {
                let now = milliseconds();
                let due = self.next_due(now, next_beat.min(next_second));
                // At least 1 ms, so that a timer that stays due can't keep the thread busy.
                self.bell.listen(due.saturating_sub(now).max(1));
            }
        }
    }

    /// When the next timer is due, in milliseconds, if one is due before `due`, and `REST`
    /// from now at the latest.
    fn next_due(&self, now: u64, due: u64) -> u64 {
        let mut due = due
            .min(now.saturating_add(REST))
            .min(self.finder.next_tick())
            .min(self.clock.next_epoch(now));
        for call in &self.calls {
            if let Some(time) = call.next_due() {
                due = due.min(time);
            }
        }
        due
    }

    fn tell(&self, event: Event) {
        self.queues.events.put(event);
    }

    /// Does what the chain wants. Gives how much that was, or nothing if the chain's
    /// thread is gone.
    fn take_orders(&mut self, now: u64) -> Option<usize> {
        if self.queues.orders.is_alone() {
            return None;
        }
        let orders = self.queues.orders.take();
        let count = orders.len();
        for order in orders {
            match order {
                Order::Status(status) => self.status = Some(status),
                Order::Follow(follows) => {
                    if follows != self.follows {
                        self.follows = follows;
                        self.join_topics(now);
                    }
                }
                Order::Ask(ask) => self.ask(ask, now),
                Order::Publish { topic, epoch, data } => self.publish(topic, epoch, &data, now),
                Order::Subnets { votes, sync } => {
                    let sync = sync & 0xf;
                    let needed = Subnets {
                        votes,
                        sync,
                        columns: 0,
                    };
                    if needed != self.needed {
                        self.needed = needed;
                        self.change_subnets();
                        self.join_topics(now);
                    }
                }
                Order::Custody(groups) => self.keep_groups(groups, now),
                Order::Verdict(id, verdict) => self.gossip.report(&id, verdict, now),
                Order::Blame(number, fault) => {
                    if let Some(place) = self.place(number) {
                        self.blame(place, fault, now);
                    }
                }
                Order::Answer {
                    peer,
                    stream,
                    chunks,
                } => {
                    if let Some(place) = self.place(peer)
                        && let Some(call) = self.calls.get_mut(place)
                    {
                        call.preparing.retain(|answer| answer.stream != stream);
                        for chunk in &chunks {
                            call.link.send(stream, chunk);
                        }
                        call.link.finish(stream);
                    }
                }
            }
        }
        Some(count)
    }

    fn place(&self, number: u64) -> Option<usize> {
        self.calls.iter().position(|call| call.number == number)
    }

    fn accept(&mut self, now: u64) -> Result<(), String> {
        while let Some(socket) = self.door.take() {
            self.add(socket, Side::Accepted, now)?;
        }
        Ok(())
    }

    fn take_dialed(&mut self, now: u64) -> Result<(), String> {
        for (contact, socket) in self.queues.dialed.take() {
            self.dialing = self.dialing.saturating_sub(1);
            match socket {
                Some(socket) => self.add(socket, Side::Dialed(Some(contact.name)), now)?,
                None => self.book.miss(&contact.name, now),
            }
        }
        Ok(())
    }

    fn add(&mut self, socket: TcpStream, side: Side, now: u64) -> Result<(), String> {
        let has_room = match side {
            Side::Dialed(_) => self.proved() < self.most_with_dialed(),
            Side::Accepted => match socket.peer_addr() {
                Ok(from) => self.lets_in(&ip_bytes(listen::canonical(from).ip()), now),
                Err(_) => false,
            },
        };
        if !has_room {
            return Ok(());
        }
        let entropy = self.random.entropy()?;
        self.count = self.count.saturating_add(1);
        let call = Call::new(
            &self.s, self.count, socket, side, &self.key, &entropy, now, &self.bell,
        );
        if let Some(call) = call {
            self.calls.push(call);
        }
        Ok(())
    }

    /// Whether a connection may come from `ip`, which is proved, and room for it. This is asked
    /// before any key is used.
    fn lets_in(&mut self, ip: &[u8], now: u64) -> bool {
        self.visitors.allows(ip, now) && self.make_room(ip) && self.visitors.takes(ip, now)
    }

    /// The subnets of each node that is on the same chain.
    fn others(&self) -> Vec<Subnets> {
        let digest = self.clock.digest(self.epoch);
        let mut others = Vec::new();
        for call in &self.calls {
            if call.status.is_some() && call.closes_at.is_none() {
                others.push(call.joined.at(digest));
            }
        }
        others
    }

    /// The subnets in which this node needs others and has too few. While it catches up, it
    /// needs nobody's votes, but it can't add a block without the columns that it keeps, and
    /// most nodes have only a few of them.
    fn lacking(&self) -> Subnets {
        let wanted = if self.follows {
            self.wanted()
        } else {
            self.wanted().only_columns()
        };
        wanted.lacking(&self.others())
    }

    /// Tells the chain how many nodes are in each subnet.
    fn count_subnet_peers(&self) {
        let all = Subnets {
            votes: u64::MAX,
            sync: 0xf,
            columns: u128::MAX,
        };
        let others = self.others();
        let mut counts = Vec::new();
        for topic in all.topics() {
            let one = Subnets::of(topic);
            let count = others.iter().filter(|other| other.shares(one)).count();
            counts.push((topic, count));
        }
        self.tell(Event::SubnetPeers(counts));
    }

    /// The subnets in which this node needs others: of the columns that it checks, too.
    fn wanted(&self) -> Subnets {
        let mut wanted = self.place.subnets.with(self.needed);
        if self.s.has(Fork::Fulu) {
            let count = self.s.data_column_sidecar_subnet_count;
            wanted = wanted.with(Subnets::of_columns(&self.columns.checked, count));
        }
        wanted
    }

    /// How many nodes may be here, with those that have called by themselves.
    fn most(&self) -> usize {
        self.target.saturating_add(self.target / 5)
    }

    /// Dials nodes if some are missing, and sees to it that more are found.
    fn look_for_nodes(&mut self, now: u64) {
        let lacking = self.lacking();
        let all = self.here().saturating_add(self.dialing);
        let dialed = self
            .calls
            .iter()
            .filter(|call| call.dialed.is_some())
            .count();
        let room = self.most().saturating_add(EXTRA);
        let (most, any) = prune::to_dial(all, self.dialing > 0, dialed, self.target, room);
        // Before dialing, as those that are dialed can't be dialed again for a while.
        let missing = self.missing(lacking, now);
        if !lacking.is_empty() {
            self.dial(now, most, &|contact| lacking.shares(subnets_of(contact)));
        }
        self.dial(now, any, &|_| true);
        let bits = (missing.votes, missing.sync, missing.columns);
        let was_on = self.search.is_on(now);
        self.searches = self.search.lookups(now, bits);
        if self.searches > 0 && !was_on {
            log(&format!(
                "Looks for nodes in subnets: {}",
                describe(missing)
            ));
        }
        self.lookup_time = if self.here() < self.target {
            SOON
        } else if !lacking.is_empty() || prune::has_few_dialed(dialed, self.target) {
            SOME_TIME
        } else {
            LATER
        };
    }

    /// The subnets that lack nodes, and of which too few are known that could be dialed.
    fn missing(&mut self, lacking: Subnets, now: u64) -> Subnets {
        let mut missing = Subnets::NONE;
        for topic in lacking.topics() {
            let one = Subnets::of(topic);
            let free = self
                .book
                .free(now, FEW, &|contact| one.shares(subnets_of(contact)));
            if free < FEW {
                missing = missing.with(one);
            }
        }
        missing
    }

    /// Dials nodes that suit until there are `most`.
    fn dial(&mut self, now: u64, most: usize, suits: &impl Fn(&Contact) -> bool) {
        let is_ready = self.status.is_some() && !self.queues.contacts.is_empty();
        let all = self.here().saturating_add(self.dialing);
        let free = self.queues.contacts.len().saturating_mul(2);
        let count = most
            .saturating_sub(all)
            .min(free.saturating_sub(self.dialing));
        if !is_ready || count == 0 {
            return;
        }
        for contact in self.book.to_dial(now, count, suits) {
            let contact = self.ordered(contact);
            if contact.quic != 0 && self.quic.is_some() && !self.lacks_quic(&contact.name, now) {
                // Like the other clients, QUIC first, and TCP if it doesn't answer.
                if let Err(contact) = self.dial_quic(contact, now) {
                    self.dial_tcp(contact);
                }
            } else {
                self.dial_tcp(contact);
            }
        }
    }

    /// A node with its address of IPv6 first if this node reaches nobody over IPv4, and
    /// without an address of a family that the sockets don't take.
    fn ordered(&self, mut contact: Contact) -> Contact {
        let Some(other) = contact.elsewhere.take() else {
            return contact;
        };
        let (first, second) = if !self.reached.v4 && contact.ip.len() == 4 {
            let first = Elsewhere {
                ip: std::mem::take(&mut contact.ip),
                port: contact.port,
                quic: contact.quic,
            };
            contact.ip = other.ip;
            contact.port = other.port;
            contact.quic = other.quic;
            (contact, first)
        } else {
            (contact, other)
        };
        let mut contact = first;
        let takes = if second.ip.len() == 16 {
            self.taken.v6
        } else {
            self.taken.v4
        };
        if takes {
            contact.elsewhere = Some(second);
        }
        contact
    }

    /// Hands a node to the threads that dial over TCP.
    fn dial_tcp(&mut self, contact: Contact) {
        self.turn = self.turn.wrapping_add(1);
        let turn = self.turn.checked_rem(self.queues.contacts.len());
        if let Some(dialer) = turn.and_then(|turn| self.queues.contacts.get(turn)) {
            dialer.put(contact);
            self.dialing = self.dialing.saturating_add(1);
        } else {
            self.book.miss(&contact.name, milliseconds());
        }
    }

    /// Dials a node over QUIC. Gives the contact back if that can't be tried.
    #[allow(clippy::result_large_err)]
    fn dial_quic(&mut self, contact: Contact, now: u64) -> Result<(), Contact> {
        let Some(ip) = dialers::ip_address(&contact.ip) else {
            return Err(contact);
        };
        let takes = match &self.quic {
            Some(quic) => quic.takes(ip),
            None => false,
        };
        if !takes {
            return Err(contact);
        }
        let to = SocketAddr::new(ip, contact.quic);
        let most = self.most_with_dialed();
        let made = match (
            udp::new_cid(&mut self.random),
            udp::new_cid(&mut self.random),
            udp::entropy(&mut self.random),
        ) {
            (Ok(local), Ok(remote), Ok(entropy)) => Some((local, remote, entropy)),
            _ => None,
        };
        let (Some((local, remote, entropy)), Some(quic)) = (made, &mut self.quic) else {
            return Err(contact);
        };
        let connection = p2p_quic::Connection::dial(
            &quic.identity,
            Some(contact.name),
            &entropy,
            Link::protocols(&self.s),
            udp::config_for(most),
            local,
            remote,
            microseconds(),
        );
        let Some(connection) = connection else {
            return Err(contact);
        };
        let number = self.count.saturating_add(1);
        if !quic.endpoint.add(local, number) {
            return Err(contact);
        }
        self.count = number;
        let side = Side::Dialed(Some(contact.name));
        let mut call = Call::quic(&self.s, number, connection, to, side, &self.key, now);
        call.fallback = Some(contact);
        self.calls.push(call);
        Ok(())
    }

    /// Whether a node's QUIC didn't answer a short while ago.
    fn lacks_quic(&self, name: &PeerId, now: u64) -> bool {
        for (other, until) in &self.without_quic {
            if other == name && *until > now {
                return true;
            }
        }
        false
    }

    fn note_without_quic(&mut self, name: PeerId, now: u64) {
        let all = std::mem::take(&mut self.without_quic);
        for (other, until) in all {
            if other != name && until > now && self.without_quic.len() < MOST_WITHOUT_QUIC {
                self.without_quic.push((other, until));
            }
        }
        if self.without_quic.len() < MOST_WITHOUT_QUIC {
            self.without_quic
                .push((name, now.saturating_add(QUIC_REST)));
        }
    }

    /// Whether a node that wasn't let in dialed from this address a short while ago, and
    /// wouldn't be let in now either, or one that hung up at once each time.
    fn is_turned_away(&self, from: SocketAddr, now: u64) -> bool {
        for (address, times, until) in &self.glimpses {
            if *address == from && *until > now && *times >= MOST_GLIMPSES {
                return true;
            }
        }
        for (address, name, until) in &self.turned_away {
            if *address == from && *until > now && !self.book.lets_in(name, now) {
                return true;
            }
        }
        false
    }

    /// A node that dialed over QUIC isn't let in. Without this, it could dial again at
    /// once, and each handshake costs about 2 ms of CPU.
    fn turn_away(&mut self, from: SocketAddr, name: PeerId, now: u64) {
        let all = std::mem::take(&mut self.turned_away);
        for (address, other, until) in all {
            if address != from && until > now && self.turned_away.len() < MOST_TURNED_AWAY {
                self.turned_away.push((address, other, until));
            }
        }
        if self.turned_away.len() < MOST_TURNED_AWAY {
            self.turned_away
                .push((from, name, now.saturating_add(AWAY_REST)));
        }
    }

    /// A node that dialed over QUIC from this address has left. `stayed` says how long after.
    fn note_stay(&mut self, from: SocketAddr, stayed: u64, now: u64) {
        let mut times = 0u64;
        let all = std::mem::take(&mut self.glimpses);
        for (address, seen, until) in all {
            if until <= now {
                continue;
            }
            if address == from {
                times = seen;
            } else if self.glimpses.len() < MOST_TURNED_AWAY {
                self.glimpses.push((address, seen, until));
            }
        }
        if stayed < GLIMPSE && self.glimpses.len() < MOST_TURNED_AWAY {
            let until = now.saturating_add(AWAY_REST);
            self.glimpses.push((from, times.saturating_add(1), until));
        }
    }

    /// Takes in the datagrams that have come over QUIC. Gives whether there were any.
    fn take_datagrams(&mut self, now: u64) -> Result<bool, String> {
        let arrived = match &self.quic {
            Some(quic) => quic.take(),
            None => Vec::new(),
        };
        let has_some = !arrived.is_empty();
        let mut handshakes = self.quic_handshakes();
        let has_room = self.proved() < self.most_calls();
        // Only answers have some of it in them. So the next datagram gets the same as long as
        // there was none, and the system is asked for more only after one.
        let mut random = self.chance;
        for (datagram, from) in arrived {
            let datagram = datagram.as_slice();
            let micros = microseconds();
            let Some(quic) = &self.quic else {
                break;
            };
            let address = address_bytes(from);
            // Only packets with a long header can begin a connection.
            let may_begin = datagram.first().is_some_and(|first| first & 0x80 != 0);
            let ip = if may_begin {
                ip_bytes(from.ip())
            } else {
                Vec::new()
            };
            let accepts = has_room
                && !self.is_turned_away(from, now)
                && (!may_begin || self.visitors.allows(&ip, now));
            // Whoever calls often has to prove its address, so that nobody can use up what
            // another one may do.
            let retries = handshakes >= MOST_HANDSHAKES
                || (may_begin && (self.is_crowded(&ip) || !self.visitors.trusts(&ip, now)));
            match quic
                .endpoint
                .route(datagram, &address, micros, &random, accepts, retries)
            {
                Route::To(number) => {
                    let Some(place) = self.place(number) else {
                        continue;
                    };
                    let mut news = Vec::new();
                    if let Some(call) = self.calls.get_mut(place) {
                        // Only from where it is, as this side doesn't let connections move.
                        if call.quic_address() == Some(from) {
                            let root = self.clock.genesis_validators_root;
                            news = call.take_datagram(&self.s, root, datagram, micros);
                        }
                    }
                    for item in news {
                        self.handle(place, item, now);
                    }
                }
                Route::New(accepted) => {
                    handshakes = handshakes.saturating_add(1);
                    let datagram = datagram.to_vec();
                    self.accept_quic(&accepted, from, &datagram, now)?;
                }
                Route::Answer(answer) => {
                    quic.send(&answer, from);
                    random = self.random.take()?;
                    self.chance = random;
                }
                Route::Drop => {}
            }
        }
        Ok(has_some)
    }

    /// Lets in a node that dials over QUIC, with its first datagram.
    fn accept_quic(
        &mut self,
        accepted: &Accepted,
        from: SocketAddr,
        datagram: &[u8],
        now: u64,
    ) -> Result<(), String> {
        let ip = ip_bytes(from.ip());
        let has_room = if accepted.validated {
            self.lets_in(&ip, now)
        } else {
            self.make_room(&ip)
        };
        if !has_room {
            return Ok(());
        }
        if !accepted.validated {
            self.visitors.trust(&ip, now);
        }
        let most = self.most_with_dialed();
        let local = udp::new_cid(&mut self.random)?;
        let entropy = udp::entropy(&mut self.random)?;
        let micros = microseconds();
        let Some(quic) = &mut self.quic else {
            return Ok(());
        };
        let token = quic.endpoint.reset_token(&local);
        let connection = p2p_quic::Connection::accept(
            &quic.identity,
            &entropy,
            Link::protocols(&self.s),
            udp::config_for(most),
            accepted,
            local,
            token,
            micros,
        );
        let Some(connection) = connection else {
            return Ok(());
        };
        let number = self.count.saturating_add(1);
        if !quic.endpoint.add(local, number) || !quic.endpoint.add(accepted.dcid, number) {
            quic.endpoint.remove(number);
            return Ok(());
        }
        self.count = number;
        let mut call = Call::quic(
            &self.s,
            number,
            connection,
            from,
            Side::Accepted,
            &self.key,
            now,
        );
        let root = self.clock.genesis_validators_root;
        call.is_counted = accepted.validated;
        let news = call.take_datagram(&self.s, root, datagram, micros);
        self.calls.push(call);
        let place = self.calls.len().saturating_sub(1);
        for item in news {
            self.handle(place, item, now);
        }
        Ok(())
    }

    /// How many connections over QUIC haven't proved who is on the other side yet.
    fn quic_handshakes(&self) -> usize {
        let mut count = 0usize;
        for call in &self.calls {
            if call.name.is_none() && call.quic_address().is_some() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// How many connections there may be, with those that are told to go.
    fn most_calls(&self) -> usize {
        self.target.saturating_mul(2).saturating_add(16)
    }

    /// The same with those that this node dials. For them, a fifth of the target is kept, so that
    /// others can't keep it from finding honest nodes by itself.
    fn most_with_dialed(&self) -> usize {
        self.most_calls()
            .saturating_add(prune::to_keep(self.target).max(EXTRA))
    }

    /// Sends what the connections over QUIC have for the other nodes. Gives whether there
    /// was anything.
    fn send_datagrams(&mut self) -> bool {
        let Some(quic) = &self.quic else {
            return false;
        };
        let micros = microseconds();
        let mut has_sent = false;
        for call in self.calls.iter_mut() {
            if let Some(to) = call.quic_address() {
                for datagram in call.transmit(micros) {
                    quic.send(&datagram, to);
                    has_sent = true;
                }
            }
        }
        has_sent
    }

    /// Tells others and the chain if this node's subnets are new.
    fn change_subnets(&mut self) {
        let subnets = Subnets {
            votes: long_lived(&self.s, &self.name, self.epoch),
            sync: if self.s.has(Fork::Izar) {
                0
            } else {
                self.needed.sync
            },
            columns: 0,
        };
        if self.place.change(subnets) {
            let card = self.place.card(&self.clock, self.epoch);
            self.finder.change(&card);
            self.tell(Event::MetaData(self.place.metadata()));
        }
    }

    /// Says goodbye to nodes beyond the target, but keeps the last ones of each subnet that
    /// this node needs. Only once it follows the chain: before, more nodes give more blocks.
    fn prune(&mut self, now: u64) {
        if !self.follows {
            return;
        }
        let digest = self.clock.digest(self.epoch);
        let mut places = Vec::new();
        let mut peers = Vec::new();
        for (place, call) in self.calls.iter().enumerate() {
            let Some(name) = call.name else {
                continue;
            };
            if call.status.is_none() || call.closes_at.is_some() {
                continue;
            }
            places.push(place);
            peers.push(prune::Peer {
                subnets: call.joined.at(digest),
                score: self.book.score(&name, now),
                is_dialed: call.dialed.is_some(),
                since: call.since,
                is_new: now.saturating_sub(call.since) < GRACE,
            });
        }
        let pruned = prune::to_prune(&peers, self.wanted(), self.target);
        if pruned.is_empty() {
            return;
        }
        log(&format!(
            "Says goodbye to {} of {} nodes, and keeps the last ones of each subnet",
            pruned.len(),
            peers.len()
        ));
        for index in pruned {
            if let Some(place) = places.get(index) {
                self.say_goodbye(*place, goodbye::TOO_MANY_PEERS, PRUNED_REST, now);
            }
        }
    }

    /// Puts this machine's address of IPv6 into the record if it changed, as a temporary
    /// address does every day (RFC 8981).
    fn check_ip6(&mut self, now: u64) {
        if self.keeps_ip6 || !self.place.v6 || now < self.next_ip6 {
            return;
        }
        self.next_ip6 = now.saturating_add(IP6_CHECK);
        let ip6 = listen::public6();
        if ip6.is_some() && ip6 != self.place.ip6 {
            self.place.ip6 = ip6;
            let card = self.place.card(&self.clock, self.epoch);
            self.finder.change(&card);
        }
    }

    /// Puts what the router passes on into the record.
    fn take_outside(&mut self) {
        let Some(queue) = &self.outside else {
            return;
        };
        if let Some(outside) = queue.take().last()
            && self.place.outside != Some(*outside)
        {
            self.place.outside = Some(*outside);
            let card = self.place.card(&self.clock, self.epoch);
            self.finder.change(&card);
        }
    }

    /// Keeps more custody groups, and tells others so: in the record, in the metadata, and
    /// by joining the topics of the new columns. Fewer are never kept.
    fn keep_groups(&mut self, groups: u64, now: u64) {
        let groups = groups.min(self.s.number_of_custody_groups);
        if groups <= self.place.groups {
            return;
        }
        log(&format!(
            "Keeps the columns of {groups} custody groups from now on, not {}",
            self.place.groups
        ));
        self.columns = Share::new(&self.s, &self.name, groups);
        self.place.groups = groups;
        self.place.sequence = self.place.sequence.saturating_add(1);
        let card = self.place.card(&self.clock, self.epoch);
        self.finder.change(&card);
        self.tell(Event::MetaData(self.place.metadata()));
        self.tell(Event::Columns(self.columns.clone()));
        self.join_topics(now);
    }

    /// Sends a message of this node's own. This also works for topics that it isn't in.
    fn publish(&mut self, topic: Topic, epoch: u64, data: &[u8], now: u64) {
        let digest = self.clock.digest(epoch);
        let name = topic.name(digest);
        let (packed, id) = pack(&name, data);
        // A message that has come from elsewhere already is on its way without this.
        self.gossip.publish(&name, &packed, &id, now);
        let one = Subnets::of(topic).without_columns();
        let mut has_takers = one.is_empty();
        for call in &self.calls {
            let joined = call.joined.at(digest);
            has_takers = has_takers || one.shares(joined);
        }
        if !has_takers && self.warned != Some(self.epoch) {
            self.warned = Some(self.epoch);
            log("Some votes get lost, as no node here is in their subnet");
        }
    }

    /// Moves on with the forks, by the clock.
    fn follow_clock(&mut self, now: u64) {
        let epoch = self.clock.epoch(now);
        if epoch != self.epoch {
            let is_changed = self.clock.digest(epoch) != self.clock.digest(self.epoch);
            self.epoch = epoch;
            self.s = self.clock.rules(now);
            self.rules = Beacon::new(&self.clock, epoch);
            if is_changed {
                log(&format!("The rules of {} apply now", self.s.fork.name()));
                let card = self.place.card(&self.clock, epoch);
                self.finder.change(&card);
                for place in 0..self.calls.len() {
                    if self
                        .calls
                        .get(place)
                        .is_some_and(|call| call.status.is_some() && !call.knows_groups)
                    {
                        self.ask_metadata(place, now);
                    }
                }
            }
            self.change_subnets();
            self.join_topics(now);
        }
    }

    fn join_topics(&mut self, now: u64) {
        let clock = gossipsub::Clock {
            slot: self.s.slot_duration_ms,
            slots_per_epoch: self.s.slots_per_epoch,
        };
        let mut names: Vec<(Vec<u8>, TopicConfig)> = Vec::new();
        if self.follows {
            for epoch in [
                self.epoch,
                self.epoch.saturating_add(EARLY),
                self.epoch.saturating_sub(LATE),
            ] {
                let fork = self.clock.spec.fork_at(epoch);
                let subnets = self.s.data_column_sidecar_subnet_count;
                let digest = self.clock.digest(epoch);
                let joined = self.place.subnets.with(self.needed);
                let s = self.clock.spec.at(fork);
                for topic in topics(fork, &self.columns.checked, subnets, joined) {
                    let name = topic.name(digest);
                    if !names.iter().any(|(known, _)| *known == name) {
                        names.push((name, rating(&s, topic, &clock)));
                    }
                }
            }
        }
        for name in self.gossip.subscriptions() {
            if !names.iter().any(|(wanted, _)| *wanted == name) {
                self.gossip.unsubscribe(&name, now);
            }
        }
        for (name, rating) in names {
            if !self.gossip.is_subscribed(&name) {
                self.gossip.subscribe(&name, rating, now);
            }
        }
    }

    /// What this node says that it has.
    fn our_status(&self) -> StatusV2 {
        let mut status = self.status.unwrap_or(StatusV2 {
            fork_digest: [0; 4],
            finalized_root: NO_ROOT,
            finalized_epoch: 0,
            head_root: NO_ROOT,
            head_slot: 0,
            earliest_available_slot: 0,
        });
        status.fork_digest = self.clock.digest(self.epoch);
        status
    }

    fn blame(&mut self, place: usize, fault: Fault, now: u64) {
        let Some(name) = self.calls.get(place).and_then(|call| call.name) else {
            return;
        };
        if self.book.blame(&name, fault, now) {
            self.say_goodbye(place, goodbye::BAD_SCORE, 10 * MINUTE, now);
        }
        let score = self.book.score(&name, now);
        self.gossip.rate(&name, score as f64);
    }

    /// Ends a connection, but tells the other side why.
    fn say_goodbye(&mut self, place: usize, code: u64, rest: u64, now: u64) {
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        if call.closes_at.is_some() {
            return;
        }
        if let (Some(name), Some(meaning)) = (&call.name, meaning(code)) {
            let line = format!("Leaves {}: {meaning}", name.text());
            self.journal.say(About::Nodes, &line);
        }
        call.rest = rest;
        call.closes_at = Some(now.saturating_add(FAREWELL));
        let until = now.saturating_add(PATIENCE);
        call.ask(Purpose::Goodbye, vec![Request::Goodbye(code)], until);
    }

    /// The program ends.
    fn leave(&mut self, now: u64) {
        for place in 0..self.calls.len() {
            self.say_goodbye(place, goodbye::SHUTDOWN, 0, now);
            if let Some(call) = self.calls.get_mut(place) {
                call.write();
            }
        }
        self.send_datagrams();
        pause(100);
    }

    fn ask_status(&mut self, place: usize, now: u64) {
        let ours = self.our_status();
        let versions = vec![
            Request::StatusV2(ours),
            Request::StatusV1(old_status(&ours)),
        ];
        if let Some(call) = self.calls.get_mut(place) {
            call.asked_status = now;
            call.ask(Purpose::Status, versions, now.saturating_add(PATIENCE));
        }
    }

    fn ask_metadata(&mut self, place: usize, now: u64) {
        let mut versions = Vec::new();
        if self.s.has(Fork::Izar) {
            versions.push(Request::MetaDataV4);
        }
        // A node may know already how many columns it will keep.
        if self.clock.spec.fork_at(u64::MAX - 1) >= Fork::Fulu {
            versions.push(Request::MetaDataV3);
        }
        versions.push(Request::MetaDataV2);
        if let Some(call) = self.calls.get_mut(place)
            && !call.is_asking(Purpose::Metadata)
        {
            call.ask(Purpose::Metadata, versions, now.saturating_add(PATIENCE));
        }
    }

    fn handle(&mut self, place: usize, news: News, now: u64) {
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        if call.closes_at.is_some() {
            return;
        }
        match news {
            News::Secured(name) => {
                call.name = Some(name);
                if !call.is_counted {
                    // The handshake has proved the address.
                    call.is_counted = true;
                    self.visitors.count(&call.ip, now);
                }
                call.has_arrived =
                    name != self.key.public().peer_id() && self.book.arrive(&name, now);
                if !call.has_arrived {
                    call.fail("it is here already, or isn't let in");
                    if call.dialed.is_none()
                        && let Some(from) = call.quic_address()
                    {
                        self.turn_away(from, name, now);
                    }
                } else if let Some(suite) = call.link.suite() {
                    let line = format!("{} is here over QUIC, with {suite}", name.text());
                    self.journal.say(About::Nodes, &line);
                }
            }
            News::Ready => {
                let is_dialed = call.dialed.is_some();
                let arrived = self.calls.iter().filter(|call| call.has_arrived).count();
                let extra = if is_dialed { EXTRA } else { 0 };
                if arrived > self.most().saturating_add(extra) {
                    self.say_goodbye(place, goodbye::TOO_MANY_PEERS, 0, now);
                } else if is_dialed {
                    self.ask_status(place, now);
                }
            }
            News::Identified(_) => {}
            News::Gossips(version) => {
                if let Some(name) = call.name {
                    let dialed = call.dialed.is_some();
                    // Nodes at one address share limits and lose score. Behind a private one there
                    // can be everybody, so there each node counts for itself.
                    let ip: &[u8] = if is_of_internet(&call.ip) {
                        &call.ip
                    } else {
                        &[]
                    };
                    self.gossip.connect(&name, version, dialed, ip, now);
                }
            }
            News::Rpc(rpc) => {
                if let Some(name) = call.name
                    && self.gossip.receive(&name, &rpc, &self.rules, now).is_err()
                {
                    call.fail("its gossip can't be read");
                    self.blame(place, Fault::Wrong, now);
                }
            }
            News::Asked(stream, request) => self.answer(place, stream, request, now),
            News::AskedBadly(_) => self.blame(place, Fault::Wrong, now),
            News::Chunk(number, chunk) => {
                if let Some(purpose) = call.extend(number, now.saturating_add(PATIENCE)) {
                    self.take_chunk(place, purpose, chunk, now);
                }
            }
            News::Answered(number) => {
                if let Some(purpose) = call.close(number) {
                    self.finish(place, purpose, true);
                }
            }
            News::Failed(number, reason) => {
                if let Some(purpose) = call.close(number) {
                    self.failed(place, purpose, Some(reason), now);
                }
            }
        }
    }

    /// Score a failed reply once. A late ping or status used to count
    /// both as a timeout and as a refusal to answer.
    fn failed(&mut self, place: usize, purpose: Purpose, reason: Option<Reason>, now: u64) {
        if let Some(fault) = request_fault(purpose, reason) {
            self.blame(place, fault, now);
        }
        self.finish(place, purpose, false);
    }

    fn finish(&mut self, place: usize, purpose: Purpose, is_good: bool) {
        if let Purpose::Chain(number) = purpose
            && let Some(call) = self.calls.get_mut(place)
        {
            if let Some(protocol) = call.protocol_of(number) {
                call.to_them.close(protocol);
            }
            self.tell(Event::End(number, is_good));
        }
    }

    fn take_chunk(&mut self, place: usize, purpose: Purpose, chunk: Chunk, now: u64) {
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        let from = call.number;
        match chunk {
            Chunk::Data(_, answer) => match answer {
                Answer::StatusV1(status) => self.meet(place, new_status(&status), now),
                Answer::StatusV2(status) => self.meet(place, status, now),
                Answer::Ping(number) => self.compare_metadata(place, number, now),
                Answer::MetaDataV2(data) => call.metadata = Some(data.seq_number),
                Answer::MetaDataV3(data) => {
                    self.note_metadata(place, data.seq_number, data.custody_group_count)
                }
                Answer::MetaDataV4(data) => {
                    self.note_metadata(place, data.seq_number, data.custody_group_count)
                }
                answer => {
                    if let Purpose::Chain(number) = purpose {
                        self.tell(Event::Part {
                            number,
                            from,
                            answer,
                        });
                    }
                }
            },
            Chunk::Error(code, _) => {
                if let Purpose::Chain(number) = purpose {
                    if code == Code::RateLimited
                        && let Some(protocol) = call.protocol_of(number)
                    {
                        call.to_them
                            .refused(protocol, now.saturating_mul(1_000_000));
                    }
                    self.tell(Event::End(number, false));
                }
            }
        }
    }

    /// The other node says what it has.
    fn meet(&mut self, place: usize, theirs: StatusV2, now: u64) {
        let ours = self.our_status();
        let slot = self.clock.slot(now);
        let mut judged = theirs;
        if self.clock.is_near(theirs.fork_digest, now) {
            judged.fork_digest = ours.fork_digest;
        }
        if let Err(code) = judge(&ours, &judged, slot, self.s.slots_per_epoch) {
            self.say_goodbye(place, code, 2 * HOUR, now);
            return;
        }
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        let is_new = call.status.is_none();
        call.status = Some(theirs);
        if is_new {
            call.asked_status = now;
            if let Some(name) = &call.name {
                self.book.stay(name, call.dialed.is_some());
            }
            self.ask_metadata(place, now);
            self.introduce(place);
        }
        self.tell_status(place);
    }

    /// Tells the chain who a node is.
    fn introduce(&self, place: usize) {
        if let Some(call) = self.calls.get(place)
            && let Some(name) = &call.name
        {
            self.tell(Event::Met(
                call.number,
                Peer {
                    peer_id: name.text(),
                    enr: None,
                    address: call.address.text(),
                    is_inbound: call.dialed.is_none(),
                },
            ));
        }
    }

    /// Tells the chain what a node has.
    fn tell_status(&self, place: usize) {
        if let Some(call) = self.calls.get(place)
            && let Some(status) = call.status
            && let Some(name) = call.name.and_then(|name| custody_name(&name))
        {
            let columns = custody_columns(&self.s, &name, call.groups);
            self.tell(Event::Status(call.number, status, columns));
        }
    }

    /// Notes how many custody groups another node keeps.
    fn note_metadata(&mut self, place: usize, sequence: u64, groups: u64) {
        if let Some(call) = self.calls.get_mut(place) {
            call.metadata = Some(sequence);
            call.knows_groups = true;
            let most = self.s.number_of_custody_groups;
            call.groups = groups.clamp(self.s.custody_requirement.min(most), most);
        }
        self.tell_status(place);
    }

    fn compare_metadata(&mut self, place: usize, number: u64, now: u64) {
        let is_newer = match self.calls.get(place) {
            Some(call) => call.metadata.is_none_or(|known| number > known),
            None => false,
        };
        if is_newer {
            self.ask_metadata(place, now);
        }
    }

    /// Answers a request, or lets the chain do it.
    fn answer(&mut self, place: usize, stream: u32, request: Request, now: u64) {
        let ours = self.our_status();
        let protocol = request.protocol();
        let answer = match &request {
            Request::StatusV1(_) => Answer::StatusV1(old_status(&ours)),
            Request::StatusV2(_) => Answer::StatusV2(ours),
            Request::Ping(_) => Answer::Ping(self.place.sequence),
            Request::MetaDataV2 => Answer::MetaDataV2(self.place.old_answer()),
            Request::MetaDataV3 => Answer::MetaDataV3(self.place.answer()),
            Request::MetaDataV4 => Answer::MetaDataV4(self.place.new_answer()),
            Request::Goodbye(code) => {
                if let Some(call) = self.calls.get_mut(place) {
                    if let (Some(name), Some(meaning)) = (&call.name, meaning(*code)) {
                        let line = format!("{} has left: {meaning}", name.text());
                        self.journal.say(About::Nodes, &line);
                    }
                    call.rest = rest_after(*code);
                    call.closes_at = Some(now);
                }
                return;
            }
            Request::BlocksByRange(_)
            | Request::BlocksByRoot(_)
            | Request::BlocksByHead(_)
            | Request::BlobsByRange(_)
            | Request::BlobsByRoot(_)
            | Request::ColumnsByRange(_)
            | Request::ColumnsByRoot(_)
            | Request::PayloadsByRange(_)
            | Request::PayloadsByRoot(_)
            | Request::LightBootstrap(_)
            | Request::LightUpdates(_)
            | Request::LightFinality
            | Request::LightOptimistic => {
                self.queue(place, stream, request, protocol, now);
                return;
            }
        };
        if let Some(call) = self.calls.get_mut(place) {
            let bytes = write_answer(&self.s, self.clock.genesis_validators_root, &answer);
            call.link.send(stream, &bytes);
            call.link.finish(stream);
        }
        match request {
            // The one who asks has said what it has.
            Request::StatusV1(status) => self.meet(place, new_status(&status), now),
            Request::StatusV2(status) => self.meet(place, status, now),
            Request::Ping(number) => self.compare_metadata(place, number, now),
            _ => {}
        }
    }

    /// Lets a request wait until its turn has come, if the node asks for much.
    fn queue(&mut self, place: usize, stream: u32, request: Request, protocol: Protocol, now: u64) {
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        let chunks = request.most_chunks(&self.s);
        match call
            .to_us
            .open(protocol, chunks, now.saturating_mul(1_000_000))
        {
            Some(at) => call.asked.push((at / 1_000_000, stream, request)),
            None => {
                let error = write_error(Code::RateLimited, b"too many requests at once");
                call.link.send(stream, &error);
                call.link.finish(stream);
                self.blame(place, Fault::Slow, now);
            }
        }
    }

    /// Asks a node for something that the chain wants, once that node can be asked for so
    /// much.
    fn ask(&mut self, ask: Ask, now: u64) {
        let number = ask.number;
        let Some(place) = self.place(ask.peer) else {
            self.tell(Event::End(number, false));
            return;
        };
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        let chunks = ask.request.most_chunks(&self.s);
        let protocol = ask.request.protocol();
        match call
            .to_them
            .open(protocol, chunks, now.saturating_mul(1_000_000))
        {
            Some(at) => {
                call.protocols.push((number, protocol));
                call.waiting.push((at / 1_000_000, ask));
            }
            None => self.tell(Event::End(number, false)),
        }
    }

    /// Whether this node follows the chain, but doesn't have the block of the last slot.
    fn is_late(&self, now: u64) -> bool {
        let slot = self.clock.slot(now);
        self.follows
            && self
                .status
                .is_some_and(|status| status.head_slot.saturating_add(1) < slot)
    }

    /// Does what is due on a connection, where the other node's status is asked for every
    /// `status_time` milliseconds.
    fn look_after(&mut self, place: usize, status_time: u64, now: u64) {
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        if let Some(until) = call.closes_at {
            let is_told = !call.is_asking(Purpose::Goodbye);
            if now >= until || is_told {
                call.fail("goodbye");
            }
            return;
        }
        let age = now.saturating_sub(call.since);
        if call.name.is_none() && call.fallback.is_some() && age > QUIC_PATIENCE {
            call.fail("QUIC gives no answer");
            return;
        }
        if !call.link.is_ready() {
            if age > HANDSHAKE {
                call.fail("the handshake takes too long");
            }
            return;
        }
        if call.status.is_none() {
            if age > GREETING {
                call.fail("it doesn't say what it has");
            }
            return;
        }
        let mut late = Vec::new();
        for open in &mut call.open {
            if open.until <= now
                && !open.still_receiving(now, call.link.answer_progress(open.number))
            {
                late.push(open.number);
            }
        }
        let waiting = std::mem::take(&mut call.waiting);
        let mut unasked = Vec::new();
        for (at, ask) in waiting {
            if at > now {
                call.waiting.push((at, ask));
                continue;
            }
            let until = now.saturating_add(PATIENCE);
            let purpose = Purpose::Chain(ask.number);
            if !call.ask(purpose, vec![ask.request], until) {
                unasked.push(purpose);
            }
        }
        let needs_status =
            now.saturating_sub(call.asked_status) > status_time && !call.is_asking(Purpose::Status);
        let needs_ping =
            now.saturating_sub(call.asked_ping) > PING_TIME && !call.is_asking(Purpose::Ping);
        if needs_ping {
            call.asked_ping = now;
            let until = now.saturating_add(PATIENCE);
            call.ask(
                Purpose::Ping,
                vec![Request::Ping(self.place.sequence)],
                until,
            );
        }
        self.hand_on(place, now);
        for purpose in unasked {
            self.finish(place, purpose, false);
        }
        for number in late {
            self.give_up(place, number, now);
        }
        if needs_status {
            self.ask_status(place, now);
        }
    }

    /// A node is too slow with an answer.
    fn give_up(&mut self, place: usize, number: u64, now: u64) {
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        call.link.cancel(number);
        if let Some(purpose) = call.close(number) {
            self.failed(place, purpose, None, now);
        }
    }

    /// Another node has joined a topic or has left it.
    fn note_topic(&mut self, name: &PeerId, topic: &[u8], is_in: bool) {
        let Some((digest, topic)) = Topic::read(topic) else {
            return;
        };
        if Subnets::of(topic).is_empty() || self.clock.fork_of(digest).is_none() {
            return;
        }
        for call in self.calls.iter_mut() {
            if call.name == Some(*name) && call.has_arrived {
                call.joined.note(digest, topic, is_in);
            }
        }
    }

    /// Passes messages on, to the chain and to other nodes.
    fn pass_gossip(&mut self, now: u64) {
        for event in self.gossip.take_events() {
            let (id, name, data, from) = match event {
                gossipsub::Event::Message {
                    id,
                    topic,
                    data,
                    from,
                } => (id, topic, data, from),
                gossipsub::Event::Subscribed(peer, topic) => {
                    self.note_topic(&peer, &topic, true);
                    continue;
                }
                gossipsub::Event::Unsubscribed(peer, topic) => {
                    self.note_topic(&peer, &topic, false);
                    continue;
                }
            };
            let known = Topic::read(&name)
                .and_then(|(digest, topic)| Some((self.clock.fork_of(digest)?, topic)));
            let Some((fork, topic)) = known else {
                self.gossip.report(&id, Verdict::Ignore, now);
                continue;
            };
            let Some(data) = self.rules.unpack(&name, &data) else {
                self.gossip.report(&id, Verdict::Reject, now);
                continue;
            };
            let mut number = 0;
            for call in &self.calls {
                if call.name == Some(from) {
                    number = call.number;
                }
            }
            self.tell(Event::Message {
                id,
                topic,
                fork,
                from: number,
                data,
            });
        }
        for (name, rpc) in self.gossip.take_rpcs() {
            for call in self.calls.iter_mut() {
                if call.name == Some(name) && call.has_arrived {
                    call.link.gossip(&rpc);
                }
            }
        }
    }

    /// Takes out the connections that have ended.
    fn clean(&mut self, now: u64) {
        // Most turns end no call, and moving them all would cost each turn of a busy node.
        let mut has_ended = false;
        for call in self.calls.iter() {
            if call.error.is_some() {
                has_ended = true;
                break;
            }
        }
        if !has_ended {
            return;
        }
        let calls = std::mem::take(&mut self.calls);
        for mut call in calls {
            if call.error.is_none() {
                self.calls.push(call);
                continue;
            }
            call.link.close();
            call.write();
            if let Some(quic) = &mut self.quic
                && let Some(to) = call.quic_address()
            {
                for datagram in call.transmit(microseconds()) {
                    quic.send(&datagram, to);
                }
                quic.endpoint.remove(call.number);
            }
            if call.name.is_none()
                && let Some(contact) = call.fallback.take()
            {
                // QUIC gave no answer: TCP may.
                self.note_without_quic(contact.name, now);
                self.dial_tcp(contact);
                continue;
            }
            if let Some(name) = call.name
                && call.has_arrived
            {
                let stayed = now.saturating_sub(call.since);
                if stayed < SHORT_STAY
                    && let Some(reason) = &call.error
                {
                    let line = format!("{} left after {stayed} ms: {reason}", name.text());
                    self.journal.say(About::Nodes, &line);
                }
                if call.dialed.is_none()
                    && let Some(from) = call.quic_address()
                {
                    self.note_stay(from, stayed, now);
                }
                self.gossip.disconnect(&name, now);
                if call.status.is_some() {
                    self.book.leave(&name, now, call.rest);
                } else {
                    self.book.lose(&name, now, call.rest);
                }
            } else if let Some(name) = call.dialed {
                self.book.miss(&name, now);
            }
            if call.status.is_some() {
                self.tell(Event::Gone(call.number));
            }
        }
    }
}

/// No reason from the link means the local timer expired.
fn request_fault(purpose: Purpose, reason: Option<Reason>) -> Option<Fault> {
    match reason {
        None => Some(Fault::Slow),
        Some(Reason::Malformed) => Some(Fault::Wrong),
        Some(_) if matches!(purpose, Purpose::Status | Purpose::Ping) => Some(Fault::Useless),
        Some(_) => None,
    }
}

#[test]
fn a_timeout_is_only_one_fault() {
    for purpose in [Purpose::Ping, Purpose::Status] {
        assert_eq!(request_fault(purpose, None), Some(Fault::Slow));
        assert_eq!(
            request_fault(purpose, Some(Reason::Malformed)),
            Some(Fault::Wrong)
        );
        assert_eq!(
            request_fault(purpose, Some(Reason::Cut)),
            Some(Fault::Useless)
        );
    }
    assert_eq!(request_fault(Purpose::Chain(1), Some(Reason::Cut)), None);
}
