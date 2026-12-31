// One connection, from its first byte on.

use crate::progress::Progress;
use gossipsub::{PROTOCOLS, Version};
use identify::{IDENTIFY, Info, LARGEST_INFO};
use noise::Entropy;
use p2p_address::{Multiaddr, PeerId, SecretKey};
use p2p_connection::{Connection, ConnectionError, Event};
use p2p_wire::{Framed, put_framed, read_framed};
use quic::Ending;
use reqresp::{AnswerReader, Chunk, Code, Protocol, Request, RequestReader, write_error};
use types::{FORKS, Root, Spec};
use yamux::Config;

const CONFIG: Config = Config {
    window: 1024 * 1024,
    most_streams: 128,
};

/// The longest RPC of gossip: Snappy's worst case for `MAX_PAYLOAD_SIZE`, and 1024 bytes
/// for the rest.
pub const LONGEST_RPC: usize = 12_234_442;

/// A node that lets so many bytes of one stream wait is too slow. An answer has half as many, so
/// this is for gossip.
pub const MOST_WAITING: usize = 32 * 1024 * 1024;

/// How long an RPC of gossip may take from its first byte to its last, in milliseconds. The
/// longest one takes so long over a line of 1.6 Mbit/s, and a block is of no use after a slot.
pub const RPC_PATIENCE: u64 = 60_000;

/// How many bytes of RPCs are held until this side's stream for gossip is agreed on.
/// Others send their subscriptions first, which take a few kilobytes.
pub const MOST_HELD: usize = 1024 * 1024;

/// How many requests of one kind may be on their way in at once, as `MAX_CONCURRENT_REQUESTS` in
/// the specs. What has come of them is in memory, and only whole ones count for the quotas.
pub const MOST_COMING: usize = 2;

/// With so many streams on which something was sent, those are left out that are over. Of others
/// there are no more than the connection's 128 streams.
pub(crate) const MOST_OUTGOING: usize = 256;

/// Who has opened the connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// This node, to one with this name if that is known.
    Dialed(Option<PeerId>),
    /// The other node.
    Accepted,
}

/// Why a request got no answer, or no whole one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    /// The other node doesn't know such requests.
    Unknown,
    /// It has cut the stream off.
    Cut,
    /// Its answer breaks the rules.
    Malformed,
}

/// What has happened.
pub enum News {
    /// The other node has proved its name.
    Secured(PeerId),
    /// Requests can be made.
    Ready,
    /// What it says of itself.
    Identified(Info),
    /// Gossip can be sent, in this version.
    Gossips(Version),
    Rpc(Vec<u8>),
    /// It wants something. `send` it in chunks, and `finish` the stream.
    Asked(u32, Request),
    /// It has sent a request that breaks the rules, and was told so.
    AskedBadly(Protocol),
    /// A part of the answer to the request with this number.
    Chunk(u64, Chunk),
    /// The end of that answer.
    Answered(u64),
    Failed(u64, Reason),
}

/// What a stream is for.
enum Role {
    /// The other side's RPCs come on one stream, and this side's go on another.
    GossipIn(Vec<u8>),
    GossipOut,
    Identify(Vec<u8>),
    /// A request that is coming in.
    Asked(Protocol, RequestReader),
    /// It is whole, and the answer is on its way.
    Answering,
    /// A request of this side, until both agree on its version. The best comes first.
    Asking(u64, Vec<Request>),
    Answer(u64, AnswerReader),
}

struct Stream {
    id: u32,
    role: Role,
}

/// What was sent on a stream, until the other node has taken all of it. A stream that was finished
/// or cut off can still have bytes that wait.
pub(crate) struct Outgoing {
    id: u32,
    /// What it answers, or nothing for gossip.
    protocol: Option<Protocol>,
    /// How many bytes were sent since the first one, and how many waited when they were counted.
    given: u64,
    waiting: usize,
    progress: Progress,
    is_cut: bool,
}

/// The connection under the streams: yamux over Noise on TCP, or QUIC with TLS.
pub(crate) enum Transport {
    Tcp(Connection),
    Quic(p2p_quic::Connection),
}

impl Transport {
    fn open(&mut self, protocols: Vec<Vec<u8>>) -> Option<u32> {
        match self {
            Transport::Tcp(connection) => connection.open(protocols),
            Transport::Quic(connection) => connection.open(protocols),
        }
    }

    fn send(&mut self, id: u32, bytes: &[u8]) -> bool {
        match self {
            Transport::Tcp(connection) => connection.send(id, bytes),
            Transport::Quic(connection) => connection.send(id, bytes),
        }
    }

    fn waiting(&mut self, id: u32) -> usize {
        match self {
            Transport::Tcp(connection) => connection.waiting(id),
            Transport::Quic(connection) => connection.waiting(id),
        }
    }

    fn consumed(&mut self, id: u32, size: usize) {
        match self {
            Transport::Tcp(connection) => connection.consumed(id, size),
            Transport::Quic(connection) => connection.consumed(id, size),
        }
    }

    fn finish(&mut self, id: u32) {
        match self {
            Transport::Tcp(connection) => connection.finish(id),
            Transport::Quic(connection) => connection.finish(id),
        }
    }

    fn reset(&mut self, id: u32) {
        match self {
            Transport::Tcp(connection) => connection.reset(id),
            Transport::Quic(connection) => connection.reset(id),
        }
    }

    fn go_away(&mut self, reason: u32) {
        match self {
            Transport::Tcp(connection) => connection.go_away(reason),
            Transport::Quic(connection) => connection.go_away(reason),
        }
    }
}

/// Why a QUIC connection ended, in words.
fn quic_failure(error: &p2p_quic::Error) -> &'static str {
    match error {
        p2p_quic::Error::Tls(_) => "the TLS handshake failed",
        p2p_quic::Error::Refused(_) => "its certificate is refused",
        p2p_quic::Error::Closed(Ending::Peer { .. }) => "it has hung up",
        p2p_quic::Error::Closed(Ending::Idle) => "it has been silent for too long",
        p2p_quic::Error::Closed(Ending::Reset) => "it has lost the connection",
        p2p_quic::Error::Closed(_) => "the connection is over",
    }
}

pub struct Link {
    pub(crate) connection: Transport,
    /// When QUIC's timers are due next.
    timer: Option<u64>,
    key: SecretKey,
    agent: Vec<u8>,
    /// Where the other node is.
    address: Multiaddr,
    accepted: Vec<Vec<u8>>,
    streams: Vec<Stream>,
    is_ready: bool,
    /// The stream for this side's RPCs.
    gossip: Option<u32>,
    /// RPCs that came before it was agreed on, when gossipsub wouldn't know the other side
    /// yet, and how many bytes they have.
    held: Vec<Vec<u8>>,
    held_bytes: usize,
    /// How many bytes are here of an RPC that isn't whole, and since when, as far as somebody asked.
    unfinished: usize,
    since: Option<u64>,
    /// What the other node hasn't taken yet, and how many bytes those are at most.
    pub(crate) outgoing: Vec<Outgoing>,
    waits: usize,
    /// How many requests there were.
    asked: u64,
    error: Option<&'static str>,
}

/// The protocols that this side answers under the rules of a fork or of a later one, since
/// a connection can go on when a fork begins.
fn accepted(s: &Spec) -> Vec<Vec<u8>> {
    let mut names = vec![IDENTIFY.to_vec()];
    for name in PROTOCOLS {
        names.push(name.to_vec());
    }
    for protocol in reqresp::PROTOCOLS {
        let mut is_served = false;
        for fork in FORKS {
            is_served = is_served || fork >= s.fork && protocol.is_served(fork);
        }
        if is_served {
            names.push(protocol.id().as_bytes().to_vec());
        }
    }
    names
}

fn version(name: &[u8]) -> Option<Version> {
    let [newest, middle, oldest] = PROTOCOLS;
    if name == newest {
        Some(Version::V12)
    } else if name == middle {
        Some(Version::V11)
    } else if name == oldest {
        Some(Version::V10)
    } else {
        None
    }
}

fn protocol(name: &[u8]) -> Option<Protocol> {
    for protocol in reqresp::PROTOCOLS {
        if protocol.id().as_bytes() == name {
            return Some(protocol);
        }
    }
    None
}

fn pass_chunks(number: u64, chunks: Vec<Chunk>, news: &mut Vec<News>) {
    for chunk in chunks {
        news.push(News::Chunk(number, chunk));
    }
}

impl Link {
    /// Starts a connection. `s` has the fork whose rules apply now, and `entropy` has to be
    /// new and unpredictable.
    pub fn new(
        s: &Spec,
        side: Side,
        key: &SecretKey,
        entropy: &Entropy,
        address: Multiaddr,
        agent: &str,
    ) -> Option<Link> {
        let accepted = accepted(s);
        let connection = match side {
            Side::Dialed(name) => Connection::dial(key, name, entropy, accepted.clone(), CONFIG),
            Side::Accepted => Connection::listen(key, entropy, accepted.clone(), CONFIG),
        };
        Some(Link::with(
            Transport::Tcp(connection.ok()?),
            key,
            address,
            agent,
            accepted,
        ))
    }

    /// The protocols that a QUIC connection has to be made with, for `quic`.
    pub fn protocols(s: &Spec) -> Vec<Vec<u8>> {
        accepted(s)
    }

    /// Takes over a QUIC connection, made with `protocols` of the same fork.
    pub fn quic(
        s: &Spec,
        connection: p2p_quic::Connection,
        key: &SecretKey,
        address: Multiaddr,
        agent: &str,
    ) -> Link {
        Link::with(
            Transport::Quic(connection),
            key,
            address,
            agent,
            accepted(s),
        )
    }

    fn with(
        connection: Transport,
        key: &SecretKey,
        address: Multiaddr,
        agent: &str,
        accepted: Vec<Vec<u8>>,
    ) -> Link {
        let mut link = Link {
            connection,
            timer: None,
            key: *key,
            agent: agent.as_bytes().to_vec(),
            address,
            accepted,
            streams: Vec::new(),
            is_ready: false,
            gossip: None,
            held: Vec::new(),
            held_bytes: 0,
            unfinished: 0,
            since: None,
            outgoing: Vec::new(),
            waits: 0,
            asked: 0,
            error: None,
        };
        link.set_timer();
        link
    }

    /// Whether it is over QUIC.
    pub fn is_quic(&self) -> bool {
        matches!(self.connection, Transport::Quic(_))
    }

    /// Why the connection can't go on, if that is so.
    pub fn error(&self) -> Option<&'static str> {
        self.error
    }

    fn fail(&mut self, reason: &'static str) {
        if self.error.is_none() {
            self.error = Some(reason);
        }
    }

    /// Whether requests can be made.
    pub fn is_ready(&self) -> bool {
        self.is_ready && self.error.is_none()
    }

    /// The bytes to send. Take them before more are received.
    pub fn take_output(&mut self) -> Vec<u8> {
        match &mut self.connection {
            Transport::Tcp(connection) => connection.take_output(),
            Transport::Quic(_) => Vec::new(),
        }
    }

    /// The next datagram to send over QUIC, at `now` in microseconds.
    pub fn transmit(&mut self, now: u64) -> Option<Vec<u8>> {
        let datagram = match &mut self.connection {
            Transport::Tcp(_) => None,
            Transport::Quic(connection) => connection.transmit(now),
        };
        if datagram.is_some() {
            self.set_timer();
        }
        datagram
    }

    /// The cipher suite of a QUIC connection, by its name in TLS, once TLS has agreed on one.
    pub fn suite(&self) -> Option<&'static str> {
        match &self.connection {
            Transport::Tcp(_) => None,
            Transport::Quic(connection) => match connection.suite() {
                Some(tls::Suite::Aes128Gcm) => Some("TLS_AES_128_GCM_SHA256"),
                Some(tls::Suite::Aes256Gcm) => Some("TLS_AES_256_GCM_SHA384"),
                Some(tls::Suite::ChaCha20Poly1305) => Some("TLS_CHACHA20_POLY1305_SHA256"),
                None => None,
            },
        }
    }

    /// When QUIC's timers want `tick`, in microseconds.
    pub fn deadline(&self) -> Option<u64> {
        self.timer
    }

    /// Notes when QUIC's timers are due. The owner asks for it in each of its turns, and only
    /// what came, what went, a timer or the end can change it.
    fn set_timer(&mut self) {
        self.timer = match &self.connection {
            Transport::Tcp(_) => None,
            Transport::Quic(connection) => connection.deadline(),
        };
    }

    /// Whether a QUIC connection has ended and has nothing more to send.
    pub fn is_closed(&self) -> bool {
        match &self.connection {
            Transport::Tcp(_) => false,
            Transport::Quic(connection) => connection.is_closed(),
        }
    }

    /// Takes in a datagram that came over QUIC.
    pub fn receive_datagram(
        &mut self,
        s: &Spec,
        genesis_validators_root: Root,
        datagram: &[u8],
        now: u64,
    ) -> Vec<News> {
        let result = match &mut self.connection {
            Transport::Tcp(_) => return Vec::new(),
            Transport::Quic(connection) => connection.receive(datagram, now),
        };
        self.set_timer();
        self.take_quic(s, genesis_validators_root, result)
    }

    /// Lets QUIC's timers run.
    pub fn tick(&mut self, s: &Spec, genesis_validators_root: Root, now: u64) -> Vec<News> {
        let result = match &mut self.connection {
            Transport::Tcp(_) => return Vec::new(),
            Transport::Quic(connection) => connection.tick(now),
        };
        self.set_timer();
        self.take_quic(s, genesis_validators_root, result)
    }

    fn take_quic(
        &mut self,
        s: &Spec,
        root: Root,
        result: Result<Vec<Event>, p2p_quic::Error>,
    ) -> Vec<News> {
        let mut news = Vec::new();
        if self.error.is_some() {
            return news;
        }
        match result {
            Ok(events) => {
                for event in events {
                    self.handle(s, root, event, &mut news);
                }
            }
            Err(error) => self.fail(quic_failure(&error)),
        }
        news
    }

    /// Takes in what came. `s` has the fork whose rules apply now.
    pub fn receive(&mut self, s: &Spec, genesis_validators_root: Root, bytes: &[u8]) -> Vec<News> {
        let mut news = Vec::new();
        if self.error.is_some() {
            return news;
        }
        let result = match &mut self.connection {
            Transport::Tcp(connection) => connection.receive(bytes),
            Transport::Quic(_) => return news,
        };
        match result {
            Ok(events) => {
                for event in events {
                    self.handle(s, genesis_validators_root, event, &mut news);
                }
            }
            Err(error) => self.fail(match error {
                ConnectionError::Protocol => "it has no protocol that this node knows",
                ConnectionError::Noise(_) => "the encryption failed",
                ConnectionError::Yamux => "it breaks yamux's rules",
                ConnectionError::Closed => "the connection is over",
            }),
        }
        news
    }

    fn handle(&mut self, s: &Spec, root: Root, event: Event, news: &mut Vec<News>) {
        match event {
            Event::Secured(key) => news.push(News::Secured(key.peer_id())),
            Event::Ready => {
                self.is_ready = true;
                if let Some(id) = self.connection.open(vec![IDENTIFY.to_vec()]) {
                    self.add(id, Role::Identify(Vec::new()));
                }
                let mut names = Vec::new();
                for name in PROTOCOLS {
                    names.push(name.to_vec());
                }
                if let Some(id) = self.connection.open(names) {
                    self.add(id, Role::GossipOut);
                }
                news.push(News::Ready);
            }
            Event::Opened {
                stream,
                protocol,
                ours: true,
            } => self.agree(s, stream, &protocol, news),
            Event::Opened {
                stream,
                protocol,
                ours: false,
            } => self.accept(s, stream, &protocol, news),
            Event::Refused(id) => self.end(id, Reason::Unknown, news),
            Event::Data(id, data) => {
                self.connection.consumed(id, data.len());
                if let Some(role) = self.take(id) {
                    self.read(s, root, Stream { id, role }, &data, news);
                }
            }
            Event::Finished(id) => self.finished(s, id, news),
            Event::Reset(id) => self.end(id, Reason::Cut, news),
            Event::GoAway(_) => self.fail("it goes away"),
        }
    }

    fn add(&mut self, id: u32, role: Role) {
        self.streams.push(Stream { id, role });
    }

    /// Takes a stream out of the list.
    fn take(&mut self, id: u32) -> Option<Role> {
        let mut found = None;
        let streams = std::mem::take(&mut self.streams);
        for stream in streams {
            if stream.id == id {
                found = Some(stream.role);
            } else {
                self.streams.push(stream);
            }
        }
        found
    }

    /// Goes on with a stream of this side, now that both agree on a protocol.
    fn agree(&mut self, s: &Spec, id: u32, name: &[u8], news: &mut Vec<News>) {
        match self.take(id) {
            Some(Role::GossipOut) => {
                self.gossip = Some(id);
                self.add(id, Role::GossipOut);
                self.begin(id, None);
                if let Some(version) = version(name) {
                    news.push(News::Gossips(version));
                }
                for rpc in std::mem::take(&mut self.held) {
                    news.push(News::Rpc(rpc));
                }
                self.held_bytes = 0;
            }
            Some(Role::Asking(number, requests)) => {
                for request in &requests {
                    if request.protocol().id().as_bytes() == name {
                        self.connection
                            .send(id, &reqresp::write_request(s, request));
                        self.connection.finish(id);
                        self.add(id, Role::Answer(number, AnswerReader::new(s, request)));
                        return;
                    }
                }
                self.connection.reset(id);
                news.push(News::Failed(number, Reason::Unknown));
            }
            Some(role) => self.add(id, role),
            None => {}
        }
    }

    /// Takes a stream that the other side has opened.
    fn accept(&mut self, s: &Spec, id: u32, name: &[u8], news: &mut Vec<News>) {
        if name == IDENTIFY {
            let info = Info {
                key: Some(*self.key.public()),
                addresses: Vec::new(),
                protocols: self.accepted.clone(),
                observed: Some(self.address.clone()),
                protocol_version: b"eth2/1.0.0".to_vec(),
                agent: self.agent.clone(),
            };
            let mut out = Vec::new();
            put_framed(&mut out, &info.write());
            self.connection.send(id, &out);
            self.connection.finish(id);
        } else if version(name).is_some() {
            // Only the newest stream for gossip is read, as in go-libp2p and rust-libp2p.
            // Each could hold most of a long RPC, and there can be many streams.
            let mut older = Vec::new();
            for stream in &self.streams {
                if matches!(stream.role, Role::GossipIn(_)) {
                    older.push(stream.id);
                }
            }
            for old in older {
                self.take(old);
                self.connection.reset(old);
            }
            self.unfinished = 0;
            self.since = None;
            self.add(id, Role::GossipIn(Vec::new()));
        } else if let Some(protocol) = protocol(name)
            && protocol.is_served(s.fork)
        {
            let reader = RequestReader::new(s, protocol);
            self.take_request(s, id, protocol, reader, news);
        } else {
            self.connection.reset(id);
        }
    }

    /// Reads what came on a stream, and puts the stream back unless it is over.
    fn read(&mut self, s: &Spec, root: Root, stream: Stream, data: &[u8], news: &mut Vec<News>) {
        let id = stream.id;
        match stream.role {
            Role::GossipIn(mut input) => {
                input.extend_from_slice(data);
                self.read_gossip(id, input, news);
            }
            Role::Identify(mut input) => {
                input.extend_from_slice(data);
                match read_framed(&input, LARGEST_INFO) {
                    Framed::Message(message, _) => {
                        if let Some(info) = Info::read(message) {
                            news.push(News::Identified(info));
                        }
                        self.connection.finish(id);
                    }
                    Framed::Part => self.add(id, Role::Identify(input)),
                    Framed::Bad => self.connection.reset(id),
                }
            }
            Role::Asked(protocol, mut reader) => match reader.feed(data) {
                Ok(()) if !reader.is_complete() && self.coming(protocol) >= MOST_COMING => {
                    self.connection.reset(id);
                }
                Ok(()) => self.take_request(s, id, protocol, reader, news),
                Err(_) => self.refuse(id, protocol, news),
            },
            Role::Answer(number, mut reader) => {
                let mut chunks = Vec::new();
                let result = reader.feed(s, root, data, &mut chunks);
                pass_chunks(number, chunks, news);
                if result.is_err() {
                    self.connection.reset(id);
                    news.push(News::Failed(number, Reason::Malformed));
                } else if reader.is_over() {
                    news.push(News::Answered(number));
                } else {
                    self.add(id, Role::Answer(number, reader));
                }
            }
            // Nothing should come on these, and nothing is done with it.
            role => self.add(id, role),
        }
    }

    /// Gives an RPC on, or holds it until this side's stream for gossip is agreed on, since
    /// the other side's can be quicker.
    fn pass_rpc(&mut self, rpc: Vec<u8>, news: &mut Vec<News>) {
        if self.gossip.is_some() {
            news.push(News::Rpc(rpc));
            return;
        }
        self.held_bytes = self.held_bytes.saturating_add(rpc.len());
        if self.held_bytes > MOST_HELD {
            self.fail("it sends too much gossip too early");
        } else {
            self.held.push(rpc);
        }
    }

    /// Gives on the RPCs that are whole, and keeps the rest for later.
    fn read_gossip(&mut self, id: u32, input: Vec<u8>, news: &mut Vec<News>) {
        let mut used = 0usize;
        // Each RPC takes at least a byte.
        for _ in 0..input.len() {
            let rest = input.get(used..).unwrap_or(&[]);
            match read_framed(rest, LONGEST_RPC) {
                Framed::Message(rpc, after) => {
                    self.pass_rpc(rpc.to_vec(), news);
                    used = input.len().saturating_sub(after.len());
                }
                Framed::Part => break,
                Framed::Bad => {
                    self.fail("an RPC is too long");
                    return;
                }
            }
        }
        if used > 0 {
            // What is left belongs to another one, which has only begun.
            self.since = None;
        }
        // A long RPC comes in many parts, so it isn't moved each time.
        let input = if used == 0 {
            input
        } else {
            input.get(used..).unwrap_or(&[]).to_vec()
        };
        self.unfinished = input.len();
        self.add(id, Role::GossipIn(input));
    }

    /// How many requests of a kind aren't whole yet.
    fn coming(&self, protocol: Protocol) -> usize {
        let mut count = 0usize;
        for stream in &self.streams {
            if matches!(&stream.role, Role::Asked(other, _) if *other == protocol) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Gives a request on if it is whole.
    fn take_request(
        &mut self,
        s: &Spec,
        id: u32,
        protocol: Protocol,
        reader: RequestReader,
        news: &mut Vec<News>,
    ) {
        if !reader.is_complete() {
            self.add(id, Role::Asked(protocol, reader));
            return;
        }
        match reader.finish(s) {
            Ok(request) => {
                self.begin_answer(id, protocol);
                news.push(News::Asked(id, request));
            }
            Err(_) => self.refuse(id, protocol, news),
        }
    }

    fn refuse(&mut self, id: u32, protocol: Protocol, news: &mut Vec<News>) {
        let answer = write_error(Code::InvalidRequest, b"the request can't be read");
        self.connection.send(id, &answer);
        self.connection.finish(id);
        news.push(News::AskedBadly(protocol));
    }

    /// The other side won't send more on a stream.
    fn finished(&mut self, s: &Spec, id: u32, news: &mut Vec<News>) {
        match self.take(id) {
            Some(Role::Asked(protocol, reader)) => match reader.finish(s) {
                Ok(request) => {
                    self.begin_answer(id, protocol);
                    news.push(News::Asked(id, request));
                }
                Err(_) => self.refuse(id, protocol, news),
            },
            Some(Role::Answer(number, reader)) => match reader.finish() {
                Ok(last) => {
                    if let Some(chunk) = last {
                        news.push(News::Chunk(number, chunk));
                    }
                    news.push(News::Answered(number));
                }
                Err(_) => news.push(News::Failed(number, Reason::Malformed)),
            },
            // The other side only writes on its own stream, so it may close this one.
            Some(Role::GossipOut) => self.add(id, Role::GossipOut),
            Some(Role::Answering) => self.add(id, Role::Answering),
            Some(Role::Asking(number, _)) => news.push(News::Failed(number, Reason::Cut)),
            Some(Role::GossipIn(_)) => {
                self.unfinished = 0;
                self.connection.finish(id);
            }
            Some(Role::Identify(_)) | None => {}
        }
    }

    /// A stream is over before its time.
    fn end(&mut self, id: u32, reason: Reason, news: &mut Vec<News>) {
        match self.take(id) {
            Some(Role::Asking(number, _)) | Some(Role::Answer(number, _)) => {
                news.push(News::Failed(number, reason));
            }
            Some(Role::GossipOut) => self.fail("it doesn't take gossip"),
            Some(Role::GossipIn(_)) => self.unfinished = 0,
            _ => {}
        }
    }

    /// Asks for something, and gives the number of the request. If there is more than one,
    /// they are versions of the same, and the other node takes the first that it knows.
    pub fn ask(&mut self, requests: Vec<Request>) -> Option<u64> {
        if !self.is_ready() {
            return None;
        }
        let mut names = Vec::new();
        for request in &requests {
            names.push(request.protocol().id().as_bytes().to_vec());
        }
        let id = self.connection.open(names)?;
        self.asked = self.asked.saturating_add(1);
        let number = self.asked;
        self.add(id, Role::Asking(number, requests));
        Some(number)
    }

    /// Bytes decoded so far in this request's current response chunk.
    pub fn answer_progress(&self, number: u64) -> usize {
        for stream in &self.streams {
            if let Role::Answer(other, reader) = &stream.role
                && *other == number
            {
                return reader.decoded();
            }
        }
        0
    }

    /// Gives up on a request.
    pub fn cancel(&mut self, number: u64) {
        let mut found = None;
        for stream in &self.streams {
            match &stream.role {
                Role::Asking(other, _) | Role::Answer(other, _) if *other == number => {
                    found = Some(stream.id);
                }
                _ => {}
            }
        }
        if let Some(id) = found {
            self.take(id);
            self.connection.reset(id);
        }
    }

    /// Lets a request be answered on its stream.
    fn begin_answer(&mut self, id: u32, protocol: Protocol) {
        self.add(id, Role::Answering);
        self.begin(id, Some(protocol));
    }

    /// Counts what is sent on a stream from now on.
    fn begin(&mut self, id: u32, protocol: Option<Protocol>) {
        // Those that are over are only left out when they are counted, and a node can ask for many
        // small things between two looks.
        if self.outgoing.len() >= MOST_OUTGOING {
            self.count();
        }
        self.outgoing.push(Outgoing {
            id,
            protocol,
            given: 0,
            waiting: 0,
            progress: Progress::NONE,
            is_cut: false,
        });
    }

    fn note_sent(&mut self, id: u32, size: usize) {
        for out in self.outgoing.iter_mut() {
            if out.id == id {
                out.given = out.given.saturating_add(size as u64);
                out.waiting = out.waiting.saturating_add(size);
            }
        }
        self.waits = self.waits.saturating_add(size);
    }

    /// Whether an answer can still be sent on a stream.
    pub fn is_answering(&self, id: u32) -> bool {
        for stream in &self.streams {
            if stream.id == id {
                return matches!(stream.role, Role::Answering);
            }
        }
        false
    }

    /// Whether the other node still waits for an answer on a stream. Over QUIC, one that gives up
    /// only says that it reads no more, so the stream is asked whether it takes anything.
    pub fn is_awaited(&mut self, id: u32) -> bool {
        self.is_answering(id) && self.connection.send(id, &[])
    }

    /// Sends a chunk of an answer.
    pub fn send(&mut self, id: u32, chunk: &[u8]) {
        if self.is_answering(id) && self.connection.send(id, chunk) {
            self.note_sent(id, chunk.len());
            self.check_waiting(id);
        }
    }

    /// How many bytes of an answer the other node hasn't taken yet.
    pub fn waiting(&mut self, id: u32) -> usize {
        self.connection.waiting(id)
    }

    /// Counts what the other node hasn't taken yet. This looks at each stream, so it isn't for each
    /// time that something comes.
    pub fn count(&mut self) {
        let mut waits = 0usize;
        for mut out in std::mem::take(&mut self.outgoing) {
            out.waiting = self.connection.waiting(out.id);
            waits = waits.saturating_add(out.waiting);
            // Nothing more comes on a stream that was finished or cut off.
            if out.waiting > 0 || self.streams.iter().any(|stream| stream.id == out.id) {
                self.outgoing.push(out);
            }
        }
        self.waits = waits;
    }

    /// How many bytes the other node hasn't taken yet, of answers and of gossip: as many as there
    /// were at the last `count`, and all that came since.
    pub fn waits(&self) -> usize {
        self.waits
    }

    /// How many of these bytes are of answers.
    pub fn answers_wait(&self) -> usize {
        let mut waits = 0usize;
        for out in &self.outgoing {
            if out.protocol.is_some() {
                waits = waits.saturating_add(out.waiting);
            }
        }
        waits
    }

    /// How many answers to such requests have more than `little` bytes that the other node hasn't
    /// taken yet. Over QUIC, it may have the rest already and ask for more, before it has confirmed that.
    pub fn answers(&self, protocol: Protocol, little: usize) -> usize {
        let mut count = 0usize;
        for out in &self.outgoing {
            if out.protocol == Some(protocol) && out.waiting > little {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Looks at `now`, in milliseconds, how far the other node is with what was sent to it and
    /// with what it sends. Do this about once a second. Answers of which it takes hardly
    /// anything are cut off, and this gives how many. The connection fails if the bytes of
    /// such an answer stay, or if anything else doesn't go on.
    pub fn look(&mut self, now: u64) -> usize {
        self.count();
        let mut late = Vec::new();
        let mut is_stuck = false;
        for out in self.outgoing.iter_mut() {
            if !out.progress.is_stuck(out.given, out.waiting, now) {
                continue;
            }
            // QUIC keeps the bytes of a stream that was cut off until the other side has
            // confirmed that, so a node could hold them by saying nothing.
            if out.protocol.is_none() || out.is_cut {
                is_stuck = true;
            } else {
                out.is_cut = true;
                out.progress = Progress::NONE;
                late.push(out.id);
            }
        }
        for id in &late {
            self.take(*id);
            self.connection.reset(*id);
        }
        if is_stuck {
            self.fail("it is too slow");
        }
        if let Some((since, _)) = self.unfinished(now)
            && now.saturating_sub(since) > RPC_PATIENCE
        {
            self.fail("an RPC takes too long");
        }
        late.len()
    }

    /// Since when an RPC of gossip is on its way to this node that isn't whole yet, and how many
    /// bytes of it are here. It counts from the first time that this was asked.
    pub fn unfinished(&mut self, now: u64) -> Option<(u64, usize)> {
        if self.unfinished == 0 {
            self.since = None;
            return None;
        }
        let since = self.since.unwrap_or(now);
        self.since = Some(since);
        Some((since, self.unfinished))
    }

    fn check_waiting(&mut self, id: u32) {
        if self.connection.waiting(id) > MOST_WAITING {
            self.fail("it is too slow");
        }
    }

    /// Ends an answer.
    pub fn finish(&mut self, id: u32) {
        if self.is_answering(id) {
            self.take(id);
            self.connection.finish(id);
        }
    }

    /// Sends an RPC of gossip.
    pub fn gossip(&mut self, rpc: &[u8]) {
        if let Some(id) = self.gossip {
            let mut out = Vec::new();
            put_framed(&mut out, rpc);
            if self.connection.send(id, &out) {
                self.note_sent(id, out.len());
                self.check_waiting(id);
            }
        }
    }

    /// Tells the other side that the connection ends.
    pub fn close(&mut self) {
        self.connection.go_away(0);
        self.set_timer();
    }
}
