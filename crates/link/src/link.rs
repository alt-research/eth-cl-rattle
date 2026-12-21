// One connection, from its first byte on.

use gossipsub::{PROTOCOLS, Version};
use identify::{IDENTIFY, Info, LARGEST_INFO};
use noise::Entropy;
use p2p_address::{Multiaddr, PeerId, SecretKey};
use p2p_connection::{Connection, ConnectionError, Event};
use p2p_wire::{Framed, put_framed, read_framed};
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

/// A node that lets so many bytes wait is too slow.
pub const MOST_WAITING: usize = 32 * 1024 * 1024;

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

pub struct Link {
    connection: Connection,
    key: SecretKey,
    agent: Vec<u8>,
    /// Where the other node is.
    address: Multiaddr,
    accepted: Vec<Vec<u8>>,
    streams: Vec<Stream>,
    is_ready: bool,
    /// The stream for this side's RPCs.
    gossip: Option<u32>,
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
        Some(Link {
            connection: connection.ok()?,
            key: *key,
            agent: agent.as_bytes().to_vec(),
            address,
            accepted,
            streams: Vec::new(),
            is_ready: false,
            gossip: None,
            asked: 0,
            error: None,
        })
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
        self.connection.take_output()
    }

    /// Takes in what came. `s` has the fork whose rules apply now.
    pub fn receive(&mut self, s: &Spec, genesis_validators_root: Root, bytes: &[u8]) -> Vec<News> {
        let mut news = Vec::new();
        if self.error.is_some() {
            return news;
        }
        match self.connection.receive(bytes) {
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
                if let Some(version) = version(name) {
                    news.push(News::Gossips(version));
                }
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

    /// Gives on the RPCs that are whole, and keeps the rest for later.
    fn read_gossip(&mut self, id: u32, input: Vec<u8>, news: &mut Vec<News>) {
        let mut used = 0usize;
        // Each RPC takes at least a byte.
        for _ in 0..input.len() {
            let rest = input.get(used..).unwrap_or(&[]);
            match read_framed(rest, LONGEST_RPC) {
                Framed::Message(rpc, after) => {
                    news.push(News::Rpc(rpc.to_vec()));
                    used = input.len().saturating_sub(after.len());
                }
                Framed::Part => break,
                Framed::Bad => {
                    self.fail("an RPC is too long");
                    return;
                }
            }
        }
        // A long RPC comes in many parts, so it isn't moved each time.
        let input = if used == 0 {
            input
        } else {
            input.get(used..).unwrap_or(&[]).to_vec()
        };
        self.add(id, Role::GossipIn(input));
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
                self.add(id, Role::Answering);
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
                    self.add(id, Role::Answering);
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
            Some(Role::GossipIn(_)) => self.connection.finish(id),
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

    /// Whether an answer can still be sent on a stream.
    pub fn is_answering(&self, id: u32) -> bool {
        for stream in &self.streams {
            if stream.id == id {
                return matches!(stream.role, Role::Answering);
            }
        }
        false
    }

    /// Sends a chunk of an answer.
    pub fn send(&mut self, id: u32, chunk: &[u8]) {
        if self.is_answering(id) {
            self.connection.send(id, chunk);
            self.check_waiting(id);
        }
    }

    /// How many bytes of an answer the other node hasn't taken yet.
    pub fn waiting(&mut self, id: u32) -> usize {
        self.connection.waiting(id)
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
            self.connection.send(id, &out);
            self.check_waiting(id);
        }
    }

    /// Tells the other side that the connection ends.
    pub fn close(&mut self) {
        self.connection.go_away(0);
    }
}
