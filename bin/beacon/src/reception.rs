// The thread that talks with the clients of the Beacon API and of the metrics.
//
// It has the sockets, and answers by itself what needs only what the node says of itself, its
// settings and its head: the chain's thread writes that on a board whenever it changes. So a
// validator client or a monitor that asks whether the node is in sync has its answer at once,
// however busy the chain is. All other requests are passed on to the chain's thread, which
// answers them in its turn, and may hand questions about states to `beside`.
//
// This learns from Lighthouse, Grandine and ethlambda, whose servers run beside the chain and
// look at a copy of its head.

use crate::api::VERSION;
use crate::clock::{milliseconds, seconds};
use crate::locks::Mutex;
use crate::queue::{Bell, Queue};
use crate::server::Server;
use beacon_api::{
    BlockPlace, ClientVersion, Event, Exploring, Genesis, Id, Identity, Node, Passed, Peer,
    Request, Response, Stored, Syncing, Validating, header_of,
};
use json::Json;
use p2p_address::PeerId;
use std::sync::Arc;
use types::{
    Root, SignedBeaconBlock, SignedBeaconBlockHeader, SignedExecutionPayloadEnvelope, Spec, Ssz,
    encode,
};

/// How long the thread sleeps at most, in milliseconds. Clients that take too long are ended,
/// and streams of events are kept alive.
const REST: u64 = 1000;
/// If the chain's thread hasn't written on the board for so many milliseconds, simple questions
/// wait for it, too. So nobody is told that all is well by a node whose chain stands still.
const FRESH: u64 = 10_000;
/// How long the chain's thread may answer requests in a round, in milliseconds. The first is
/// answered however long it takes.
const ROUND_MS: u64 = 100;

/// The block that is the head.
#[derive(Clone)]
pub struct Head {
    pub place: BlockPlace,
    /// Its SSZ, or nothing if the node doesn't have it.
    pub ssz: Option<Arc<Vec<u8>>>,
}

/// What the chain's thread says of the node.
#[derive(Clone)]
pub struct Known {
    pub identity: Arc<Identity>,
    pub peers: Arc<Vec<Peer>>,
    pub client: Option<ClientVersion>,
    pub genesis: Genesis,
    pub syncing: Syncing,
    pub head: Option<Head>,
}

struct Board {
    known: Option<Known>,
    /// When the chain's thread last wrote on it.
    written: u64,
    /// Whether clients get events. Else none are made for them.
    has_listeners: bool,
}

/// What the chain's thread tells this one.
enum Word {
    Event(Event),
    Answer(u64, Response),
    /// The answer with this number needs something that is being made, such as an old state.
    Waits(u64),
    Metrics(String),
}

/// What this thread asks of the chain's.
enum Ask {
    Request(u64, Request),
    Metrics,
    /// Clients wait only for the answers with these numbers.
    Keep(Vec<u64>),
}

/// The chain's side.
pub struct Front {
    board: Arc<Mutex<Board>>,
    words: Queue<Word>,
    asks: Queue<Ask>,
    /// The network's configuration file.
    config: Arc<Json>,
    /// It has no record before the network has begun.
    identity: Arc<Identity>,
    /// Nodes on the same chain, and their numbers.
    numbers: Vec<u64>,
    peers: Arc<Vec<Peer>>,
    head: Option<Head>,
    /// Requests that aren't answered yet, with their numbers, and whether the client was told
    /// that it takes long.
    passed: Vec<(u64, Passed, bool)>,
    /// Whether the last round had no time for some.
    is_behind: bool,
    /// `ROUND_MS`, which tests make smaller.
    pub(crate) round_ms: u64,
}

impl Front {
    /// Requests ring the bell of the chain's thread from now on.
    pub fn ring(&self, bell: &Bell) {
        self.asks.ring(bell);
    }

    /// Whether there is something to do that nobody rings the bell for again.
    pub fn is_behind(&self) -> bool {
        self.is_behind
    }

    /// Whether the network has begun. Nobody is answered before.
    pub fn has_begun(&self) -> bool {
        !self.identity.enr.is_empty()
    }

    pub fn config(&self) -> &Arc<Json> {
        &self.config
    }

    pub fn identity(&self) -> &Arc<Identity> {
        &self.identity
    }

    pub fn peers(&self) -> &Arc<Vec<Peer>> {
        &self.peers
    }

    /// Changes how the node is known.
    pub fn change(&mut self, change: impl FnOnce(&mut Identity)) {
        let mut identity = self.identity.as_ref().clone();
        change(&mut identity);
        self.identity = Arc::new(identity);
    }

    /// Notes a peer that came.
    pub fn meet(&mut self, number: u64, peer: Peer) {
        let mut peers = self.peers.as_ref().clone();
        peers.push(peer);
        self.numbers.push(number);
        self.peers = Arc::new(peers);
    }

    /// Forgets one that went.
    pub fn part(&mut self, number: u64) {
        if let Some(place) = self.numbers.iter().position(|other| *other == number)
            && place < self.peers.len()
            && place < self.numbers.len()
        {
            let mut peers = self.peers.as_ref().clone();
            if place < peers.len() {
                peers.remove(place);
            }
            self.numbers.remove(place);
            self.peers = Arc::new(peers);
        }
    }

    /// Writes on the board what the node says of itself. It is asked for a block only if that is
    /// a new head.
    pub fn write<N: Node>(&mut self, node: &N) {
        let Some(genesis) = node.genesis() else {
            return;
        };
        self.head = match (node.find_block(&Id::Head), self.head.take()) {
            (Some(place), Some(old)) if old.place.root == place.root && old.ssz.is_some() => {
                Some(Head {
                    place,
                    ssz: old.ssz,
                })
            }
            (Some(place), _) => Some(Head {
                place,
                ssz: ssz_of(node, &place).map(Arc::new),
            }),
            (None, _) => None,
        };
        let known = Known {
            identity: Arc::clone(&self.identity),
            peers: Arc::clone(&self.peers),
            client: node.execution_client(),
            genesis,
            syncing: node.syncing(),
            head: self.head.clone(),
        };
        let mut board = self.board.lock();
        board.known = Some(known);
        board.written = milliseconds();
    }

    /// Tells the clients that want events of one. What it is about has to be on the board
    /// already, as clients ask for it.
    pub fn publish(&self, event: &Event) {
        let has_listeners = self.board.lock().has_listeners;
        if has_listeners {
            self.words.put(Word::Event(event.clone()));
        }
    }

    /// Answers the requests that were passed on, as far as the round has time. `metrics` makes
    /// the text of the metrics.
    pub fn serve<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        metrics: &impl Fn(&N) -> String,
    ) {
        self.is_behind = false;
        let mut wants_metrics = false;
        for ask in self.asks.take() {
            match ask {
                Ask::Request(number, request) => {
                    self.passed.push((number, Passed::new(request), false));
                }
                Ask::Metrics => wants_metrics = true,
                Ask::Keep(numbers) => {
                    self.passed
                        .retain(|(number, _, _)| numbers.contains(number));
                }
            }
        }
        if wants_metrics {
            self.words.put(Word::Metrics(metrics(node)));
        }
        let until = milliseconds().saturating_add(self.round_ms);
        let mut has_answered = false;
        let mut numbers = Vec::new();
        for (number, mut passed, mut is_told) in std::mem::take(&mut self.passed) {
            if has_answered && milliseconds() >= until {
                self.is_behind = true;
            } else if let Some(answer) = passed.serve(node) {
                has_answered = true;
                self.words.put(Word::Answer(number, answer));
                continue;
            } else if passed.is_waiting() && !is_told {
                is_told = true;
                self.words.put(Word::Waits(number));
            }
            numbers.extend(passed.number());
            self.passed.push((number, passed, is_told));
        }
        node.still_asked(&numbers);
    }
}

/// The SSZ of a block that a node has.
fn ssz_of<N: Node>(node: &N, place: &BlockPlace) -> Option<Vec<u8>> {
    let s = node.spec();
    let s = s.at(s.fork_at(place.slot.checked_div(s.slots_per_epoch).unwrap_or(0)));
    match node.block(&place.root)? {
        Stored::Encoded(ssz) => Some(ssz),
        Stored::Value(block) => Some(encode(&s, block)),
        Stored::Made(block) => Some(encode(&s, block.as_ref())),
    }
}

/// What the server asks: the board's copy, and for all else the chain's thread.
struct Desk {
    spec: Spec,
    config: Arc<Json>,
    known: Known,
    is_fresh: bool,
    /// The header of the head.
    header: Option<(Root, SignedBeaconBlockHeader)>,
    board: Arc<Mutex<Board>>,
    asks: Queue<Ask>,
    /// The number of the last request that was passed on.
    last: u64,
    /// Those that the chain's thread has, and whether they take long.
    asked: Vec<(u64, bool)>,
    /// Answers that their clients haven't taken yet.
    answers: Vec<(u64, Response)>,
    /// The text of the metrics, and whether it was asked for.
    metrics: Option<String>,
    has_asked_metrics: bool,
}

impl Desk {
    /// The text of the metrics, or nothing before the chain's thread has made it.
    fn metrics(&mut self) -> Option<String> {
        if self.metrics.is_none() && !self.has_asked_metrics {
            self.has_asked_metrics = true;
            self.asks.put(Ask::Metrics);
        }
        self.metrics.clone()
    }

    /// Makes the header of the head from its block.
    fn read_header(&mut self) {
        let Some(head) = &self.known.head else {
            return;
        };
        let root = head.place.root;
        if self
            .header
            .as_ref()
            .is_some_and(|(other, _)| *other == root)
        {
            return;
        }
        let s = &self.spec;
        let epoch = head.place.slot.checked_div(s.slots_per_epoch).unwrap_or(0);
        let s = s.at(s.fork_at(epoch));
        self.header = match &head.ssz {
            Some(ssz) => SignedBeaconBlock::read(&s, ssz.as_slice())
                .ok()
                .map(|block| (root, header_of(&s, &block))),
            None => None,
        };
    }
}

impl Node for Desk {
    fn spec(&self) -> &Spec {
        &self.spec
    }

    fn config(&self) -> &Json {
        &self.config
    }

    fn version(&self) -> &str {
        VERSION
    }

    fn execution_client(&self) -> Option<ClientVersion> {
        self.known.client.clone()
    }

    fn identity(&self) -> Identity {
        self.known.identity.as_ref().clone()
    }

    fn syncing(&self) -> Syncing {
        self.known.syncing
    }

    fn peers(&self) -> &[Peer] {
        self.known.peers.as_slice()
    }

    fn is_peer_id(&self, text: &str) -> bool {
        PeerId::from_text(text).is_some()
    }

    fn genesis(&self) -> Option<Genesis> {
        Some(self.known.genesis)
    }

    fn find_block(&self, id: &Id) -> Option<BlockPlace> {
        match id {
            Id::Head => self.known.head.as_ref().map(|head| head.place),
            _ => None,
        }
    }

    fn find_blocks(&self, _slot: Option<u64>, _parent: Option<&Root>) -> Vec<BlockPlace> {
        Vec::new()
    }

    fn block(&self, _root: &Root) -> Option<Stored<'_, SignedBeaconBlock>> {
        None
    }

    fn header(&self, root: &Root) -> Option<&SignedBeaconBlockHeader> {
        match &self.header {
            Some((other, header)) if other == root => Some(header),
            _ => None,
        }
    }

    fn envelope(&self, _root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)> {
        None
    }

    fn pass_on(&mut self, request: &Request) -> Option<u64> {
        self.last = self.last.wrapping_add(1);
        self.asked.push((self.last, false));
        self.asks.put(Ask::Request(self.last, request.clone()));
        Some(self.last)
    }

    fn is_fresh(&self) -> bool {
        self.is_fresh
    }

    fn is_soon(&self, number: u64) -> bool {
        self.asked
            .iter()
            .any(|(asked, is_long)| *asked == number && !*is_long)
    }

    /// The flag is set before the client is told that it gets events, so that it misses none
    /// from then on.
    fn has_listener(&mut self) {
        self.board.lock().has_listeners = true;
    }

    fn taken_over(&mut self, number: u64) -> Option<Response> {
        if let Some(place) = self.answers.iter().position(|(made, _)| *made == number)
            && place < self.answers.len()
        {
            let (_, answer) = self.answers.swap_remove(place);
            return Some(answer);
        }
        if self.asked.iter().any(|(asked, _)| *asked == number) {
            return None;
        }
        // Nobody should ask for it, but then it would wait for nothing.
        Some(Response::busy())
    }

    fn still_asked(&mut self, numbers: &[u64]) {
        self.answers.retain(|(number, _)| numbers.contains(number));
        let before = self.asked.len();
        self.asked.retain(|(number, _)| numbers.contains(number));
        if self.asked.len() < before {
            let mut kept = Vec::new();
            for (number, _) in &self.asked {
                kept.push(*number);
            }
            self.asks.put(Ask::Keep(kept));
        }
    }
}

impl Validating for Desk {}

impl Exploring for Desk {}

pub struct Reception {
    server: Server,
    spec: Spec,
    config: Arc<Json>,
    board: Arc<Mutex<Board>>,
    words: Queue<Word>,
    asks: Queue<Ask>,
    /// `FRESH`, which tests make smaller.
    pub(crate) fresh_ms: u64,
}

impl Reception {
    /// This thread's side and the chain's. Clients of the server ring `bell`.
    pub fn new(
        server: Server,
        bell: &Bell,
        spec: &Spec,
        config: Json,
        identity: Identity,
    ) -> (Reception, Front) {
        let board = Arc::new(Mutex::new(Board {
            known: None,
            written: 0,
            has_listeners: false,
        }));
        let (words, asks) = (Queue::new(), Queue::new());
        let config = Arc::new(config);
        words.ring(bell);
        let front = Front {
            board: Arc::clone(&board),
            words: words.other_end(),
            asks: asks.other_end(),
            config: Arc::clone(&config),
            identity: Arc::new(identity),
            numbers: Vec::new(),
            peers: Arc::new(Vec::new()),
            head: None,
            passed: Vec::new(),
            is_behind: false,
            round_ms: ROUND_MS,
        };
        let reception = Reception {
            server,
            spec: spec.clone(),
            config,
            board,
            words,
            asks,
            fresh_ms: FRESH,
        };
        (reception, front)
    }

    /// Talks with the clients until the chain's thread is gone.
    pub fn run(self) {
        let Reception {
            mut server,
            spec,
            config,
            board,
            words,
            asks,
            fresh_ms,
        } = self;
        let bell = words.bell();
        // Nobody is answered before the network has begun.
        let known = loop {
            if words.is_alone() {
                return;
            }
            let known = board.lock().known.clone();
            if let Some(known) = known {
                break known;
            }
            bell.listen(REST);
        };
        let mut desk = Desk {
            spec,
            config,
            known,
            is_fresh: true,
            header: None,
            board,
            asks,
            last: 0,
            asked: Vec::new(),
            answers: Vec::new(),
            metrics: None,
            has_asked_metrics: false,
        };
        while !words.is_alone() {
            // They come first: what an event or an answer is about is on the board already.
            let news = words.take();
            {
                let board = desk.board.lock();
                if let Some(known) = &board.known {
                    desk.known = known.clone();
                }
                desk.is_fresh = milliseconds().saturating_sub(board.written) <= fresh_ms;
            }
            let mut has_events = false;
            for word in news {
                match word {
                    Word::Event(event) => {
                        server.publish(&event);
                        has_events = true;
                    }
                    Word::Answer(number, answer) => {
                        let before = desk.asked.len();
                        desk.asked.retain(|(asked, _)| *asked != number);
                        // Else its client is gone.
                        if desk.asked.len() < before {
                            desk.answers.push((number, answer));
                        }
                    }
                    Word::Waits(number) => {
                        for (asked, is_long) in &mut desk.asked {
                            if *asked == number {
                                *is_long = true;
                            }
                        }
                    }
                    Word::Metrics(text) => {
                        desk.metrics = Some(text);
                        desk.has_asked_metrics = false;
                    }
                }
            }
            if has_events {
                server.send_events();
            }
            desk.read_header();
            server.round(&mut desk, &|desk: &mut Desk| desk.metrics(), seconds());
            if !server.awaits_metrics() {
                desk.metrics = None;
            }
            let has_listeners = server.has_listeners();
            desk.board.lock().has_listeners = has_listeners;
            if !server.has_more() {
                bell.listen(REST);
            }
        }
    }
}
