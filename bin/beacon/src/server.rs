// The sockets of the Beacon API and of the metrics. Nothing here waits for a client: threads
// of their own take in the clients and read and write their sockets, and ring a bell when
// something comes. The API can have TLS.

use crate::clock::milliseconds;
use crate::pipe::{Door, Pipe};
use crate::queue::Bell;
use crate::secure::entropy;
use crate::states::States;
use crate::turns::Turns;
use beacon_api::{Connection, Event, Exploring, Node, Topics, Validating, refuses};
use std::io::ErrorKind;
use std::net::TcpListener;
use std::thread::available_parallelism;
use tls::{ServerConfig, Session};

/// More clients than this have to wait until others are done.
const MOST_CLIENTS: usize = 64;
/// How many clients may wait for answers that are being made, such as old states. They don't
/// count among the others, so that a validator client still comes in while they wait. One past
/// them is told at once to ask again later. Lodestar's queue for making states is as long.
const MOST_WAITING: usize = 256;
/// How many clients may get events. They stay for as long as they like, so they don't count among
/// the others either: else so many of them would keep everybody else out.
const MOST_LISTENERS: usize = 64;
/// What a client is told that would wait past the limit.
const BUSY: &str = "Other states are being made: ask again later";
/// How many seconds a client may take for a request, or to read the next part of an
/// answer.
const MOST_SECONDS: u64 = 30;
/// How many full buffers are read from a client at once, so that a large block doesn't wait
/// for the chain between its parts, and other clients still get their turn.
const MOST_READS: usize = 64;
/// How many requests of a client are answered in a row before the others have their turn.
const MOST_ANSWERS: usize = 8;
/// How many bytes the answers that aren't sent yet may take, with the states that some of them
/// are made from. A client that reads slowly keeps its answer, and clients that ask for many
/// different states could fill the memory. Past it, answers are refused until enough is sent if
/// they need one more state or are larger than `LARGE`.
const MOST_UNSENT: usize = 1 << 30;
/// Answers up to this size are always given, such as a block with all its blobs, or the
/// duties or validators of 65536 validators.
const LARGE: usize = 1 << 26;
/// How long a round may answer clients, in milliseconds. The chain has its turn after it: a
/// state or all validators take a second or more to make. The first answer of a round is
/// made however long it takes, and the next round begins with those that had to wait.
const ROUND_MS: u64 = 100;
/// How long a client may take to close, too, once all is said.
const LAST_SECONDS: u64 = 2;
/// How long a client may be silent, in seconds, once others wait for its place.
const IDLE_SECONDS: u64 = 2;
/// How long a client may wait for an answer that is being made, such as an old state.
const WAIT_SECONDS: u64 = 600;
/// Clients that get events get at least a comment after so many seconds.
const COMMENT_SECONDS: u64 = 15;
/// How many threads make parts of large answers at the same time at most. That is a quarter of
/// the cores if there are fewer than 16.
const MOST_TURNS: usize = 4;
/// The longest request for the metrics.
const MOST_REQUEST: usize = 16 * 1024;
/// With TLS, how much of an answer that isn't in parts is sealed before it is sent, and for each client
/// in a round, before the others have their turn. That takes about two milliseconds.
const MOST_SEALED: usize = 1 << 18;
/// How many clients that came may wait to be let in. The others wait in Linux.
const MOST_ARRIVING: usize = 64;
/// How many bytes of answers wait at most for the thread that writes to a client, about as
/// many as Linux keeps for a socket by itself.
const MOST_GOING: usize = 1 << 20;

/// What is said to a client.
enum Talk {
    Api(Connection),
    /// A client of the metrics.
    Metrics {
        input: Vec<u8>,
        /// The answer, and how much of it was sent.
        output: Vec<u8>,
        sent: usize,
        /// As `Server::metrics_hosts` has them.
        hosts: Option<Vec<String>>,
    },
}

/// The TLS of a client: what it sealed for the socket, and how much of that was sent.
struct Secure {
    /// `None` while the thread that writes to the socket has it, for an answer in parts. Then nothing
    /// else can be sent or read.
    session: Option<Box<Session>>,
    sealed: Vec<u8>,
    sent: usize,
    /// Whether the socket was shut for writing, after close_notify.
    is_down: bool,
}

impl Secure {
    /// Whether the handshake is over. It is once the session is with that thread.
    fn is_ready(&self) -> bool {
        match &self.session {
            Some(session) => session.is_ready(),
            None => true,
        }
    }

    /// Takes what the session has for the socket.
    fn take(&mut self) {
        let Some(session) = &mut self.session else {
            return;
        };
        let output = session.take_output();
        if self.sent >= self.sealed.len() {
            self.sealed = output;
            self.sent = 0;
        } else {
            self.sealed.extend_from_slice(&output);
        }
    }

    fn waiting(&self) -> &[u8] {
        self.sealed.get(self.sent..).unwrap_or(&[])
    }
}

struct Client {
    stream: Pipe,
    /// For TLS. The talk is then in plain text.
    secure: Option<Box<Secure>>,
    talk: Talk,
    /// When something was last written, or the client came. What the client sends
    /// doesn't count, or it could stay for ever with a byte now and then.
    written: u64,
    /// How many bytes of an answer in parts weren't sent yet when `written` was last set for it.
    left: usize,
    /// Whether the client was told that nothing more comes.
    is_shut: bool,
    /// Whether there is more to do for it at once: it may have sent more requests already than
    /// were answered in its last round, or waits for the rest of an answer.
    is_behind: bool,
    is_gone: bool,
}

pub struct Server {
    api: Option<Door>,
    metrics: Option<Door>,
    /// What clients ring when they come or something comes from them.
    bell: Bell,
    /// For the API with TLS.
    pub(crate) tls: Option<ServerConfig>,
    /// If not every name of this machine will do for the API, those that do besides its
    /// addresses.
    pub hosts: Option<Vec<String>>,
    /// The same for the metrics, which have no TLS.
    pub metrics_hosts: Option<Vec<String>>,
    clients: Vec<Client>,
    /// The client with which the next round begins.
    first: usize,
    /// When the last round was, in seconds.
    now: u64,
    buffer: Vec<u8>,
    /// The states that answers are made from while they are sent.
    states: States,
    /// For the threads that make them. With `MOST_CLIENTS`, `MOST_WAITING`, `MOST_LISTENERS`,
    /// `ROUND_MS`, `MOST_UNSENT` and `LARGE`, it is one of those that tests make smaller.
    pub(crate) turns: Turns,
    pub(crate) most_clients: usize,
    pub(crate) most_waiting: usize,
    pub(crate) most_listeners: usize,
    pub(crate) round_ms: u64,
    pub(crate) most_unsent: usize,
    pub(crate) large: usize,
}

/// How long a round has to answer, and how many answers it made. And how many bytes of
/// answers wait to be sent, and how long an answer may be when there are too many.
struct Budget {
    until: u64,
    answers: usize,
    unsent: usize,
    most_unsent: usize,
    large: usize,
    states: States,
    turns: Turns,
}

impl Budget {
    fn is_spent(&self) -> bool {
        self.answers > 0 && milliseconds() >= self.until
    }

    /// How long an answer may be while so many bytes wait, and those of the states.
    fn room(&mut self, unsent: usize) -> usize {
        if unsent.saturating_add(self.states.size()) >= self.most_unsent {
            self.large
        } else {
            usize::MAX
        }
    }
}

/// How many threads may make parts of answers at the same time.
fn turns() -> Turns {
    let cores = match available_parallelism() {
        Ok(cores) => cores.get(),
        Err(_) => 1,
    };
    Turns::new((cores / 4).clamp(1, MOST_TURNS))
}

fn listen(ip: &str, port: Option<u16>, bell: &Bell) -> Result<Option<Door>, String> {
    let Some(port) = port else {
        return Ok(None);
    };
    let address = format!("{ip}:{port}");
    let listener = TcpListener::bind(address.as_str()).map_err(|e| format!("{address}: {e}"))?;
    let door = Door::open(listener, bell, MOST_ARRIVING).map_err(|e| format!("{address}: {e}"))?;
    Ok(Some(door))
}

fn accept(door: Option<&Door>, bell: &Bell) -> Option<Pipe> {
    let stream = door?.take()?;
    let _ = stream.set_nodelay(true);
    Pipe::open(stream, bell, MOST_GOING)
}

impl Server {
    /// `tls` gives the API TLS. The metrics have none, as in other clients. Clients ring
    /// `bell` when they come or something comes from them.
    pub fn new(
        ip: &str,
        api: Option<u16>,
        metrics: Option<u16>,
        tls: Option<ServerConfig>,
        bell: &Bell,
    ) -> Result<Server, String> {
        Ok(Server {
            api: listen(ip, api, bell)?,
            metrics: listen(ip, metrics, bell)?,
            bell: bell.clone(),
            tls,
            hosts: None,
            metrics_hosts: None,
            clients: Vec::new(),
            first: 0,
            now: 0,
            buffer: vec![0; 1 << 16],
            states: States::default(),
            turns: turns(),
            most_clients: MOST_CLIENTS,
            most_waiting: MOST_WAITING,
            most_listeners: MOST_LISTENERS,
            round_ms: ROUND_MS,
            most_unsent: MOST_UNSENT,
            large: LARGE,
        })
    }

    pub fn publish(&mut self, event: &Event) {
        for client in &mut self.clients {
            if let Talk::Api(connection) = &mut client.talk {
                connection.publish(event);
            }
        }
    }

    /// Ends the streams of clients that wanted events of these topics, some of which are lost.
    pub fn miss(&mut self, lost: Topics) {
        for client in &mut self.clients {
            if let Talk::Api(connection) = &mut client.talk {
                connection.miss(lost);
            }
        }
    }

    /// Sends the events that wait, without reading or answering anything, so that they need
    /// not wait for the next round.
    pub fn send_events(&mut self) {
        for client in &mut self.clients {
            if client.talk.has_events() && !client.is_shut && !client.is_gone {
                client.send(self.now);
            }
        }
    }

    /// Whether there is something to do for the next round already, so that the owner must not
    /// sleep, since nobody rings the bell for it again: a client can be let in, or something
    /// came from one that isn't read yet, though the client is read now, or not answered.
    pub fn has_more(&self) -> bool {
        self.has_arrivals() && self.has_room(self.waiting())
            || self
                .clients
                .iter()
                .any(|client| client.is_behind || client.stream.has_more() && client.reads())
    }

    /// Whether somebody waits to be let in.
    fn has_arrivals(&self) -> bool {
        let has_more = |door: &Option<Door>| door.as_ref().is_some_and(Door::has_more);
        has_more(&self.api) || has_more(&self.metrics)
    }

    /// How many clients there are, and how many bytes the states take that their answers are
    /// made from.
    #[cfg(test)]
    pub fn held(&mut self) -> (usize, usize) {
        (self.clients.len(), self.states.size())
    }

    /// Whether some client's round ended before all was done for it.
    #[cfg(test)]
    pub fn is_behind(&self) -> bool {
        self.clients.iter().any(|client| client.is_behind)
    }

    /// Ends the client that has been silent for longest, if there is no room for one that waits
    /// to be let in. Else clients that send nothing, or a byte now and then, could keep all
    /// others out.
    fn make_room(&mut self, now: u64) {
        let mut longest: Option<&mut Client> = None;
        for client in &mut self.clients {
            let is_longer = match &longest {
                Some(other) => client.written < other.written,
                None => true,
            };
            if is_longer && client.is_idle(now) {
                longest = Some(client);
            }
        }
        if let Some(client) = longest {
            client.is_gone = true;
        }
    }

    /// How many clients wait for an answer that is being made.
    fn waiting(&self) -> usize {
        let mut waiting = 0usize;
        for client in &self.clients {
            if client.talk.is_waiting() {
                waiting = waiting.saturating_add(1);
            }
        }
        waiting
    }

    /// How many clients get events.
    fn listeners(&self) -> usize {
        let mut listeners = 0usize;
        for client in &self.clients {
            if client.talk.has_events() {
                listeners = listeners.saturating_add(1);
            }
        }
        listeners
    }

    /// Whether one more client can be let in, if so many wait. Those leave room for others, and so
    /// do those that get events.
    fn has_room(&self, waiting: usize) -> bool {
        let apart = waiting.saturating_add(self.listeners());
        self.clients.len().saturating_sub(apart) < self.most_clients
    }

    fn add(&mut self, stream: Pipe, secure: Option<Box<Secure>>, talk: Talk, now: u64) {
        self.clients.push(Client {
            stream,
            secure,
            talk,
            written: now,
            left: 0,
            is_shut: false,
            is_behind: false,
            is_gone: false,
        });
    }

    /// Whether a client waits for the metrics.
    pub fn awaits_metrics(&self) -> bool {
        self.clients
            .iter()
            .any(|client| client.talk.awaits_metrics())
    }

    /// What clients get events of.
    pub fn topics(&self) -> Topics {
        let mut topics = Topics::default();
        for client in &self.clients {
            if let Talk::Api(connection) = &client.talk {
                topics.join(connection.topics());
            }
        }
        topics
    }

    /// Does what can be done without waiting. `metrics` gives the text of the metrics, or nothing
    /// if it comes later. `now` is in seconds.
    pub fn round<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        metrics: &impl Fn(&mut N) -> Option<String>,
        now: u64,
    ) {
        self.now = now;
        let mut waiting = self.waiting();
        if self.has_room(waiting) {
            if let Some(stream) = accept(self.api.as_ref(), &self.bell) {
                let secure = match &self.tls {
                    None => Some(None),
                    // Without chance, the client is turned away.
                    Some(config) => entropy().ok().map(|entropy| {
                        Some(Box::new(Secure {
                            session: Some(Box::new(Session::server(config, &entropy, now))),
                            sealed: Vec::new(),
                            sent: 0,
                            is_down: false,
                        }))
                    }),
                };
                if let Some(secure) = secure {
                    let mut connection = Connection::new();
                    if let Some(hosts) = &self.hosts {
                        connection.limit_hosts(hosts);
                    }
                    self.add(stream, secure, Talk::Api(connection), now);
                }
            }
            if let Some(stream) = accept(self.metrics.as_ref(), &self.bell) {
                let talk = Talk::Metrics {
                    input: Vec::new(),
                    output: Vec::new(),
                    sent: 0,
                    hosts: self.metrics_hosts.clone(),
                };
                self.add(stream, None, talk, now);
            }
        }
        let mut unsent = 0usize;
        for client in &self.clients {
            unsent = unsent.saturating_add(client.talk.unsent());
        }
        let mut budget = Budget {
            until: milliseconds().saturating_add(self.round_ms),
            answers: 0,
            unsent,
            most_unsent: self.most_unsent,
            large: self.large,
            states: std::mem::take(&mut self.states),
            turns: self.turns.clone(),
        };
        let mut listeners = self.listeners();
        let count = self.clients.len();
        let mut last = None;
        for step in 0..count {
            let place = self.first.saturating_add(step).checked_rem(count);
            let Some(client) = place.and_then(|place| self.clients.get_mut(place)) else {
                continue;
            };
            let was_waiting = client.talk.is_waiting();
            let has_listened = client.talk.has_events();
            client.talk.limit_events(listeners >= self.most_listeners);
            let answers = budget.answers;
            let unsent = client.talk.unsent();
            client.round(node, metrics, now, &mut self.buffer, &mut budget);
            if budget.answers > answers {
                last = place;
            }
            if client.talk.has_events() && !has_listened {
                listeners = listeners.saturating_add(1);
            }
            budget.unsent = budget.unsent.saturating_sub(unsent);
            budget.unsent = budget.unsent.saturating_add(client.talk.unsent());
            let is_waiting = client.talk.is_waiting();
            if is_waiting && !was_waiting {
                if waiting >= self.most_waiting {
                    client.talk.refuse_waiting();
                } else {
                    waiting = waiting.saturating_add(1);
                }
            } else if was_waiting && !is_waiting {
                waiting = waiting.saturating_sub(1);
            }
        }
        self.states = budget.states;
        if let Some(last) = last {
            self.first = last.saturating_add(1);
        }
        self.clients.retain(|client| !client.is_gone);
        if self.has_arrivals() && !self.has_room(self.waiting()) {
            self.make_room(now);
            self.clients.retain(|client| !client.is_gone);
        }
        let mut asked = Vec::new();
        for client in &self.clients {
            asked.extend(client.talk.number());
        }
        node.still_asked(&asked);
    }
}

/// The answer to a request on the port of the metrics, once all of it and the text are there.
fn answer(
    input: &[u8],
    hosts: Option<&[String]>,
    metrics: impl FnOnce() -> Option<String>,
) -> Option<Vec<u8>> {
    let has_end = input.windows(4).any(|end| end == b"\r\n\r\n");
    let (status, body) = if !has_end {
        if input.len() < MOST_REQUEST {
            return None;
        }
        ("431 Request Header Fields Too Large", String::new())
    } else if let Some(reason) = hosts.and_then(|names| refuses(input, names)) {
        ("403 Forbidden", format!("{reason}\n"))
    } else if input.starts_with(b"GET /metrics ") || input.starts_with(b"GET /metrics?") {
        ("200 OK", metrics()?)
    } else {
        ("404 Not Found", String::new())
    };
    let length = body.len();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\n\
         Content-Length: {length}\r\nConnection: close\r\n\r\n"
    );
    Some((head + &body).into_bytes())
}

impl Talk {
    fn wants_input(&self) -> bool {
        match self {
            Talk::Api(connection) => connection.wants_input(),
            Talk::Metrics { output, .. } => output.is_empty(),
        }
    }

    fn receive(&mut self, bytes: &[u8]) {
        match self {
            Talk::Api(connection) => connection.receive(bytes),
            Talk::Metrics { input, output, .. } => {
                if output.is_empty() {
                    input.extend_from_slice(bytes);
                }
            }
        }
    }

    fn serve<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        metrics: &impl Fn(&mut N) -> Option<String>,
    ) {
        match self {
            Talk::Api(connection) => connection.serve(node),
            Talk::Metrics {
                input,
                output,
                hosts,
                ..
            } => {
                if output.is_empty()
                    && let Some(answer) = answer(input, hosts.as_deref(), || metrics(node))
                {
                    *output = answer;
                }
            }
        }
    }

    fn awaits_metrics(&self) -> bool {
        match self {
            Talk::Api(_) => false,
            Talk::Metrics { input, output, .. } => output.is_empty() && !input.is_empty(),
        }
    }

    fn to_send(&self) -> &[u8] {
        match self {
            Talk::Api(connection) => connection.to_send(),
            Talk::Metrics { output, sent, .. } => output.get(*sent..).unwrap_or(&[]),
        }
    }

    fn unsent(&self) -> usize {
        match self {
            Talk::Api(connection) => connection.unsent(),
            Talk::Metrics { .. } => self.to_send().len(),
        }
    }

    fn sent(&mut self, count: usize) {
        match self {
            Talk::Api(connection) => connection.sent(count),
            Talk::Metrics { sent, .. } => *sent = sent.saturating_add(count),
        }
    }

    fn is_over(&self) -> bool {
        match self {
            Talk::Api(connection) => connection.is_over(),
            Talk::Metrics { output, sent, .. } => !output.is_empty() && *sent >= output.len(),
        }
    }

    fn has_events(&self) -> bool {
        match self {
            Talk::Api(connection) => connection.has_events(),
            Talk::Metrics { .. } => false,
        }
    }

    fn is_waiting(&self) -> bool {
        match self {
            Talk::Api(connection) => connection.is_waiting(),
            Talk::Metrics { .. } => false,
        }
    }

    /// The number of the answer that the node makes for it beside its chain.
    fn number(&self) -> Option<u64> {
        match self {
            Talk::Api(connection) => connection.number(),
            Talk::Metrics { .. } => None,
        }
    }

    fn refuse_waiting(&mut self) {
        if let Talk::Api(connection) = self {
            connection.refuse_waiting(BUSY);
        }
    }

    fn limit_answers(&mut self, room: usize) {
        if let Talk::Api(connection) = self {
            connection.limit_answers(room);
        }
    }

    fn limit_events(&mut self, is_full: bool) {
        if let Talk::Api(connection) = self {
            connection.limit_events(is_full);
        }
    }

    /// Refuses an answer in parts that was just made if there is no room for it. `unsent` is how
    /// many bytes wait besides.
    fn limit_parts(&mut self, budget: &mut Budget, unsent: usize) {
        if let Talk::Api(connection) = self
            && let Some(parts) = connection.new_parts()
        {
            let most = budget.most_unsent.saturating_sub(unsent);
            let has_room = parts.own_size() <= budget.room(unsent)
                && match parts.source() {
                    Some((root, state, size)) => budget.states.take(root, state, size, most),
                    None => true,
                };
            if !has_room {
                connection.refuse_parts();
            }
        }
    }

    /// Whether the socket's thread makes and sends the rest of an answer.
    fn is_sent_elsewhere(&self) -> bool {
        match self {
            Talk::Api(connection) => connection.is_sent_elsewhere(),
            Talk::Metrics { .. } => false,
        }
    }

    /// Whether the node works on an answer, which it gives in time.
    fn is_parked(&self) -> bool {
        match self {
            Talk::Api(connection) => connection.is_parked(),
            Talk::Metrics { .. } => false,
        }
    }
}

impl Client {
    /// Whether `round` reads what came, as it does until the TLS session is ready, after the
    /// last answer, and while the talk wants more.
    fn reads(&self) -> bool {
        let is_ready = match &self.secure {
            Some(secure) => secure.is_ready(),
            None => true,
        };
        !is_ready || self.is_shut || self.talk.wants_input()
    }

    fn round<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        metrics: &impl Fn(&mut N) -> Option<String>,
        now: u64,
        buffer: &mut [u8],
        budget: &mut Budget,
    ) {
        if self.secure.is_some() {
            self.secure_round(node, metrics, now, buffer, budget);
            return;
        }
        self.follow_parts(now);
        if self.is_gone {
            return;
        }
        for _ in 0..MOST_READS {
            if !self.is_shut && !self.talk.wants_input() {
                break;
            }
            match self.stream.read(buffer) {
                Ok(0) => {
                    self.is_gone = true;
                    return;
                }
                // After the last answer, this drops what still comes.
                Ok(count) => {
                    self.talk.receive(buffer.get(..count).unwrap_or(&[]));
                    if count < buffer.len() {
                        break;
                    }
                }
                Err(error) => {
                    self.is_gone |= !is_only_early(error.kind());
                    break;
                }
            }
        }
        self.answer(node, metrics, now, budget);
        if self.talk.is_over() && !self.is_shut {
            // Closing at once could throw away what the client hasn't read yet.
            self.is_shut = true;
            self.written = now;
            self.is_gone |= self.stream.shut().is_err();
            return;
        }
        self.wait(now);
    }

    /// The same with TLS: the socket's bytes go through the session, both ways.
    fn secure_round<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        metrics: &impl Fn(&mut N) -> Option<String>,
        now: u64,
        buffer: &mut [u8],
        budget: &mut Budget,
    ) {
        self.follow_parts(now);
        if self.is_gone {
            return;
        }
        if self.talk.is_sent_elsewhere() {
            self.is_behind = false;
            self.wait(now);
            return;
        }
        let Some(secure) = self.secure.as_mut() else {
            return;
        };
        let Some(session) = secure.session.as_mut() else {
            self.is_gone = true;
            return;
        };
        for _ in 0..MOST_READS {
            let is_ready = session.is_ready();
            if is_ready && !self.is_shut && !self.talk.wants_input() {
                break;
            }
            match self.stream.read(buffer) {
                Ok(0) => {
                    self.is_gone = true;
                    return;
                }
                Ok(count) => {
                    if session.receive(buffer.get(..count).unwrap_or(&[])).is_err() {
                        // The alert goes if it can at once.
                        secure.take();
                        let _ = self.stream.write(secure.waiting());
                        self.is_gone = true;
                        return;
                    }
                    if count < buffer.len() {
                        break;
                    }
                }
                Err(error) => {
                    self.is_gone |= !is_only_early(error.kind());
                    break;
                }
            }
        }
        // After the last answer, the talk drops what still comes.
        let plain = session.read();
        if !plain.is_empty() {
            self.talk.receive(&plain);
        }
        self.answer(node, metrics, now, budget);
        if self.is_gone {
            return;
        }
        let Some(secure) = self.secure.as_mut() else {
            return;
        };
        if self.talk.is_over() && !self.is_shut && self.talk.to_send().is_empty() {
            // close_notify goes after the answer. Closing at once could throw away what
            // the client hasn't read yet.
            if let Some(session) = &mut secure.session {
                session.close();
            }
            self.is_shut = true;
            self.written = now;
        }
        self.write_sealed(now);
        let Some(secure) = self.secure.as_mut() else {
            return;
        };
        if self.is_shut && !secure.is_down && secure.waiting().is_empty() {
            secure.is_down = true;
            self.is_gone |= self.stream.shut().is_err();
            return;
        }
        self.wait(now);
    }

    /// Answers the requests that are there, one after another, as far as the socket takes the
    /// answers now and the round has time. Once it has room again it rings the bell, but
    /// nothing does for what could have been done here.
    fn answer<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        metrics: &impl Fn(&mut N) -> Option<String>,
        now: u64,
        budget: &mut Budget,
    ) {
        self.is_behind = false;
        // Of the bytes that wait, these were this client's when its round began.
        let others = budget.unsent.saturating_sub(self.talk.unsent());
        for _ in 0..MOST_ANSWERS {
            if budget.is_spent() {
                // The next round begins with it. What is made goes on.
                self.is_behind = true;
                self.send(now);
                return;
            }
            let had_answer = !self.talk.to_send().is_empty();
            let unsent = others.saturating_add(self.talk.unsent());
            self.talk.limit_answers(budget.room(unsent));
            self.talk.serve(node, metrics);
            self.talk.limit_parts(budget, others);
            let has_answer = !self.talk.to_send().is_empty();
            if has_answer && !had_answer {
                budget.answers = budget.answers.saturating_add(1);
            }
            self.hand_over(&budget.turns, now);
            self.send(now);
            if !has_answer || self.is_gone || !self.talk.to_send().is_empty() {
                return;
            }
        }
        self.is_behind = true;
    }

    /// Leaves an answer in parts to the thread that writes to the socket, from its head on. With TLS,
    /// that thread seals the parts, too, and has the session until all are sent. What this thread
    /// sealed before goes first.
    fn hand_over(&mut self, turns: &Turns, now: u64) {
        if let Talk::Api(connection) = &mut self.talk
            && let Some(parts) = connection.take_parts()
        {
            let head = connection.to_send().to_vec();
            connection.sent(head.len());
            let (first, session) = match &mut self.secure {
                None => (head, None),
                Some(secure) => {
                    let is_sealed = match &mut secure.session {
                        Some(session) => session.write(&head).is_ok(),
                        None => false,
                    };
                    if !is_sealed {
                        self.is_gone = true;
                        return;
                    }
                    secure.take();
                    let first = secure.waiting().to_vec();
                    secure.sealed = Vec::new();
                    secure.sent = 0;
                    (first, secure.session.take())
                }
            };
            self.left = parts.length();
            self.written = now;
            self.is_gone |= self
                .stream
                .write_parts(first, parts, turns, session)
                .is_err();
        }
    }

    /// Looks how far that thread has come. Only a whole part counts as written, so that nobody
    /// keeps a state by reading a byte now and then.
    fn follow_parts(&mut self, now: u64) {
        if !self.talk.is_sent_elsewhere() {
            return;
        }
        match self.stream.left() {
            Ok(Some(left)) => {
                if left < self.left {
                    self.left = left;
                    self.written = now;
                }
            }
            Ok(None) => {
                if let Some(secure) = &mut self.secure {
                    secure.session = self.stream.take_session();
                    if secure.session.is_none() {
                        self.is_gone = true;
                        return;
                    }
                }
                self.written = now;
                if let Talk::Api(connection) = &mut self.talk {
                    connection.parts_are_sent();
                }
            }
            Err(_) => self.is_gone = true,
        }
    }

    /// Writes to the socket what waits, as far as it takes it now. That can take several
    /// writes, as a large answer's head and body are apart.
    fn write(&mut self, now: u64) {
        loop {
            let waiting = self.talk.to_send();
            if waiting.is_empty() {
                return;
            }
            match self.stream.write(waiting) {
                Ok(0) => return,
                Ok(count) => {
                    self.talk.sent(count);
                    self.written = now;
                }
                Err(error) => {
                    self.is_gone |= !is_only_early(error.kind());
                    return;
                }
            }
        }
    }

    /// With TLS, hands the session what waits, up to a limit. Gives how much that was, and
    /// nothing if the client is gone.
    fn seal(&mut self) -> Option<usize> {
        let Some(secure) = self.secure.as_mut() else {
            return Some(0);
        };
        let waiting = self.talk.to_send();
        if !waiting.is_empty()
            && secure.waiting().len() < MOST_SEALED
            && let Some(session) = &mut secure.session
            && session.is_ready()
        {
            let count = waiting.len().min(MOST_SEALED);
            if session.write(waiting.get(..count).unwrap_or(&[])).is_err() {
                self.is_gone = true;
                return None;
            }
            self.talk.sent(count);
            return Some(count);
        }
        Some(0)
    }

    /// Then writes to the socket what the session has sealed.
    fn write_sealed(&mut self, now: u64) {
        let Some(secure) = self.secure.as_mut() else {
            return;
        };
        secure.take();
        let waiting = secure.waiting();
        if !waiting.is_empty() {
            match self.stream.write(waiting) {
                Ok(count) => {
                    secure.sent = secure.sent.saturating_add(count);
                    self.written = now;
                }
                Err(error) => self.is_gone |= !is_only_early(error.kind()),
            }
        }
    }

    /// Sends what waits, as far as the socket takes it now, and nothing else. With TLS, a large
    /// answer goes on in the next round, or the others would wait for all of it.
    fn send(&mut self, now: u64) {
        if self.secure.is_none() {
            self.write(now);
            return;
        }
        let mut sealed = 0usize;
        while let Some(count) = self.seal() {
            self.write_sealed(now);
            let is_full = match &self.secure {
                Some(secure) => !secure.waiting().is_empty(),
                None => true,
            };
            if count == 0 || is_full || self.is_gone {
                return;
            }
            sealed = sealed.saturating_add(count);
            if sealed >= MOST_SEALED {
                self.is_behind |= !self.talk.to_send().is_empty();
                return;
            }
        }
    }

    /// Whether it has been silent for a while, though the node owes it nothing. A stream of
    /// events may be silent.
    fn is_idle(&self, now: u64) -> bool {
        let is_owed = self.is_behind
            || self.talk.is_waiting()
            || self.talk.is_parked()
            || self.talk.has_events();
        !is_owed && now.saturating_sub(self.written) >= IDLE_SECONDS
    }

    /// Ends a client that takes too long, and keeps a stream of events alive.
    fn wait(&mut self, now: u64) {
        let silence = now.saturating_sub(self.written);
        if self.is_shut {
            self.is_gone |= silence > LAST_SECONDS;
        } else if self.talk.is_waiting() {
            self.is_gone |= silence > WAIT_SECONDS;
        } else if self.talk.has_events() && self.talk.to_send().is_empty() {
            if silence >= COMMENT_SECONDS
                && let Talk::Api(connection) = &mut self.talk
            {
                connection.keep_alive();
            }
        } else if !self.talk.is_parked() {
            self.is_gone |= silence > MOST_SECONDS;
        }
    }
}

/// Whether an error only says to come back later.
fn is_only_early(kind: ErrorKind) -> bool {
    kind == ErrorKind::WouldBlock || kind == ErrorKind::Interrupted
}
