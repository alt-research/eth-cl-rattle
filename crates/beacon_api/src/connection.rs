// One client's connection. Who has the socket passes bytes in and out.

use crate::answers::{answer, respond};
use crate::chunks::{Chunked, Progress, unchunk_more};
use crate::events::{Event, Topics};
use crate::exploring::Exploring;
use crate::hosts::is_known;
use crate::node::Node;
use crate::parts::Parts;
use crate::request::{Head, Request, find_head, parse_head};
use crate::response::Response;
use crate::validating::Validating;

/// How many bytes of events may wait for a client that reads slowly. Then it is
/// cut off, since others must not wait for it, nor may memory fill up.
const MOST_WAITING: usize = 4 << 20;

/// How many bytes of its next requests a client may send while it waits for an answer that
/// is being made. Reading them shows whether the client is still there.
const MOST_EARLY: usize = 1 << 16;

/// Up to so many bytes, an answer's body goes together with its head, so that both are written
/// at once and small answers are one packet.
const MOST_TOGETHER: usize = 1 << 16;

/// What a client is told that waits before it sends a body.
const GO_ON: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// What a client is told whose answer is too large for now.
const TOO_LARGE_NOW: &str = "Other large answers are being sent: ask again later";
/// What a client is told that wants events when as many others get them as may.
const TOO_MANY_LISTEN: &str = "Too many clients get events: ask again later";
/// What a client is told that calls this machine by a name that others could have.
const OTHER_HOST: &str =
    "The host of a request has to be localhost, an address or a name that this node allows";

/// The state of a connection. It answers one request after another, and reads
/// the next one only after the answer is sent.
pub struct Connection {
    /// What came and isn't used yet. Once a head is read, this starts with its body.
    input: Vec<u8>,
    /// The request whose body is still coming, so that its head is read only once.
    started: Option<Head>,
    /// Where to go on looking for the end of the headers.
    searched: usize,
    /// How far a body in chunks has come.
    chunks: Progress,
    head: Vec<u8>,
    body: Vec<u8>,
    /// How much of the head is sent, and after it of the body.
    sent: usize,
    /// The parts of a large answer whose bodies follow, one after the other, and the number of
    /// the next one.
    parts: Option<(Parts, usize)>,
    /// Whether somebody else sends the parts of an answer now, and how many bytes of memory they
    /// take.
    sent_elsewhere: Option<usize>,
    /// What the client wants events of, if it asked for them.
    topics: Option<Topics>,
    is_closing: bool,
    /// A request whose answer isn't there yet. It is asked again in each round, with the
    /// node's ticket or number if it gave one.
    waiting: Option<Request>,
    /// How long an answer may be now.
    room: usize,
    /// Whether as many others get events as may.
    is_full: bool,
    /// If not every name of this machine will do, those that do besides its addresses.
    hosts: Option<Vec<String>>,
}

impl Connection {
    pub fn new() -> Connection {
        Connection {
            input: Vec::new(),
            started: None,
            searched: 0,
            chunks: Progress::default(),
            head: Vec::new(),
            body: Vec::new(),
            sent: 0,
            parts: None,
            sent_elsewhere: None,
            topics: None,
            is_closing: false,
            waiting: None,
            room: usize::MAX,
            is_full: false,
            hosts: None,
        }
    }

    /// Says how long an answer's body may be now. A longer one is made, but not kept: the
    /// client is told to ask again later, while others take theirs.
    pub fn limit_answers(&mut self, room: usize) {
        self.room = room;
    }

    /// Says whether as many other clients get events as may. One more is then told to ask again
    /// later.
    pub fn limit_events(&mut self, is_full: bool) {
        self.is_full = is_full;
    }

    /// From now on, only answers requests whose `Host` is an address, `localhost` or one of
    /// these names. That keeps web pages out which have their own name lead here. The name `*`
    /// is any.
    pub fn limit_hosts(&mut self, names: &[String]) {
        self.hosts = Some(names.to_vec());
    }

    /// Whether the client waits for something that is being made, such as an old state, which
    /// can take long.
    pub fn is_waiting(&self) -> bool {
        self.waiting
            .as_ref()
            .is_some_and(|request| request.ticket.is_none() && !request.is_soon)
    }

    /// Whether to read from the socket. Otherwise, the client has to take its
    /// answer first.
    pub fn wants_input(&self) -> bool {
        !self.is_closing
            && !self.is_answering()
            && !self.is_parked()
            && (self.waiting.is_none() || self.input.len() < MOST_EARLY)
    }

    /// Whether the node is working on the answer to a request that it gave a ticket, or answers
    /// it in its turn. The client then waits for the node, which answers in time, and not the
    /// other way round.
    pub fn is_parked(&self) -> bool {
        self.waiting
            .as_ref()
            .is_some_and(|request| request.ticket.is_some() || request.is_soon)
    }

    /// The number of the answer that the node makes for this client beside its chain.
    pub fn number(&self) -> Option<u64> {
        self.waiting.as_ref()?.number
    }

    /// Takes bytes from the client.
    pub fn receive(&mut self, bytes: &[u8]) {
        // Who waits for events has nothing more to say.
        if self.topics.is_none() && !self.is_closing {
            self.input.extend_from_slice(bytes);
        }
    }

    /// Answers the next request, if all of it is there and the one before is done.
    pub fn serve<N: Node + Validating + Exploring>(&mut self, node: &mut N) {
        if self.is_closing || self.is_answering() || self.topics.is_some() {
            return;
        }
        let request = match self.waiting.take() {
            Some(request) => Some(request),
            None => self.next_request(),
        };
        if let Some(mut request) = request {
            let answer = answer(node, &request);
            if answer.response.is_later() {
                wait_for(&mut request, &answer.response);
                self.waiting = Some(request);
                return;
            }
            let is_only_head = request.method == "HEAD";
            let mut has_events = answer.topics.is_some() && !is_only_head;
            let keeps_alive =
                request.keeps_alive && answer.topics.is_none() && !answer.response.has_no_length();
            let mut response = answer.response;
            if has_events && self.is_full {
                response = Response::error(503, TOO_MANY_LISTEN);
                has_events = false;
            }
            if !is_only_head && response.body.len() > self.room {
                response = Response::error(503, TOO_LARGE_NOW);
            }
            self.reply(response, keeps_alive, is_only_head);
            if has_events {
                self.topics = answer.topics;
                self.is_closing = false;
                self.keep_alive();
            }
        }
    }

    /// Takes the next request out of the input, if all of it is there. If it can't be read,
    /// this answers that, and nothing after it counts.
    fn next_request(&mut self) -> Option<Request> {
        if self.started.is_none() {
            let end = match find_head(&self.input, self.searched) {
                Ok(Some(end)) => end,
                Ok(None) => {
                    // The end may have come in part.
                    self.searched = self.input.len().saturating_sub(3);
                    return None;
                }
                Err((status, reason)) => {
                    self.refuse(status, reason);
                    return None;
                }
            };
            let head = match parse_head(&self.input, end) {
                Ok(head) => head,
                Err((status, reason)) => {
                    self.refuse(status, reason);
                    return None;
                }
            };
            if let (Some(names), Some(host)) = (&self.hosts, &head.host)
                && !is_known(host, names)
            {
                self.refuse(403, OTHER_HOST);
                return None;
            }
            // Only a little of the body can be here, so this copies little.
            self.input = self
                .input
                .get(end.saturating_add(4)..)
                .unwrap_or(&[])
                .to_vec();
            self.searched = 0;
            if head.waits && self.input.is_empty() && (head.length > 0 || head.chunked) {
                self.head = GO_ON.to_vec();
                self.sent = 0;
            }
            self.started = Some(head);
        }
        let head = self.started.as_ref()?;
        if head.chunked {
            return match unchunk_more(&self.input, head.most, &mut self.chunks) {
                Ok(Chunked::More) => {
                    // The chunks that came are in the body now.
                    let read = self.chunks.take_read();
                    if read > 0 {
                        self.input = self.input.get(read..).unwrap_or(&[]).to_vec();
                    }
                    None
                }
                Ok(Chunked::Done { body, used }) => {
                    let mut request = self.started.take()?.request;
                    self.input = self.input.get(used..).unwrap_or(&[]).to_vec();
                    request.body = body;
                    Some(request)
                }
                Err((status, reason)) => {
                    self.started = None;
                    self.chunks = Progress::default();
                    self.refuse(status, reason);
                    None
                }
            };
        }
        let length = head.length;
        if self.input.len() < length {
            return None;
        }
        let mut request = self.started.take()?.request;
        // The body is as good as all of the input, so it isn't copied.
        let rest = self.input.get(length..).unwrap_or(&[]).to_vec();
        self.input.truncate(length);
        request.body = std::mem::replace(&mut self.input, rest);
        Some(request)
    }

    /// Tells the client whose request waits that the node is too busy for it now, so that it
    /// asks again later. One with a ticket still gets its answer.
    pub fn refuse_waiting(&mut self, reason: &str) {
        if self.is_waiting()
            && let Some(request) = self.waiting.take()
        {
            let is_only_head = request.method == "HEAD";
            self.reply(
                Response::error(503, reason),
                request.keeps_alive,
                is_only_head,
            );
        }
    }

    fn refuse(&mut self, status: u16, reason: &str) {
        self.input = Vec::new();
        self.reply(Response::error(status, reason), false, false);
    }

    fn reply(&mut self, response: Response, keeps_alive: bool, is_only_head: bool) {
        self.head = response.head(keeps_alive);
        self.sent = 0;
        (self.body, self.parts) = if is_only_head {
            (Vec::new(), None)
        } else {
            (response.body, response.parts.map(|parts| (*parts, 0)))
        };
        if self.body.len() <= MOST_TOGETHER {
            self.head.extend_from_slice(&self.body);
            self.body = Vec::new();
        }
        self.is_closing = !keeps_alive;
    }

    /// Whether an answer isn't sent yet, or not all of it.
    fn is_answering(&self) -> bool {
        !self.to_send().is_empty() || self.sent_elsewhere.is_some()
    }

    /// The answer in parts that comes next, if nothing of it was sent yet. So it can still be
    /// refused.
    pub fn new_parts(&mut self) -> Option<&mut Parts> {
        match &mut self.parts {
            Some((parts, 0)) if self.sent == 0 => Some(parts),
            _ => None,
        }
    }

    /// Tells the client to ask again later, instead of this answer. It can stay if it wants to.
    pub fn refuse_parts(&mut self) {
        if self.new_parts().is_some() {
            let keeps_alive = !self.is_closing;
            self.reply(Response::error(503, TOO_LARGE_NOW), keeps_alive, false);
        }
    }

    /// Gives the parts of an answer to somebody who makes and sends them, after what `to_send`
    /// has now. Until `parts_are_sent`, the client is neither read from nor answered.
    pub fn take_parts(&mut self) -> Option<Parts> {
        self.new_parts()?;
        let (parts, _) = self.parts.take()?;
        self.sent_elsewhere = Some(parts.own_size());
        Some(parts)
    }

    /// Whether somebody else sends the parts of an answer now.
    pub fn is_sent_elsewhere(&self) -> bool {
        self.sent_elsewhere.is_some()
    }

    /// Says that all parts are sent that `take_parts` gave.
    pub fn parts_are_sent(&mut self) {
        self.sent_elsewhere = None;
    }

    /// The bytes to send next. More may follow after them.
    pub fn to_send(&self) -> &[u8] {
        match self.sent.checked_sub(self.head.len()) {
            Some(sent) => self.body.get(sent..).unwrap_or(&[]),
            None => self.head.get(self.sent..).unwrap_or(&[]),
        }
    }

    /// How many bytes of memory the answer still takes: what isn't sent yet of its head and its
    /// body, or what its parts are made from. The state isn't counted: `Parts::source` gives it.
    pub fn unsent(&self) -> usize {
        let length = self.head.len().saturating_add(self.body.len());
        let own = match &self.parts {
            Some((parts, _)) => parts.own_size(),
            None => self.sent_elsewhere.unwrap_or(0),
        };
        length.saturating_sub(self.sent).saturating_add(own)
    }

    /// Says how many of these bytes were sent.
    pub fn sent(&mut self, count: usize) {
        self.sent = self.sent.saturating_add(count);
        if self.to_send().is_empty() {
            self.head = Vec::new();
            self.sent = 0;
            self.make_part();
        }
    }

    /// Makes the next part of a large answer the body, or frees the body after the last one.
    fn make_part(&mut self) {
        if let Some((parts, number)) = &mut self.parts {
            self.body.clear();
            let made = parts.put(*number, &mut self.body);
            *number = number.saturating_add(1);
            match made {
                Some(true) => return,
                // Another length than the client was told, who sees that the answer has no end.
                Some(false) => self.is_closing = true,
                None => {}
            }
        }
        self.parts = None;
        self.body = Vec::new();
    }

    /// Whether to close the connection now.
    pub fn is_over(&self) -> bool {
        self.is_closing && !self.is_answering()
    }

    /// Whether this client gets events. It may then stay silent for as long as it
    /// likes. Others should be cut off after some time.
    pub fn has_events(&self) -> bool {
        self.topics.is_some()
    }

    /// What this client gets events of.
    pub fn topics(&self) -> Topics {
        self.topics.unwrap_or_default()
    }

    /// Passes an event on, if the client asked for its topic.
    pub fn publish(&mut self, event: &Event) {
        if self.topics().has(event.topic()) {
            self.add(event.as_bytes());
        }
    }

    /// Says that events of these topics are lost. A client that wanted one gets what came before,
    /// and then the stream ends, so that it doesn't go on as if it had heard all.
    pub fn miss(&mut self, lost: Topics) {
        if self.topics().meets(lost) {
            self.topics = None;
            self.is_closing = true;
        }
    }

    /// Sends a comment to a client that gets events, so that neither it nor a proxy
    /// thinks that the connection is dead. Do so when nothing was sent for a while.
    pub fn keep_alive(&mut self) {
        if self.topics.is_some() {
            self.add(b":\n\n");
        }
    }

    fn add(&mut self, bytes: &[u8]) {
        if let Some(sent) = self.sent.checked_sub(self.head.len()) {
            // What was sent makes room, but only once that is worth the copy.
            if sent >= self.body.len() / 2 {
                self.body = self.body.get(sent..).unwrap_or(&[]).to_vec();
                self.head = Vec::new();
                self.sent = 0;
            }
        }
        if self.to_send().len().saturating_add(bytes.len()) > MOST_WAITING {
            self.head = Vec::new();
            self.body = Vec::new();
            self.sent = 0;
            self.topics = None;
            self.is_closing = true;
            return;
        }
        self.body.extend_from_slice(bytes);
    }
}

/// Notes how a request goes on to wait for its answer.
fn wait_for(request: &mut Request, answer: &Response) {
    request.ticket = answer.ticket();
    request.number = answer.number();
    request.is_soon = answer.is_soon();
    if request.number.is_some() {
        // The node has a copy.
        request.body = Vec::new();
    }
}

/// A request that a server on another thread has passed on to the node's.
pub struct Passed {
    request: Request,
    has_waited: bool,
}

impl Passed {
    pub fn new(request: Request) -> Passed {
        Passed {
            request,
            has_waited: false,
        }
    }

    /// Answers it, or gives `None` if the answer comes later. Then this has to be called again
    /// in each round.
    pub fn serve<N: Node + Validating + Exploring>(&mut self, node: &mut N) -> Option<Response> {
        let answer = respond(node, &self.request);
        if !answer.is_later() {
            return Some(answer);
        }
        self.has_waited = true;
        wait_for(&mut self.request, &answer);
        None
    }

    /// Whether it waits for something that is being made, such as an old state, which can take
    /// long.
    pub fn is_waiting(&self) -> bool {
        self.has_waited && self.request.ticket.is_none()
    }

    /// The number of the answer that the node makes for it beside its chain.
    pub fn number(&self) -> Option<u64> {
        self.request.number
    }
}

#[cfg(test)]
impl Connection {
    /// How many bytes of what came are kept, with the body of chunks so far.
    pub(crate) fn kept(&self) -> usize {
        self.input.len().saturating_add(self.chunks.len())
    }
}

impl Default for Connection {
    fn default() -> Connection {
        Connection::new()
    }
}
