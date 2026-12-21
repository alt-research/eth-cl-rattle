// One client's connection. Who has the socket passes bytes in and out.

use crate::answers::answer;
use crate::events::{Event, Topics};
use crate::node::Node;
use crate::request::{MOST_REQUEST, Parsed, head_end, parse_from, parse_request};
use crate::response::Response;
use crate::validating::Validating;

/// How many bytes of events may wait for a client that reads slowly. Then it is
/// cut off, since others must not wait for it, nor may memory fill up.
const MOST_WAITING: usize = 4 << 20;

/// The state of a connection. It answers one request after another, and reads
/// the next one only after the answer is sent.
pub struct Connection {
    input: Vec<u8>,
    /// Where to go on looking for the end of the headers.
    searched: usize,
    head: Vec<u8>,
    body: Vec<u8>,
    /// How much of the head is sent, and after it of the body.
    sent: usize,
    /// What the client wants events of, if it asked for them.
    topics: Option<Topics>,
    is_closing: bool,
}

impl Connection {
    pub fn new() -> Connection {
        Connection {
            input: Vec::new(),
            searched: 0,
            head: Vec::new(),
            body: Vec::new(),
            sent: 0,
            topics: None,
            is_closing: false,
        }
    }

    /// Whether to read from the socket. Otherwise, the client has to take its
    /// answer first.
    pub fn wants_input(&self) -> bool {
        !self.is_closing && self.to_send().is_empty()
    }

    /// Takes bytes from the client.
    pub fn receive(&mut self, bytes: &[u8]) {
        // Who waits for events has nothing more to say.
        if self.topics.is_none() && !self.is_closing {
            self.input.extend_from_slice(bytes);
        }
    }

    /// Answers the next request, if all of it is there and the one before is done.
    pub fn serve<N: Node + Validating>(&mut self, node: &mut N) {
        if !self.wants_input() || self.topics.is_some() {
            return;
        }
        let parsed = match head_end(&self.input, self.searched) {
            Some(end) => {
                self.searched = end;
                parse_from(&self.input, end)
            }
            None => {
                // The end may have come in part.
                self.searched = self.input.len().saturating_sub(3);
                if self.input.len() > MOST_REQUEST {
                    parse_request(&self.input)
                } else {
                    Parsed::More
                }
            }
        };
        match parsed {
            Parsed::More => {}
            Parsed::Bad(status, reason) => {
                self.input = Vec::new();
                self.reply(Response::error(status, reason), false, false);
            }
            Parsed::Done { request, used } => {
                self.input = self.input.get(used..).unwrap_or(&[]).to_vec();
                self.searched = 0;
                let answer = answer(node, &request);
                let is_only_head = request.method == "HEAD";
                let has_events = answer.topics.is_some() && !is_only_head;
                let keeps_alive = request.keeps_alive
                    && answer.topics.is_none()
                    && !answer.response.has_no_length();
                self.reply(answer.response, keeps_alive, is_only_head);
                if has_events {
                    self.topics = answer.topics;
                    self.is_closing = false;
                    self.keep_alive();
                }
            }
        }
    }

    fn reply(&mut self, response: Response, keeps_alive: bool, is_only_head: bool) {
        self.head = response.head(keeps_alive);
        self.sent = 0;
        self.body = if is_only_head {
            Vec::new()
        } else {
            response.body
        };
        self.is_closing = !keeps_alive;
    }

    /// The bytes to send next. More may follow after them.
    pub fn to_send(&self) -> &[u8] {
        match self.sent.checked_sub(self.head.len()) {
            Some(sent) => self.body.get(sent..).unwrap_or(&[]),
            None => self.head.get(self.sent..).unwrap_or(&[]),
        }
    }

    /// Says how many of these bytes were sent.
    pub fn sent(&mut self, count: usize) {
        self.sent = self.sent.saturating_add(count);
        if self.to_send().is_empty() {
            self.head = Vec::new();
            self.body = Vec::new();
            self.sent = 0;
        }
    }

    /// Whether to close the connection now.
    pub fn is_over(&self) -> bool {
        self.is_closing && self.to_send().is_empty()
    }

    /// Whether this client gets events. It may then stay silent for as long as it
    /// likes. Others should be cut off after some time.
    pub fn has_events(&self) -> bool {
        self.topics.is_some()
    }

    /// Passes an event on, if the client asked for its topic.
    pub fn publish(&mut self, event: &Event) {
        if self
            .topics
            .as_ref()
            .is_some_and(|topics| topics.has(event.topic()))
        {
            self.add(event.as_bytes());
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

impl Default for Connection {
    fn default() -> Connection {
        Connection::new()
    }
}
