// Answers of HTTP/1.1.

use crate::parts::Parts;
use crate::text::{Object, put_digits};
use types::Fork;

/// The form of an answer's body.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Json,
    Ssz,
    /// Server-sent events, which go on until one side closes the connection.
    Events,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Json => "application/json",
            Kind::Ssz => "application/octet-stream",
            Kind::Events => "text/event-stream",
        }
    }
}

/// The status of an answer that has to wait. HTTP has no such status, so none is sent.
const LATER: u16 = 0;
/// The same for one that the node makes beside its chain.
const BESIDE: u16 = 1;
/// The same for one that comes as soon as the node has its turn.
const SOON: u16 = 2;

/// An answer's body up to this size is made at once.
const SHORT: usize = 1 << 16;

pub struct Response {
    pub status: u16,
    /// `None` if there is no body.
    pub kind: Option<Kind>,
    /// The fork that the data is of, for the header `Eth-Consensus-Version`.
    pub version: Option<Fork>,
    /// More headers. Nothing in them comes from the client.
    pub fields: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// A long body, which is made while it is sent. Then `body` is empty.
    pub parts: Option<Box<Parts>>,
}

impl Response {
    pub(crate) fn json(body: Vec<u8>) -> Response {
        Response {
            status: 200,
            kind: Some(Kind::Json),
            version: None,
            fields: Vec::new(),
            body,
            parts: None,
        }
    }

    /// An answer that is made while it is sent, unless it is short.
    pub(crate) fn in_parts(kind: Kind, parts: Parts) -> Response {
        let mut response = Response {
            kind: Some(kind),
            ..Response::json(Vec::new())
        };
        if parts.length() <= SHORT {
            response.body = parts.whole();
        } else {
            response.parts = Some(Box::new(parts));
        }
        response
    }

    /// No answer yet: the request is answered again later, as it is still being worked on.
    pub(crate) fn later() -> Response {
        Response::empty(LATER)
    }

    /// The same, but the request has to be asked again with the ticket.
    pub(crate) fn later_with(ticket: u64) -> Response {
        Response {
            body: ticket.to_le_bytes().to_vec(),
            ..Response::empty(LATER)
        }
    }

    /// The same for an answer that the node makes beside its chain, under a number.
    pub(crate) fn later_beside(number: u64) -> Response {
        Response {
            body: number.to_le_bytes().to_vec(),
            ..Response::empty(BESIDE)
        }
    }

    /// The same for a request that was passed on to the node, and that it answers in its turn.
    pub(crate) fn soon(number: u64) -> Response {
        Response {
            body: number.to_le_bytes().to_vec(),
            ..Response::empty(SOON)
        }
    }

    /// What a client is told while the node has too much to do for its question.
    pub fn busy() -> Response {
        Response::error(503, "Other questions are being answered: ask again later")
    }

    /// The ticket of an answer that has to wait.
    pub(crate) fn ticket(&self) -> Option<u64> {
        self.number_for(LATER)
    }

    /// The number of one that is made beside the chain, or was passed on.
    pub(crate) fn number(&self) -> Option<u64> {
        self.number_for(BESIDE).or(self.number_for(SOON))
    }

    /// Whether the node answers it in its turn.
    pub(crate) fn is_soon(&self) -> bool {
        self.status == SOON
    }

    fn number_for(&self, status: u16) -> Option<u64> {
        if self.status != status {
            return None;
        }
        let bytes = <[u8; 8]>::try_from(self.body.as_slice()).ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    /// Whether the answer has to wait.
    pub(crate) fn is_later(&self) -> bool {
        self.status == LATER || self.status == BESIDE || self.status == SOON
    }

    /// Only a status.
    pub(crate) fn empty(status: u16) -> Response {
        Response {
            status,
            kind: None,
            version: None,
            fields: Vec::new(),
            body: Vec::new(),
            parts: None,
        }
    }

    /// An error, as the API shows them.
    pub(crate) fn error(status: u16, message: &str) -> Response {
        let mut body = Vec::new();
        let mut object = Object::open(&mut body);
        object.name(&mut body, "code");
        put_digits(&mut body, status as u64);
        object.text(&mut body, "message", message);
        object.close(&mut body);
        Response {
            status,
            ..Response::json(body)
        }
    }

    /// An error for a method that an endpoint doesn't have.
    pub(crate) fn wrong_method(allowed: &str) -> Response {
        let mut response = Response::error(405, &format!("this endpoint only takes {allowed}"));
        response.fields.push(("Allow", allowed.to_string()));
        response
    }

    /// Whether HTTP rules out a body and its length for this status.
    pub(crate) fn has_no_length(&self) -> bool {
        self.status < 200 || self.status == 204 || self.status == 304
    }

    /// How many bytes the body has.
    pub fn length(&self) -> usize {
        match &self.parts {
            Some(parts) => parts.length(),
            None => self.body.len(),
        }
    }

    /// The lines before the body.
    pub(crate) fn head(&self, keeps_alive: bool) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status));
        if let Some(kind) = self.kind {
            head.push_str(&format!("Content-Type: {}\r\n", kind.name()));
        }
        if let Some(fork) = self.version {
            head.push_str(&format!("Eth-Consensus-Version: {}\r\n", fork.name()));
        }
        for (name, value) in &self.fields {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if self.kind == Some(Kind::Events) {
            // Proxies shall neither keep nor hold back events.
            head.push_str("Cache-Control: no-store\r\nX-Accel-Buffering: no\r\n");
        } else if !self.has_no_length() {
            head.push_str(&format!("Content-Length: {}\r\n", self.length()));
        }
        if !keeps_alive {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        head.into_bytes()
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    }
}
