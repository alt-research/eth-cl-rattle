// Reading requests of HTTP/1.1.

use crate::chunks::{Chunked, unchunk};
use crate::hosts::Sender;

/// The most bytes in the lines before a body.
const MOST_HEAD: usize = 16 << 10;
/// The longest body of a request that needs none.
const MOST_UNUSED: usize = 64 << 10;
/// The longest body of most requests that have one: the numbers or keys of some ten
/// thousand validators, or what they sign in a slot.
const MOST_BODY: usize = 8 << 20;
/// The longest body with a block or a payload. Twenty blobs take 3 MiB as SSZ, and twice as much as
/// JSON, and a payload has at most 10 MiB.
const MOST_BLOCK: usize = 32 << 20;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub method: String,
    /// The path and the query, as they came.
    pub target: String,
    /// What the `Accept` headers say, with commas between them.
    pub accept: Option<String>,
    /// The type of the body, as it came.
    pub content_type: Option<String>,
    /// The fork that the body is of, as the header `Eth-Consensus-Version` names it.
    pub version: Option<String>,
    /// Whether the blobs are in the body, as the header `Eth-Blob-Data-Included` says.
    pub has_blobs: Option<bool>,
    /// Whether another request may follow on the same connection.
    pub keeps_alive: bool,
    pub body: Vec<u8>,
    /// The node's number for this request, once it has said that its answer comes later.
    pub ticket: Option<u64>,
    /// The number under which the node makes the answer beside its chain, once it does.
    pub number: Option<u64>,
    /// Whether the node answers it in its turn, so that it isn't one that waits long.
    pub is_soon: bool,
    /// From Gloas on, the builder whose bid a signed block takes, as the header
    /// `Eth-Builder-Url` names it.
    pub builder_url: Option<String>,
}

/// A request whose body is still missing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Head {
    pub request: Request,
    /// How long the body is, unless it comes in chunks.
    pub length: usize,
    /// Whether the body comes in chunks, whose lengths are told one by one.
    pub chunked: bool,
    /// How long the body may be.
    pub most: usize,
    /// Whether the client waits for a word before it sends the body.
    pub waits: bool,
    /// Who sends it, as far as it says.
    pub sender: Sender,
}

/// The status to answer with, and why. Nothing after it can be read.
pub(crate) type Bad = (u16, &'static str);

/// How far a request has come.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Parsed {
    /// More bytes are needed.
    More,
    /// The request, and how many bytes it took.
    Done { request: Request, used: usize },
    /// The status to answer with, and why. Nothing after it can be read.
    Bad(u16, &'static str),
}

/// Where the empty line that ends the head begins, looking from a place on.
fn head_end(bytes: &[u8], from: usize) -> Option<usize> {
    for at in from..bytes.len() {
        if bytes.get(at..at.saturating_add(4)) == Some(b"\r\n\r\n") {
            return Some(at);
        }
    }
    None
}

/// Whether a text is a name as HTTP has them, such as that of a header.
fn is_token(text: &str) -> bool {
    for byte in text.bytes() {
        if !byte.is_ascii_alphanumeric() && !b"!#$%&'*+-.^_`|~".contains(&byte) {
            return false;
        }
    }
    !text.is_empty()
}

/// Whether a list with commas has a word.
fn has_word(list: &str, word: &str) -> bool {
    for entry in list.split(',') {
        if entry.trim().eq_ignore_ascii_case(word) {
            return true;
        }
    }
    false
}

/// How long the body of a request may be. It is in memory as a whole.
fn most_body(method: &str, target: &str) -> usize {
    if method != "POST" {
        return MOST_UNUSED;
    }
    let path = match target.split_once('?') {
        Some((path, _)) => path,
        None => target,
    };
    match path {
        "/eth/v1/beacon/blocks"
        | "/eth/v2/beacon/blocks"
        | "/eth/v1/beacon/execution_payload_envelopes" => MOST_BLOCK,
        _ => MOST_BODY,
    }
}

/// The length of a body. Servers that read it differently from each other can be
/// fooled about where the next request starts, so only plain digits count.
fn length_of(text: &str) -> Option<usize> {
    if text.is_empty() || text.len() > 15 {
        return None;
    }
    crate::ids::number(text).map(|length| length as usize)
}

/// Reads one request from the bytes that have come so far.
pub fn parse_request(bytes: &[u8]) -> Parsed {
    let end = match find_head(bytes, 0) {
        Ok(Some(end)) => end,
        Ok(None) => return Parsed::More,
        Err((status, reason)) => return Parsed::Bad(status, reason),
    };
    let Head {
        mut request,
        length,
        chunked,
        most,
        ..
    } = match parse_head(bytes, end) {
        Ok(head) => head,
        Err((status, reason)) => return Parsed::Bad(status, reason),
    };
    let start = end.saturating_add(4);
    if chunked {
        let rest = bytes.get(start..).unwrap_or(&[]);
        return match unchunk(rest, most) {
            Ok(Chunked::More) => Parsed::More,
            Ok(Chunked::Done { body, used }) => {
                request.body = body;
                Parsed::Done {
                    request,
                    used: start.saturating_add(used),
                }
            }
            Err((status, reason)) => Parsed::Bad(status, reason),
        };
    }
    let used = start.saturating_add(length);
    let Some(body) = bytes.get(start..used) else {
        return Parsed::More;
    };
    request.body = body.to_vec();
    Parsed::Done { request, used }
}

/// Where the head ends, looking from a place on. `None` as long as the end is missing.
pub(crate) fn find_head(bytes: &[u8], from: usize) -> Result<Option<usize>, Bad> {
    let end = head_end(bytes, from);
    if end.unwrap_or(bytes.len()) > MOST_HEAD {
        return Err((431, "the headers are too long"));
    }
    Ok(end)
}

/// Reads the head, which ends at a place.
pub(crate) fn parse_head(bytes: &[u8], end: usize) -> Result<Head, Bad> {
    let Some(Ok(head)) = bytes.get(..end).map(std::str::from_utf8) else {
        return Err((400, "the headers aren't text"));
    };
    for byte in head.bytes() {
        if byte == 0 || byte == 0x7f {
            return Err((400, "the headers have control characters"));
        }
    }
    let mut lines = head.split("\r\n");
    let mut words = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err((400, "the first line isn't a method, a path and a version"));
    };
    if !is_token(method) {
        return Err((400, "there is no such method"));
    }
    let is_newer = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err((505, "only HTTP/1 is spoken here")),
    };
    let mut request = Request {
        method: method.to_string(),
        target: String::new(),
        accept: None,
        content_type: None,
        version: None,
        has_blobs: None,
        keeps_alive: is_newer,
        body: Vec::new(),
        ticket: None,
        is_soon: false,
        number: None,
        builder_url: None,
    };
    // Proxies may send the whole address.
    if let Some(rest) = target.strip_prefix("http://") {
        match rest.split_once('/') {
            Some((_, path)) => {
                request.target.push('/');
                request.target.push_str(path);
            }
            None => request.target.push('/'),
        }
    } else {
        request.target.push_str(target);
    }
    let mut sender = Sender::default();
    let mut length = None;
    let mut chunked = false;
    let mut waits = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err((400, "a header has no colon"));
        };
        if !is_token(name) {
            return Err((400, "a header has a bad name"));
        }
        // A lone end of a line could hide another header from some readers.
        if value.contains(['\r', '\n']) {
            return Err((400, "a header has a bad value"));
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if sender.host.is_some() {
                return Err((400, "there are two hosts"));
            }
            sender.take(name, value);
        } else if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err((400, "there are two lengths"));
            }
            length = length_of(value);
            if length.is_none() {
                return Err((400, "the length isn't a number"));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // Only chunks are understood, and only once: readers that took other codings
            // could disagree about where the body ends.
            if chunked {
                return Err((400, "there are two transfer codings"));
            }
            if !value.eq_ignore_ascii_case("chunked") {
                return Err((
                    501,
                    "bodies come in one piece or in chunks, and not otherwise",
                ));
            }
            if !is_newer {
                return Err((400, "HTTP/1.0 has no chunks"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("expect") {
            // Clients want to know whether a large body is welcome.
            if !value.eq_ignore_ascii_case("100-continue") {
                return Err((417, "this expectation can't be met"));
            }
            waits = is_newer;
        } else if name.eq_ignore_ascii_case("content-type") {
            if request.content_type.is_some() {
                return Err((400, "there are two types of the body"));
            }
            request.content_type = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("content-encoding") {
            if !value.eq_ignore_ascii_case("identity") {
                return Err((415, "bodies can't be compressed"));
            }
        } else if name.eq_ignore_ascii_case("eth-consensus-version") {
            if request.version.is_some() {
                return Err((400, "there are two versions"));
            }
            request.version = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("eth-blob-data-included") {
            if request.has_blobs.is_some() {
                return Err((400, "it is said twice whether there are blobs"));
            }
            request.has_blobs = if value.eq_ignore_ascii_case("true") {
                Some(true)
            } else if value.eq_ignore_ascii_case("false") {
                Some(false)
            } else {
                return Err((400, "Eth-Blob-Data-Included is neither true nor false"));
            };
        } else if name.eq_ignore_ascii_case("eth-builder-url") {
            if request.builder_url.is_some() {
                return Err((400, "there are two builders"));
            }
            request.builder_url = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("connection") {
            if has_word(value, "close") {
                request.keeps_alive = false;
            }
        } else if name.eq_ignore_ascii_case("accept") {
            request.accept = Some(match &request.accept {
                Some(before) => format!("{before},{value}"),
                None => value.to_string(),
            });
        } else {
            sender.take(name, value);
        }
    }
    if is_newer && sender.host.is_none() {
        return Err((400, "there is no host"));
    }
    // With both, a proxy and this could disagree about where the next request starts.
    if chunked && length.is_some() {
        return Err((400, "a body comes in chunks or with its length, not both"));
    }
    let length = length.unwrap_or(0);
    let most = most_body(method, &request.target);
    if length > most {
        return Err((413, "the body is too long"));
    }
    Ok(Head {
        request,
        length,
        chunked,
        most,
        waits,
        sender,
    })
}
