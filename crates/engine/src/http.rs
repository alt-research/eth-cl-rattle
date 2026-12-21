// As much of HTTP/1.1 as a client of JSON-RPC needs.

/// The largest answer that is read, which leaves room for a payload with its
/// blobs.
const MOST_BODY: usize = 256 << 20;
const MOST_HEAD: usize = 64 << 10;

/// Where an execution client listens.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Address {
    /// The host and the port, as `connect` takes them.
    pub host: String,
    pub path: String,
}

impl Address {
    /// Reads `http://HOST:PORT` with a path or without. There is no TLS.
    pub fn parse(url: &str) -> Option<Address> {
        let rest = url.strip_prefix("http://")?;
        let (host, path) = match rest.find('/') {
            Some(at) => (rest.get(..at)?, rest.get(at..)?),
            None => (rest, "/"),
        };
        if host.is_empty() || host.contains(['@', '?', '#', ' ']) {
            return None;
        }
        // Without a port, it is the Engine API's.
        let host = if host.contains(':') && !host.ends_with(']') {
            host.to_string()
        } else {
            format!("{host}:8551")
        };
        Some(Address {
            host,
            path: path.to_string(),
        })
    }
}

/// A request that posts some JSON, with a token.
pub fn post(address: &Address, token: &str, body: &str) -> Vec<u8> {
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\n",
        address.path, address.host
    );
    head.push_str("Content-Type: application/json\r\nAccept: application/json\r\n");
    head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

/// How far an answer has come.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Reading {
    /// More bytes are needed.
    More,
    /// The answer, and how many bytes it took.
    Done {
        status: u16,
        body: Vec<u8>,
        used: usize,
    },
    Bad(&'static str),
}

/// Where the line that starts at `start` ends.
fn line_end(bytes: &[u8], start: usize) -> Option<usize> {
    for at in start..bytes.len() {
        if bytes.get(at) == Some(&b'\r') && bytes.get(at.saturating_add(1)) == Some(&b'\n') {
            return Some(at);
        }
    }
    None
}

/// A number in decimal or, for the length of a chunk, in hexadecimal.
fn number(text: &str, is_hexadecimal: bool) -> Option<usize> {
    let text = text.trim();
    if text.is_empty() || text.len() > 15 {
        return None;
    }
    if is_hexadecimal {
        usize::from_str_radix(text, 16).ok()
    } else {
        usize::from_str_radix(text, 10).ok()
    }
}

/// Reads an answer from the bytes that have come so far.
pub fn read_response(bytes: &[u8]) -> Reading {
    let Some(first_end) = line_end(bytes, 0) else {
        return if bytes.len() > MOST_HEAD {
            Reading::Bad("its head is too long")
        } else {
            Reading::More
        };
    };
    let Some(Ok(first)) = bytes.get(..first_end).map(std::str::from_utf8) else {
        return Reading::Bad("its first line isn't text");
    };
    let mut words = first.split(' ');
    let (Some(version), Some(code)) = (words.next(), words.next()) else {
        return Reading::Bad("its first line is short");
    };
    let status = match (version.starts_with("HTTP/1."), code.parse::<u16>()) {
        (true, Ok(status)) => status,
        _ => return Reading::Bad("it isn't HTTP/1"),
    };
    let mut size = None;
    let mut is_chunked = false;
    let mut start = first_end.saturating_add(2);
    let mut has_ended = false;
    // Each line takes at least two bytes, so there are fewer than this.
    for _ in 0..bytes.len() {
        let Some(end) = line_end(bytes, start) else {
            return if bytes.len() > MOST_HEAD {
                Reading::Bad("its head is too long")
            } else {
                Reading::More
            };
        };
        if end == start {
            start = end.saturating_add(2);
            has_ended = true;
            break;
        }
        let Some(Ok(line)) = bytes.get(start..end).map(std::str::from_utf8) else {
            return Reading::Bad("a line of its head isn't text");
        };
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                size = number(value, false);
                if size.is_none() {
                    return Reading::Bad("its length isn't a number");
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                is_chunked = value.trim().eq_ignore_ascii_case("chunked");
            }
        }
        start = end.saturating_add(2);
    }
    if !has_ended {
        return Reading::More;
    }
    if is_chunked {
        return read_chunks(bytes, start, status);
    }
    let Some(size) = size else {
        return Reading::Bad("it has no length");
    };
    if size > MOST_BODY {
        return Reading::Bad("its body is too long");
    }
    let end = start.saturating_add(size);
    match bytes.get(start..end) {
        Some(body) => Reading::Done {
            status,
            body: body.to_vec(),
            used: end,
        },
        None => Reading::More,
    }
}

/// Reads a body that comes in chunks, each after its length.
fn read_chunks(bytes: &[u8], start: usize, status: u16) -> Reading {
    let mut body = Vec::new();
    let mut at = start;
    // Each chunk takes at least three bytes, so there are fewer than this.
    for _ in 0..bytes.len() {
        let Some(end) = line_end(bytes, at) else {
            return Reading::More;
        };
        let Some(Ok(line)) = bytes.get(at..end).map(std::str::from_utf8) else {
            return Reading::Bad("the length of a chunk isn't text");
        };
        // Extensions after `;` are left out.
        let digits = match line.split_once(';') {
            Some((digits, _)) => digits,
            None => line,
        };
        let Some(size) = number(digits, true) else {
            return Reading::Bad("the length of a chunk isn't a number");
        };
        if size > MOST_BODY.saturating_sub(body.len()) {
            return Reading::Bad("its body is too long");
        }
        let data = end.saturating_add(2);
        if size == 0 {
            // No trailers are sent, so an empty line ends it.
            return match line_end(bytes, data) {
                Some(last) if last == data => Reading::Done {
                    status,
                    body,
                    used: last.saturating_add(2),
                },
                Some(_) => Reading::Bad("it has trailers"),
                None => Reading::More,
            };
        }
        let after = data.saturating_add(size);
        let (Some(chunk), Some(ending)) = (
            bytes.get(data..after),
            bytes.get(after..after.saturating_add(2)),
        ) else {
            return Reading::More;
        };
        if ending != b"\r\n" {
            return Reading::Bad("a chunk is longer than it says");
        }
        body.extend_from_slice(chunk);
        at = after.saturating_add(2);
    }
    Reading::More
}
