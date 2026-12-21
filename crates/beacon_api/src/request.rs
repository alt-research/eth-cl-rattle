// Reading requests of HTTP/1.1.

/// The most bytes in the lines before a body.
const MOST_HEAD: usize = 16 << 10;
/// No request that is answered needs a body, so a larger one is refused.
const MOST_BODY: usize = 64 << 10;

/// The most bytes of one request.
pub(crate) const MOST_REQUEST: usize = MOST_HEAD + MOST_BODY;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub method: String,
    /// The path and the query, as they came.
    pub target: String,
    /// What the `Accept` headers say, with commas between them.
    pub accept: Option<String>,
    /// Whether another request may follow on the same connection.
    pub keeps_alive: bool,
}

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
pub(crate) fn head_end(bytes: &[u8], from: usize) -> Option<usize> {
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
    match head_end(bytes, 0) {
        Some(end) => parse_from(bytes, end),
        None if bytes.len() > MOST_HEAD => Parsed::Bad(431, "the headers are too long"),
        None => Parsed::More,
    }
}

/// The same, if the end of the head is known.
pub(crate) fn parse_from(bytes: &[u8], end: usize) -> Parsed {
    if end > MOST_HEAD {
        return Parsed::Bad(431, "the headers are too long");
    }
    let Some(Ok(head)) = bytes.get(..end).map(std::str::from_utf8) else {
        return Parsed::Bad(400, "the headers aren't text");
    };
    for byte in head.bytes() {
        if byte == 0 || byte == 0x7f {
            return Parsed::Bad(400, "the headers have control characters");
        }
    }
    let mut lines = head.split("\r\n");
    let mut words = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Parsed::Bad(400, "the first line isn't a method, a path and a version");
    };
    if !is_token(method) {
        return Parsed::Bad(400, "there is no such method");
    }
    let is_newer = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Parsed::Bad(505, "only HTTP/1 is spoken here"),
    };
    let mut request = Request {
        method: method.to_string(),
        target: String::new(),
        accept: None,
        keeps_alive: is_newer,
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
    let mut has_host = false;
    let mut length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Parsed::Bad(400, "a header has no colon");
        };
        if !is_token(name) {
            return Parsed::Bad(400, "a header has a bad name");
        }
        // A lone end of a line could hide another header from some readers.
        if value.contains(['\r', '\n']) {
            return Parsed::Bad(400, "a header has a bad value");
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if has_host {
                return Parsed::Bad(400, "there are two hosts");
            }
            has_host = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Parsed::Bad(400, "there are two lengths");
            }
            length = length_of(value);
            if length.is_none() {
                return Parsed::Bad(400, "the length isn't a number");
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Parsed::Bad(501, "bodies have to come in one piece, with their length");
        } else if name.eq_ignore_ascii_case("expect") {
            return Parsed::Bad(417, "no expectation can be met");
        } else if name.eq_ignore_ascii_case("connection") {
            if has_word(value, "close") {
                request.keeps_alive = false;
            }
        } else if name.eq_ignore_ascii_case("accept") {
            request.accept = Some(match &request.accept {
                Some(before) => format!("{before},{value}"),
                None => value.to_string(),
            });
        }
    }
    if is_newer && !has_host {
        return Parsed::Bad(400, "there is no host");
    }
    let length = length.unwrap_or(0);
    if length > MOST_BODY {
        return Parsed::Bad(413, "the body is too long");
    }
    let used = end.saturating_add(4).saturating_add(length);
    if bytes.len() < used {
        return Parsed::More;
    }
    Parsed::Done { request, used }
}
