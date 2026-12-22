// Reading an answer piece by piece, as it comes. Each byte is looked at once, since
// the state of a large network has hundreds of megabytes.

/// The longest that all lines of a head may be together.
const MOST_HEAD: usize = 64 << 10;

/// What the next byte belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    FirstLine,
    Head,
    /// A body of known length, with so many bytes to come.
    Body(usize),
    /// A body that lasts until the connection is closed.
    Rest,
    /// The line with the length of a chunk.
    Size,
    Chunk(usize),
    /// The end of the line after a chunk.
    ChunkEnd,
    Trailer,
    Done,
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    stage: Stage,
    /// The line that is being read, without its end.
    line: Vec<u8>,
    /// How long all lines of the head and after the last chunk were so far.
    head: usize,
    most_body: usize,
    size: Option<usize>,
    is_chunked: bool,
    closes: bool,
    has_extra: bool,
    /// The lines of the head after the first, as names and values.
    fields: Vec<(String, String)>,
}

/// A number in decimal or, for the length of a chunk, in hexadecimal.
fn number(text: &str, is_hexadecimal: bool) -> Option<usize> {
    let text = text.trim();
    if text.is_empty() || text.len() > 15 || text.starts_with('+') {
        return None;
    }
    if is_hexadecimal {
        usize::from_str_radix(text, 16).ok()
    } else {
        usize::from_str_radix(text, 10).ok()
    }
}

/// Where the first line feed is.
fn line_feed(bytes: &[u8]) -> Option<usize> {
    for at in 0..bytes.len() {
        if bytes.get(at) == Some(&b'\n') {
            return Some(at);
        }
    }
    None
}

impl Response {
    /// Waits for an answer with at most so many bytes in its body.
    pub fn new(most_body: usize) -> Response {
        Response {
            status: 0,
            body: Vec::new(),
            stage: Stage::FirstLine,
            line: Vec::new(),
            head: 0,
            most_body,
            size: None,
            is_chunked: false,
            closes: false,
            has_extra: false,
            fields: Vec::new(),
        }
    }

    /// What a line of the head says, such as `Content-Type`.
    pub fn field(&self, name: &str) -> Option<&str> {
        for (known, value) in &self.fields {
            if known.eq_ignore_ascii_case(name) {
                return Some(value);
            }
        }
        None
    }

    /// Takes the next bytes. Gives whether the answer is complete.
    pub fn take(&mut self, bytes: &[u8]) -> Result<bool, &'static str> {
        let mut rest = bytes;
        // Each round takes at least one byte.
        for _ in 0..bytes.len() {
            if rest.is_empty() {
                break;
            }
            rest = match self.stage {
                Stage::Done => {
                    self.has_extra = true;
                    break;
                }
                Stage::Rest => {
                    self.add(rest)?;
                    break;
                }
                Stage::Body(left) => {
                    let (part, after) = split(rest, left);
                    self.add(part)?;
                    let left = left.saturating_sub(part.len());
                    self.stage = if left == 0 {
                        Stage::Done
                    } else {
                        Stage::Body(left)
                    };
                    after
                }
                Stage::Chunk(left) => {
                    let (part, after) = split(rest, left);
                    self.add(part)?;
                    let left = left.saturating_sub(part.len());
                    self.stage = if left == 0 {
                        Stage::ChunkEnd
                    } else {
                        Stage::Chunk(left)
                    };
                    after
                }
                _ => self.take_line(rest)?,
            };
        }
        Ok(self.stage == Stage::Done)
    }

    /// The other side has closed the connection. Gives whether that ends the
    /// answer, or cuts it short.
    pub fn close(&mut self) -> bool {
        self.closes = true;
        if self.stage == Stage::Rest {
            self.stage = Stage::Done;
        }
        self.stage == Stage::Done
    }

    /// Whether the connection can be used for another request.
    pub fn is_reusable(&self) -> bool {
        self.stage == Stage::Done && !self.closes && !self.has_extra
    }

    fn add(&mut self, part: &[u8]) -> Result<(), &'static str> {
        if part.len() > self.most_body.saturating_sub(self.body.len()) {
            return Err("its body is too long");
        }
        self.body.extend_from_slice(part);
        Ok(())
    }

    /// Reads up to the end of a line, and gives what comes after it.
    fn take_line<'a>(&mut self, bytes: &'a [u8]) -> Result<&'a [u8], &'static str> {
        let end = line_feed(bytes);
        let (part, after) = match end {
            Some(end) => split(bytes, end.saturating_add(1)),
            None => (bytes, &[] as &[u8]),
        };
        // The lines between chunks are no part of the head, and there can be many.
        let is_head = matches!(self.stage, Stage::FirstLine | Stage::Head | Stage::Trailer);
        if is_head {
            self.head = self.head.saturating_add(part.len());
        }
        if self.line.len().saturating_add(part.len()) > MOST_HEAD || self.head > MOST_HEAD {
            return Err("its head is too long");
        }
        self.line.extend_from_slice(part);
        if end.is_none() {
            return Ok(after);
        }
        let line = std::mem::take(&mut self.line);
        let Some(line) = line.strip_suffix(b"\r\n") else {
            return Err("a line of its head ends too early");
        };
        let Ok(line) = std::str::from_utf8(line) else {
            return Err("a line of its head isn't text");
        };
        self.stage = self.after_line(line)?;
        Ok(after)
    }

    /// What comes after a line.
    fn after_line(&mut self, line: &str) -> Result<Stage, &'static str> {
        match self.stage {
            Stage::FirstLine => {
                let mut words = line.split(' ');
                let (Some(version), Some(code)) = (words.next(), words.next()) else {
                    return Err("its first line is short");
                };
                if !version.starts_with("HTTP/1.") || code.len() != 3 {
                    return Err("it isn't HTTP/1");
                }
                self.closes = version == "HTTP/1.0";
                match number(code, false) {
                    Some(status) => self.status = status as u16,
                    None => return Err("it isn't HTTP/1"),
                }
                Ok(Stage::Head)
            }
            Stage::Head if line.is_empty() => self.start_body(),
            Stage::Head => {
                self.take_field(line)?;
                Ok(Stage::Head)
            }
            Stage::Size => {
                // Extensions after `;` are left out.
                let digits = match line.split_once(';') {
                    Some((digits, _)) => digits,
                    None => line,
                };
                match number(digits, true) {
                    Some(0) => Ok(Stage::Trailer),
                    Some(size) => Ok(Stage::Chunk(size)),
                    None => Err("the length of a chunk isn't a number"),
                }
            }
            Stage::ChunkEnd if line.is_empty() => Ok(Stage::Size),
            Stage::ChunkEnd => Err("a chunk is longer than it says"),
            Stage::Trailer if line.is_empty() => Ok(Stage::Done),
            other => Ok(other),
        }
    }

    fn take_field(&mut self, line: &str) -> Result<(), &'static str> {
        let Some((name, value)) = line.split_once(':') else {
            return Err("a line of its head has no colon");
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let size = number(value, false);
            if size.is_none() || self.size.is_some() && self.size != size {
                return Err("its length isn't a number");
            }
            self.size = size;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err("its encoding isn't known");
            }
            self.is_chunked = true;
        } else if name.eq_ignore_ascii_case("connection") {
            self.closes = value.eq_ignore_ascii_case("close");
        }
        self.fields.push((name.to_string(), value.to_string()));
        Ok(())
    }

    fn start_body(&mut self) -> Result<Stage, &'static str> {
        // An answer such as `100 Continue` comes before the real one.
        if self.status < 200 {
            self.fields.clear();
            return Ok(Stage::FirstLine);
        }
        if self.status == 204 || self.status == 304 {
            return Ok(Stage::Done);
        }
        if self.is_chunked {
            return Ok(Stage::Size);
        }
        match self.size {
            Some(0) => Ok(Stage::Done),
            Some(size) if size > self.most_body => Err("its body is too long"),
            Some(size) => Ok(Stage::Body(size)),
            None => {
                self.closes = true;
                Ok(Stage::Rest)
            }
        }
    }
}

/// The first bytes, at most so many, and the others.
fn split(bytes: &[u8], count: usize) -> (&[u8], &[u8]) {
    match bytes.split_at_checked(count) {
        Some(parts) => parts,
        None => (bytes, &[]),
    }
}
