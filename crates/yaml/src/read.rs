// Reading YAML into the values of JSON.

use json::Json;

/// How many lists and maps may be inside each other, and one more.
const LEVELS: usize = 65;

/// The place in the text where it can't be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct YamlError(pub usize);

/// Reads a whole text. Unquoted words are texts, unless they are whole numbers,
/// `true`, `false` or `null`.
pub fn parse(text: &[u8]) -> Result<Json, YamlError> {
    let mut parser = Parser {
        text: without_end_marker(text),
        at: 0,
    };
    parser.start_marker();
    let value = parser.node(0, LEVELS)?;
    parser.blank();
    if !parser.is_done() {
        return parser.fail();
    }
    Ok(value)
}

/// A line of three dots can end a document.
fn without_end_marker(text: &[u8]) -> &[u8] {
    let mut end = text.len();
    while end > 0 {
        match text.get(end - 1) {
            Some(byte) if is_space(*byte) => end -= 1,
            _ => break,
        }
    }
    match text.get(..end) {
        Some(kept) => kept.strip_suffix(b"\n...").unwrap_or(text),
        None => text,
    }
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

// Where a loop here has as many turns as the text has bytes, each turn reads at
// least one of them. So it is done before it runs out of turns.
impl<'a> Parser<'a> {
    fn fail<T>(&self) -> Result<T, YamlError> {
        Err(YamlError(self.at))
    }

    /// What hasn't been read.
    fn rest(&self) -> &'a [u8] {
        match self.text.get(self.at..) {
            Some(rest) => rest,
            None => &[],
        }
    }

    /// The byte that is `ahead` of the next one, or a line's end.
    fn peek(&self, ahead: usize) -> u8 {
        match self.text.get(self.at.saturating_add(ahead)) {
            Some(byte) => *byte,
            None => b'\n',
        }
    }

    fn step(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn is_done(&self) -> bool {
        self.at >= self.text.len()
    }

    /// A line of three dashes can start a document.
    fn start_marker(&mut self) {
        self.blank();
        if self.column() == 0 && self.rest().starts_with(b"---") && is_space(self.peek(3)) {
            self.at = self.at.saturating_add(3);
        }
    }

    /// How far the next byte is from the start of its line.
    fn column(&self) -> usize {
        let mut start = self.at;
        while start > 0 {
            match self.text.get(start - 1) {
                Some(b'\n') => break,
                _ => start -= 1,
            }
        }
        self.at.saturating_sub(start)
    }

    /// Skips spaces within a line.
    fn spaces(&mut self) {
        for byte in self.rest() {
            if *byte != b' ' {
                return;
            }
            self.step();
        }
    }

    /// Skips spaces, ends of lines and comments.
    fn blank(&mut self) {
        let mut is_comment = false;
        for byte in self.rest() {
            if *byte == b'#' {
                is_comment = true;
            } else if *byte == b'\n' {
                is_comment = false;
            } else if !is_comment && !is_space(*byte) {
                return;
            }
            self.step();
        }
    }

    fn is_item(&self) -> bool {
        self.peek(0) == b'-' && is_space(self.peek(1))
    }

    fn is_quote(&self) -> bool {
        self.peek(0) == b'\'' || self.peek(0) == b'"'
    }

    /// Reads what starts next if it is at least `indent` from the left, and has
    /// at most this many levels.
    fn node(&mut self, indent: usize, levels: usize) -> Result<Json, YamlError> {
        let inner = match levels.checked_sub(1) {
            Some(inner) => inner,
            None => return self.fail(),
        };
        self.blank();
        if self.is_done() {
            return Ok(Json::Null);
        }
        let column = self.column();
        if column < indent {
            return Ok(Json::Null);
        }
        if self.is_item() {
            return self.list(column, inner);
        }
        if self.peek(0) == b'{' || self.peek(0) == b'[' {
            return self.flow(levels);
        }
        let start = self.at;
        let is_quoted = self.is_quote();
        let first = self.scalar(false)?;
        self.spaces();
        if self.peek(0) == b':' && is_space(self.peek(1)) {
            self.at = start;
            return self.map(column, inner);
        }
        if is_quoted {
            return Ok(first);
        }
        match first {
            Json::Text(mut text) => {
                self.continuation(indent, &mut text)?;
                Ok(Json::Text(text))
            }
            first => Ok(first),
        }
    }

    /// Adds the lines that continue an unquoted text.
    fn continuation(&mut self, indent: usize, text: &mut String) -> Result<(), YamlError> {
        for _ in 0..self.text.len() {
            let end = self.at;
            self.blank();
            if self.is_done() || indent == 0 || self.column() < indent {
                self.at = end;
                return Ok(());
            }
            let more = self.word(false)?;
            text.push(' ');
            text.push_str(&more);
        }
        Ok(())
    }

    fn list(&mut self, column: usize, levels: usize) -> Result<Json, YamlError> {
        let mut items = Vec::new();
        for _ in 0..self.text.len() {
            if self.is_done() || self.column() != column || !self.is_item() {
                break;
            }
            self.step();
            items.push(self.node(column.saturating_add(1), levels)?);
            self.blank();
        }
        Ok(Json::List(items))
    }

    fn map(&mut self, column: usize, levels: usize) -> Result<Json, YamlError> {
        let mut members = Vec::new();
        for _ in 0..self.text.len() {
            if self.is_done() || self.column() != column || self.is_item() {
                break;
            }
            let name = self.name(false)?;
            self.spaces();
            if self.peek(0) != b':' {
                return self.fail();
            }
            self.step();
            let end = self.at;
            self.blank();
            // A list may be as far left as the name that it belongs to.
            let is_list = !self.is_done() && self.column() == column && self.is_item();
            let mut indent = column;
            if !is_list {
                self.at = end;
                indent = column.saturating_add(1);
            }
            members.push((name, self.node(indent, levels)?));
            self.blank();
        }
        Ok(Json::Object(members))
    }

    fn flow(&mut self, levels: usize) -> Result<Json, YamlError> {
        let inner = match levels.checked_sub(1) {
            Some(inner) => inner,
            None => return self.fail(),
        };
        self.blank();
        if self.is_done() {
            return self.fail();
        }
        match self.peek(0) {
            b'[' => {
                self.step();
                let mut items = Vec::new();
                for _ in 0..self.text.len() {
                    if self.closes(b']')? {
                        return Ok(Json::List(items));
                    }
                    items.push(self.flow(inner)?);
                    self.separator(b']')?;
                }
                self.fail()
            }
            b'{' => {
                self.step();
                let mut members = Vec::new();
                for _ in 0..self.text.len() {
                    if self.closes(b'}')? {
                        return Ok(Json::Object(members));
                    }
                    let name = self.name(true)?;
                    self.blank();
                    if self.peek(0) != b':' {
                        return self.fail();
                    }
                    self.step();
                    members.push((name, self.flow(inner)?));
                    self.separator(b'}')?;
                }
                self.fail()
            }
            _ => self.scalar(true),
        }
    }

    /// Whether a flow ends here. Skips its end if so.
    fn closes(&mut self, end: u8) -> Result<bool, YamlError> {
        self.blank();
        if self.is_done() {
            return self.fail();
        }
        if self.peek(0) == end {
            self.step();
            return Ok(true);
        }
        Ok(false)
    }

    fn separator(&mut self, end: u8) -> Result<(), YamlError> {
        self.blank();
        if self.is_done() {
            return self.fail();
        }
        if self.peek(0) == b',' {
            self.step();
            return Ok(());
        }
        if self.peek(0) == end {
            return Ok(());
        }
        self.fail()
    }

    fn name(&mut self, in_flow: bool) -> Result<String, YamlError> {
        if self.is_quote() {
            self.quoted()
        } else {
            self.word(in_flow)
        }
    }

    fn scalar(&mut self, in_flow: bool) -> Result<Json, YamlError> {
        if self.is_quote() {
            return Ok(Json::Text(self.quoted()?));
        }
        let mut word = self.word(in_flow)?;
        if in_flow {
            self.more_in_flow(&mut word)?;
        }
        if is_number(word.as_bytes()) {
            return Ok(Json::Number(word));
        }
        Ok(match word.as_str() {
            "true" => Json::Bool(true),
            "false" => Json::Bool(false),
            "null" | "~" => Json::Null,
            _ => Json::Text(word),
        })
    }

    /// Adds the lines that continue an unquoted text in a flow.
    fn more_in_flow(&mut self, text: &mut String) -> Result<(), YamlError> {
        for _ in 0..self.text.len() {
            let end = self.at;
            self.blank();
            let stops = match self.peek(0) {
                b',' | b'{' | b'}' | b'[' | b']' => true,
                b':' => is_space(self.peek(1)),
                _ => self.is_done(),
            };
            if stops {
                self.at = end;
                return Ok(());
            }
            let more = self.word(true)?;
            text.push(' ');
            text.push_str(&more);
        }
        Ok(())
    }

    /// Unquoted text up to the end of the line, a comment, or punctuation.
    fn word(&mut self, in_flow: bool) -> Result<String, YamlError> {
        let start = self.at;
        let mut end = start;
        let mut before = 0;
        for byte in self.rest() {
            let stops = match *byte {
                b'\n' | b'\r' => true,
                b':' => is_space(self.peek(1)),
                b'#' => before == b' ',
                b',' | b'{' | b'}' | b'[' | b']' => in_flow,
                _ => false,
            };
            if stops {
                break;
            }
            self.step();
            if *byte != b' ' {
                end = self.at;
            }
            before = *byte;
        }
        match self.text.get(start..end) {
            Some(word) if !word.is_empty() => self.string(word),
            _ => self.fail(),
        }
    }

    fn quoted(&mut self) -> Result<String, YamlError> {
        let quote = self.peek(0);
        self.step();
        let mut bytes = Vec::new();
        for _ in 0..self.text.len() {
            if self.is_done() {
                break;
            }
            let mut byte = self.peek(0);
            self.step();
            if byte == quote {
                // Two single quotes stand for one.
                if quote != b'\'' || self.peek(0) != b'\'' {
                    return self.string(&bytes);
                }
                self.step();
            } else if byte == b'\\' && quote == b'"' {
                byte = match self.peek(0) {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'"' => b'"',
                    b'\\' => b'\\',
                    _ => return self.fail(),
                };
                self.step();
            }
            bytes.push(byte);
        }
        self.fail()
    }

    fn string(&self, bytes: &[u8]) -> Result<String, YamlError> {
        match std::str::from_utf8(bytes) {
            Ok(text) => Ok(String::from(text)),
            Err(_) => self.fail(),
        }
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\n' | b'\r' | b'\t')
}

fn is_number(word: &[u8]) -> bool {
    let digits = match word {
        [b'-', digits @ ..] => digits,
        digits => digits,
    };
    for digit in digits {
        if !digit.is_ascii_digit() {
            return false;
        }
    }
    !digits.is_empty()
}
