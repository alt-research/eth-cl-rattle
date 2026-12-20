// Reading JSON.

use crate::hex::digit;
use crate::value::Json;

/// How many values may be inside each other.
const LEVELS: usize = 129;

/// The place in the text where it isn't valid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct JsonError(pub usize);

/// Reads a whole text.
pub fn parse(text: &[u8]) -> Result<Json, JsonError> {
    let mut parser = Parser { text, at: 0 };
    let value = parser.value(LEVELS)?;
    parser.space();
    if parser.at != text.len() {
        return Err(JsonError(parser.at));
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

// Where a loop here has as many turns as the text has bytes, each turn reads at
// least one of them. So it returns before it runs out of turns.
impl<'a> Parser<'a> {
    fn fail<T>(&self) -> Result<T, JsonError> {
        Err(JsonError(self.at))
    }

    /// What hasn't been read.
    fn rest(&self) -> &'a [u8] {
        match self.text.get(self.at..) {
            Some(rest) => rest,
            None => &[],
        }
    }

    /// The next byte, or zero at the end.
    fn peek(&self) -> u8 {
        match self.text.get(self.at) {
            Some(byte) => *byte,
            None => 0,
        }
    }

    fn step(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    /// Reads the next byte if it is this one.
    fn takes(&mut self, byte: u8) -> bool {
        let is_next = self.peek() == byte;
        if is_next {
            self.step();
        }
        is_next
    }

    fn space(&mut self) {
        for byte in self.rest() {
            if !matches!(*byte, b' ' | b'\n' | b'\r' | b'\t') {
                return;
            }
            self.step();
        }
    }

    fn word(&mut self, word: &[u8], value: Json) -> Result<Json, JsonError> {
        if !self.rest().starts_with(word) {
            return self.fail();
        }
        self.at = self.at.saturating_add(word.len());
        Ok(value)
    }

    /// Reads a value that has at most this many levels.
    fn value(&mut self, levels: usize) -> Result<Json, JsonError> {
        self.space();
        let inner = match levels.checked_sub(1) {
            Some(inner) => inner,
            None => return self.fail(),
        };
        match self.peek() {
            b'{' => self.object(inner),
            b'[' => self.list(inner),
            b'"' => Ok(Json::Text(self.string()?)),
            b't' => self.word(b"true", Json::Bool(true)),
            b'f' => self.word(b"false", Json::Bool(false)),
            b'n' => self.word(b"null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.fail(),
        }
    }

    fn object(&mut self, levels: usize) -> Result<Json, JsonError> {
        let mut members = Vec::new();
        self.step();
        self.space();
        if self.takes(b'}') {
            return Ok(Json::Object(members));
        }
        for _ in 0..self.text.len() {
            self.space();
            if self.peek() != b'"' {
                return self.fail();
            }
            let name = self.string()?;
            self.space();
            if !self.takes(b':') {
                return self.fail();
            }
            let value = self.value(levels)?;
            members.push((name, value));
            self.space();
            if self.takes(b'}') {
                return Ok(Json::Object(members));
            }
            if !self.takes(b',') {
                return self.fail();
            }
        }
        self.fail()
    }

    fn list(&mut self, levels: usize) -> Result<Json, JsonError> {
        let mut items = Vec::new();
        self.step();
        self.space();
        if self.takes(b']') {
            return Ok(Json::List(items));
        }
        for _ in 0..self.text.len() {
            items.push(self.value(levels)?);
            self.space();
            if self.takes(b']') {
                return Ok(Json::List(items));
            }
            if !self.takes(b',') {
                return self.fail();
            }
        }
        self.fail()
    }

    fn digits(&mut self) -> Result<(), JsonError> {
        let start = self.at;
        for byte in self.rest() {
            if !byte.is_ascii_digit() {
                break;
            }
            self.step();
        }
        if self.at == start {
            return self.fail();
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.at;
        self.takes(b'-');
        // A zero can't have more digits after it.
        if !self.takes(b'0') {
            self.digits()?;
        }
        if self.takes(b'.') {
            self.digits()?;
        }
        if self.takes(b'e') || self.takes(b'E') {
            if !self.takes(b'+') {
                self.takes(b'-');
            }
            self.digits()?;
        }
        Ok(Json::Number(self.copy(start)?))
    }

    /// The text from `start` to here.
    fn copy(&self, start: usize) -> Result<String, JsonError> {
        match self.text.get(start..self.at) {
            Some(bytes) => match String::from_utf8(bytes.to_vec()) {
                Ok(text) => Ok(text),
                Err(_) => Err(JsonError(start)),
            },
            None => Err(JsonError(start)),
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        let mut out = String::new();
        self.step();
        for _ in 0..self.text.len() {
            let start = self.at;
            for byte in self.rest() {
                if *byte < 0x20 || *byte == b'"' || *byte == b'\\' {
                    break;
                }
                self.step();
            }
            out.push_str(&self.copy(start)?);
            if self.takes(b'"') {
                return Ok(out);
            }
            if !self.takes(b'\\') {
                return self.fail();
            }
            out.push(self.escape()?);
        }
        self.fail()
    }

    /// The character after a backslash.
    fn escape(&mut self) -> Result<char, JsonError> {
        let kind = self.peek();
        self.step();
        match kind {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{8}'),
            b'f' => Ok('\u{c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let mut code = self.four_digits()?;
                // Two in a row can stand for one character.
                if code >= 0xd800 && code < 0xdc00 {
                    if !self.takes(b'\\') || !self.takes(b'u') {
                        return self.fail();
                    }
                    let low = self.four_digits()?;
                    if low < 0xdc00 || low > 0xdfff {
                        return self.fail();
                    }
                    let both = (code & 0x3ff) << 10 | (low & 0x3ff);
                    code = both.wrapping_add(0x10000);
                }
                match char::from_u32(code) {
                    Some(character) => Ok(character),
                    None => self.fail(),
                }
            }
            _ => self.fail(),
        }
    }

    fn four_digits(&mut self) -> Result<u32, JsonError> {
        let mut code = 0u32;
        for _ in 0..4 {
            match digit(self.peek()) {
                Some(value) => code = code << 4 | value as u32,
                None => return self.fail(),
            }
            self.step();
        }
        Ok(code)
    }
}
