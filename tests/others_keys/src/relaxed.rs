// Texts and JSON values as they stand in source files of Rust, Go, Java, TypeScript and Nim.

use json::Json;

/// What names in a source stand for, each as JSON.
pub type Names<'a> = &'a [(&'a str, &'a str)];

/// The first text in quotes in a source, and what comes after it.
pub fn literal(source: &str) -> Option<(String, &str)> {
    let bytes = source.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if let Some(end) = comment(bytes, at) {
            at = end;
            continue;
        }
        if source.is_char_boundary(at)
            && let Some((text, end)) = quoted(source, at)
            // In Rust, a single quote may also start a lifetime.
            && bytes[at] != b'\''
        {
            return Some((text, &source[end..]));
        }
        at += 1;
    }
    None
}

/// All texts in quotes in a source.
pub fn literals(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some((text, after)) = literal(rest) {
        found.push(text);
        rest = after;
    }
    found
}

/// The first object or list in a source, and what comes after it. Members may have no quotes
/// around their names, a comma may be last, comments are skipped, and names are looked up.
pub fn relaxed<'a>(source: &'a str, names: Names) -> Option<(Json, &'a str)> {
    let start = source.find(['{', '['])?;
    let mut reader = Reader {
        source,
        at: start,
        names,
    };
    let value = reader.value();
    Some((value, &source[reader.at..]))
}

/// Where a comment ends that starts here.
fn comment(bytes: &[u8], at: usize) -> Option<usize> {
    let rest = &bytes[at..];
    if rest.starts_with(b"//") {
        let length = rest.iter().position(|byte| *byte == b'\n');
        return Some(at + length.unwrap_or(rest.len()));
    }
    if rest.starts_with(b"/*") {
        let length = rest.windows(2).position(|pair| pair == b"*/");
        return Some(at + length.map_or(rest.len(), |length| length + 2));
    }
    None
}

/// A text that starts here, and where it ends.
fn quoted(source: &str, at: usize) -> Option<(String, usize)> {
    let rest = &source[at..];
    // Between these, nothing has a meaning of its own.
    for (start, end) in [
        ("r##\"", "\"##"),
        ("r#\"", "\"#"),
        ("\"\"\"", "\"\"\""),
        ("`", "`"),
    ] {
        if let Some(inside) = rest.strip_prefix(start) {
            let length = inside.find(end)?;
            let mut end = at + start.len() + length + end.len();
            // In Nim, a text can end with a quote of its own.
            while start == "\"\"\"" && source[end..].starts_with('"') {
                end += 1;
            }
            return Some((inside[..length].to_string(), end));
        }
    }
    let quote = match rest.as_bytes().first()? {
        b'"' => '"',
        b'\'' => '\'',
        _ => return None,
    };
    let mut text = String::new();
    let mut chars = rest.char_indices().skip(1).peekable();
    while let Some((place, char)) = chars.next() {
        if char == quote {
            return Some((text, at + place + 1));
        }
        if char != '\\' {
            text.push(char);
            continue;
        }
        match chars.next()?.1 {
            'n' => text.push('\n'),
            't' => text.push('\t'),
            'r' => text.push('\r'),
            '0' => text.push('\0'),
            // A text that goes on in the next line, without the spaces there.
            '\n' => while chars.next_if(|(_, next)| next.is_whitespace()).is_some() {},
            'u' => text.push(escape(&mut chars)?),
            other => text.push(other),
        }
    }
    None
}

/// `\u1234`, or `\u{1f511}`.
fn escape(chars: &mut std::iter::Peekable<impl Iterator<Item = (usize, char)>>) -> Option<char> {
    let mut digits = String::new();
    if chars.next_if(|(_, next)| *next == '{').is_some() {
        while let Some((_, digit)) = chars.next_if(|(_, next)| *next != '}') {
            digits.push(digit);
        }
        chars.next();
    } else {
        for _ in 0..4 {
            digits.push(chars.next()?.1);
        }
    }
    char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
}

struct Reader<'a> {
    source: &'a str,
    at: usize,
    names: Names<'a>,
}

impl Reader<'_> {
    fn skip(&mut self) {
        let bytes = self.source.as_bytes();
        while self.at < bytes.len() {
            if bytes[self.at].is_ascii_whitespace() {
                self.at += 1;
            } else if let Some(end) = comment(bytes, self.at) {
                self.at = end;
            } else {
                return;
            }
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip();
        self.source.as_bytes().get(self.at).copied().unwrap_or(0)
    }

    /// Goes past a sign, if it's next.
    fn takes(&mut self, sign: u8) -> bool {
        let is_next = self.peek() == sign;
        if is_next {
            self.at += 1;
        }
        is_next
    }

    fn fail(&self, what: &str) -> ! {
        let rest: String = self.source[self.at..].chars().take(60).collect();
        panic!("expected {what} at {rest:?}");
    }

    fn text(&mut self) -> Option<String> {
        self.skip();
        let (mut text, end) = quoted(self.source, self.at)?;
        self.at = end;
        // Texts that are put together.
        while self.peek() == b'+' || self.peek() == b'&' {
            self.at += 1;
            self.skip();
            let Some((more, end)) = quoted(self.source, self.at) else {
                self.fail("a text");
            };
            text.push_str(&more);
            self.at = end;
        }
        Some(text)
    }

    /// A name or a number.
    fn word(&mut self) -> String {
        self.skip();
        let rest = &self.source[self.at..];
        let is_part = |char: char| char.is_alphanumeric() || "_.$-:".contains(char);
        let length = rest.find(|char| !is_part(char)).unwrap_or(rest.len());
        // A colon is only part of a name in `a::b`.
        let mut word = &rest[..length];
        while let Some(shorter) = word.strip_suffix(':') {
            word = shorter;
        }
        if let Some((first, after)) = word.split_once(':')
            && !after.starts_with(':')
        {
            word = first;
        }
        if word.is_empty() {
            self.fail("a name");
        }
        self.at += word.len();
        word.to_string()
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.at += 1;
                let mut members = Vec::new();
                while !self.takes(b'}') {
                    let name = match self.text() {
                        Some(name) => name,
                        None => self.word(),
                    };
                    if !self.takes(b':') {
                        self.fail("a colon");
                    }
                    members.push((name, self.value()));
                    if !self.takes(b',') && self.peek() != b'}' {
                        self.fail("the end of an object");
                    }
                }
                Json::Object(members)
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                while !self.takes(b']') {
                    items.push(self.value());
                    if !self.takes(b',') && self.peek() != b']' {
                        self.fail("the end of a list");
                    }
                }
                Json::List(items)
            }
            _ => match self.text() {
                Some(text) => Json::Text(text),
                None => self.named(),
            },
        }
    }

    /// A value without quotes.
    fn named(&mut self) -> Json {
        let word = self.word();
        match word.as_str() {
            "true" => return Json::Bool(true),
            "false" => return Json::Bool(false),
            "null" => return Json::Null,
            _ => {}
        }
        for (name, value) in self.names {
            if *name == word {
                return json::parse(value.as_bytes()).unwrap();
            }
        }
        let digits = word.trim_end_matches('n').replace('_', "");
        if digits.trim_start_matches('-').parse::<u128>().is_ok() {
            return Json::Number(digits);
        }
        panic!("nobody said what {word} stands for");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_of_all_languages() {
        let source = "// \"no\"\n let a = r#\"a \"b\" \\n\"#; b := `c\"`; \"\"\"d \"e\" \"\"\"; \
                      \"f\\n\\\"g\\u{1f511}\\u0041\";\"i\\\n     j\" /* \"k\" */";
        assert_eq!(
            literals(source),
            ["a \"b\" \\n", "c\"", "d \"e\" ", "f\n\"g\u{1f511}A", "ij"]
        );
    }

    #[test]
    fn json_as_in_source_files() {
        let source = "json!({ \"a\": 1_000, b: ['x', NAME, null,], // no\n \"c\": {\n}, \
                      Kind.Two: true, d: \"0x\" + \"12\", })) rest";
        let (value, rest) = relaxed(source, &[("NAME", "\"0x01\"")]).unwrap();
        assert_eq!(
            json::write(&value),
            r#"{"a":1000,"b":["x","0x01",null],"c":{},"Kind.Two":true,"d":"0x12"}"#
        );
        assert_eq!(rest, ")) rest");
    }

    #[test]
    #[should_panic(expected = "nobody said what SOME stands for")]
    fn a_name_that_nobody_knows() {
        let _ = relaxed("{a: SOME}", &[]);
    }
}
