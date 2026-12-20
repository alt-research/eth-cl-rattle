// Reads the official test vectors: enough of YAML for them, and the folders
// that they come in. The tests of `kzg` use this file too.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    /// Any other scalar, without its quotes.
    Text(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> &Value {
        match self {
            Value::Map(entries) => {
                let found = entries.iter().find(|(name, _)| name == key);
                &found.unwrap_or_else(|| panic!("no {key}")).1
            }
            _ => panic!("no map around {key}"),
        }
    }

    pub fn list(&self) -> &[Value] {
        match self {
            Value::List(items) => items,
            other => panic!("not a list: {other:?}"),
        }
    }

    pub fn text(&self) -> &str {
        match self {
            Value::Text(text) => text,
            other => panic!("not a scalar: {other:?}"),
        }
    }

    pub fn is_null(&self) -> bool {
        *self == Value::Null
    }

    pub fn truth(&self) -> bool {
        self.text().parse().unwrap()
    }

    #[allow(dead_code)] // Only `kzg` has numbers.
    pub fn number(&self) -> u64 {
        self.text().parse().unwrap()
    }

    /// The bytes of a hexadecimal string, with or without `0x`.
    pub fn bytes(&self) -> Vec<u8> {
        let text = self.text();
        let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
        assert!(digits.len() % 2 == 0, "half a byte");
        let digit = |c: u8| (c as char).to_digit(16).unwrap() as u8;
        let pairs = digits.chunks(2);
        pairs.map(|c| digit(c[0]) << 4 | digit(c[1])).collect()
    }

    /// The bytes as an array, if there are as many.
    pub fn array<const N: usize>(&self) -> Option<[u8; N]> {
        self.bytes().try_into().ok()
    }

    /// The same for every item of a list.
    pub fn arrays<const N: usize>(&self) -> Option<Vec<[u8; N]>> {
        self.list().iter().map(|item| item.array()).collect()
    }
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        self.text.get(self.at).copied().unwrap_or(0)
    }

    fn skip_space(&mut self) {
        while self.at < self.text.len() && self.peek().is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn column(&self) -> usize {
        let start = self.text[..self.at].iter().rposition(|&c| c == b'\n');
        self.at - start.map_or(0, |i| i + 1)
    }

    fn is_mark(&self, mark: u8) -> bool {
        let next = self.text.get(self.at + 1).copied().unwrap_or(b'\n');
        self.peek() == mark && next.is_ascii_whitespace()
    }

    fn scalar(&mut self, in_flow: bool) -> Value {
        let quote = self.peek();
        if quote == b'\'' || quote == b'"' {
            let start = self.at + 1;
            let length = self.text[start..].iter().position(|&c| c == quote);
            self.at = start + length.unwrap() + 1;
            let text = &self.text[start..self.at - 1];
            return Value::Text(String::from_utf8(text.to_vec()).unwrap());
        }
        let start = self.at;
        while self.at < self.text.len()
            && self.peek() != b'\n'
            && !self.is_mark(b':')
            && !(in_flow && b",]}".contains(&self.peek()))
        {
            self.at += 1;
        }
        let text = String::from_utf8(self.text[start..self.at].to_vec()).unwrap();
        match text.trim() {
            "null" | "~" | "" => Value::Null,
            text => Value::Text(text.to_string()),
        }
    }

    fn flow(&mut self) -> Value {
        self.skip_space();
        let open = self.peek();
        if open != b'[' && open != b'{' {
            return self.scalar(true);
        }
        self.at += 1;
        let (mut items, mut entries) = (Vec::new(), Vec::new());
        loop {
            self.skip_space();
            match self.peek() {
                b',' => self.at += 1,
                b']' | b'}' => {
                    self.at += 1;
                    break;
                }
                _ if open == b'[' => items.push(self.flow()),
                _ => {
                    let key = self.scalar(true).text().to_string();
                    assert_eq!(self.peek(), b':');
                    self.at += 1;
                    entries.push((key, self.flow()));
                }
            }
        }
        if open == b'[' {
            Value::List(items)
        } else {
            Value::Map(entries)
        }
    }

    fn block(&mut self) -> Value {
        self.skip_space();
        let column = self.column();
        if self.is_mark(b'-') {
            let mut items = Vec::new();
            while self.is_mark(b'-') && self.column() == column {
                self.at += 1;
                items.push(self.block());
                self.skip_space();
            }
            return Value::List(items);
        }
        if b"[{".contains(&self.peek()) {
            return self.flow();
        }
        let first = self.scalar(false);
        if self.peek() != b':' {
            return first;
        }
        let mut entries = Vec::new();
        let mut key = first;
        loop {
            assert_eq!(self.peek(), b':');
            self.at += 1;
            self.skip_space();
            // A list may start in its key's own column.
            let is_inside = self.column() > column || self.is_mark(b'-');
            let value = if is_inside { self.block() } else { Value::Null };
            entries.push((key.text().to_string(), value));
            self.skip_space();
            if self.at == self.text.len() || self.column() != column || self.is_mark(b'-') {
                return Value::Map(entries);
            }
            key = self.scalar(false);
        }
    }
}

pub fn parse(text: &str) -> Value {
    let mut parser = Parser {
        text: text.as_bytes(),
        at: 0,
    };
    let value = parser.block();
    parser.skip_space();
    assert_eq!(parser.at, text.len(), "text after the end");
    value
}

/// The folder of the vectors, if the environment names one.
pub fn root() -> Option<PathBuf> {
    let root = std::env::var_os("VECTORS").map(PathBuf::from);
    if root.is_none() {
        println!("VECTORS isn't set, so this test does nothing");
    }
    root
}

fn files(folder: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(folder).unwrap_or_else(|e| panic!("{folder:?}: {e}"));
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|e| e == "yaml") {
            out.push(path);
        }
    }
}

/// Runs a check on the input and the output of every file in a folder, and
/// panics if it fails for any.
pub fn each(folder: &str, check: impl Fn(&Value, &Value) -> bool) {
    run(folder, "passed", |_| true, check);
}

/// Runs a verification on an altered copy of every valid input in a folder,
/// and panics if it accepts any.
pub fn each_altered(folder: &str, verify: impl Fn(&Value) -> bool) {
    let is_valid = |output: &Value| *output == Value::Text("true".to_string());
    run(folder, "refused once altered", is_valid, |input, _| {
        !verify(input)
    });
}

fn run(
    folder: &str,
    what: &str,
    is_wanted: impl Fn(&Value) -> bool,
    check: impl Fn(&Value, &Value) -> bool,
) {
    let Some(root) = root() else { return };
    let mut paths = Vec::new();
    files(&root.join(folder), &mut paths);
    paths.sort();
    let mut count = 0;
    let mut failed = Vec::new();
    for path in &paths {
        let case = parse(&fs::read_to_string(path).unwrap());
        if is_wanted(case.get("output")) {
            count += 1;
            if !check(case.get("input"), case.get("output")) {
                failed.push(path);
            }
        }
    }
    println!("{folder}: {} of {count} {what}", count - failed.len());
    assert!(count > 0, "{folder} has none");
    assert!(failed.is_empty(), "failed: {failed:#?}");
}
