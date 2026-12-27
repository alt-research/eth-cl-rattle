// What the tests here need to read the tests of other consensus clients: files from a folder
// with checkouts of their repositories, texts and JSON out of their source files, and a count
// of what was compared.
//
// None of their files is in this repository. The folder is named by `OTHERS`, and has
// `lighthouse`, `teku`, `prysm`, `nimbus`, `lodestar`, `grandine` and `ethlambda` in it.

mod relaxed;

pub use relaxed::{Names, literal, literals, relaxed};

use json::Json;
use std::fs;
use std::path::{Path, PathBuf};

/// The folder with the other clients, or `None` after a line that says what was left out.
pub fn others(what: &str) -> Option<Others> {
    match std::env::var("OTHERS") {
        Ok(folder) => Some(Others {
            folder: PathBuf::from(folder),
        }),
        Err(_) => {
            println!("OTHERS isn't set, so {what} wasn't compared");
            None
        }
    }
}

pub struct Others {
    folder: PathBuf,
}

impl Others {
    /// A file. It has to be there: if a client moved it, the test has to follow.
    pub fn bytes(&self, path: &str) -> Vec<u8> {
        let path = self.folder.join(path);
        fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    }

    pub fn text(&self, path: &str) -> String {
        String::from_utf8(self.bytes(path)).unwrap()
    }

    pub fn json(&self, path: &str) -> Json {
        json::parse(&self.bytes(path)).unwrap_or_else(|error| panic!("{path}: {error:?}"))
    }

    /// The paths of the files in a folder and below it, whose names end so, in order.
    pub fn files(&self, folder: &str, ending: &str) -> Vec<String> {
        let mut found = Vec::new();
        self.walk(&self.folder.join(folder), ending, &mut found);
        found.sort();
        assert!(!found.is_empty(), "no {ending} in {folder}");
        found
    }

    fn walk(&self, folder: &Path, ending: &str, found: &mut Vec<String>) {
        let entries = fs::read_dir(folder);
        for entry in entries.unwrap_or_else(|error| panic!("{}: {error}", folder.display())) {
            let path = entry.unwrap().path();
            if path.is_dir() {
                self.walk(&path, ending, found);
            } else if path.to_str().is_some_and(|name| name.ends_with(ending)) {
                let inside = path.strip_prefix(&self.folder).unwrap();
                found.push(inside.to_str().unwrap().to_string());
            }
        }
    }
}

/// Counts the cases of one source, and keeps what went wrong until the end, so that one
/// difference doesn't hide the next.
pub struct Tally {
    source: String,
    count: usize,
    wrong: Vec<String>,
    on_purpose: Vec<String>,
}

impl Tally {
    pub fn new(source: &str) -> Tally {
        Tally {
            source: source.to_string(),
            count: 0,
            wrong: Vec::new(),
            on_purpose: Vec::new(),
        }
    }

    /// A case, and whether this client does what the other one expects.
    pub fn check(&mut self, name: &str, is_same: bool) {
        self.count += 1;
        if !is_same {
            self.wrong.push(name.to_string());
        }
    }

    /// The same, with what was found if it isn't that.
    pub fn compare<T: PartialEq + std::fmt::Debug>(&mut self, name: &str, ours: T, theirs: T) {
        self.count += 1;
        if ours != theirs {
            let mut line = format!("{name}: {ours:?} instead of {theirs:?}");
            if line.len() > 700 {
                line = line.chars().take(700).collect();
            }
            self.wrong.push(line);
        }
    }

    /// A case in which this client does something else on purpose. `is_so` says whether it
    /// still does.
    pub fn differs(&mut self, name: &str, reason: &str, is_so: bool) {
        self.count += 1;
        if is_so {
            self.on_purpose.push(format!("{name}: {reason}"));
        } else {
            self.wrong
                .push(format!("{name}: no longer another answer ({reason})"));
        }
    }

    /// Says what was compared. Fails if there was nothing, or something was wrong.
    pub fn end(self) {
        let same = self.count - self.wrong.len() - self.on_purpose.len();
        println!(
            "{}: {} cases, {same} the same, {} different on purpose, {} wrong",
            self.source,
            self.count,
            self.on_purpose.len(),
            self.wrong.len()
        );
        for line in &self.on_purpose {
            println!("  on purpose: {line}");
        }
        for line in &self.wrong {
            println!("  WRONG: {line}");
        }
        assert!(self.count > 0, "{}: nothing was compared", self.source);
        assert!(self.wrong.is_empty(), "{}: see above", self.source);
    }
}

/// The rest of a source from a marker on.
pub fn from<'a>(source: &'a str, marker: &str) -> &'a str {
    match source.find(marker) {
        Some(at) => &source[at..],
        None => panic!("the source has no {marker:?} any more"),
    }
}

/// What comes after a marker, up to another one.
pub fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let rest = &from(source, start)[start.len()..];
    match rest.find(end) {
        Some(at) => &rest[..at],
        None => panic!("the source has no {end:?} after {start:?} any more"),
    }
}

/// The parts of a source that start with a marker, without it. What is before the first is
/// left out.
pub fn parts<'a>(source: &'a str, marker: &str) -> Vec<&'a str> {
    source.split(marker).skip(1).collect()
}

/// The values that a call is given, from after its `(` on, and what comes after its `)`.
pub fn arguments(source: &str) -> (Vec<&str>, &str) {
    let mut values = Vec::new();
    let mut start = 0;
    let mut depth = 0;
    let mut is_text = false;
    let mut before = ' ';
    for (at, char) in source.char_indices() {
        if char == '"' && before != '\\' {
            is_text = !is_text;
        }
        before = char;
        if is_text {
            continue;
        }
        match char {
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                if !source[start..at].trim().is_empty() {
                    values.push(&source[start..at]);
                }
                return (values, &source[at + 1..]);
            }
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                values.push(&source[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    let line: String = source.chars().take(60).collect();
    panic!("the call has no end: {line}");
}

/// A source in which `format!("0x{}", "ab".repeat(3))` is written out as `"0xababab"`.
pub fn repeated(source: &str) -> String {
    let start = "format!(\"0x{}\", \"";
    let mut out = String::new();
    let mut rest = source;
    while let Some(at) = rest.find(start) {
        let (digits, after) = rest[at + start.len()..].split_once("\".repeat(").unwrap();
        let (count, after) = after.split_once("))").unwrap();
        out.push_str(&rest[..at]);
        match count.parse() {
            Ok(count) => out.push_str(&format!("\"0x{}\"", digits.repeat(count))),
            // The count has a name, so nobody can write the text out here.
            Err(_) => out.push_str("\"\""),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Bytes from hexadecimal digits, for values that the tests know.
pub fn bytes_of(digits: &str) -> Vec<u8> {
    json::hex(digits).unwrap_or_else(|| panic!("{digits} isn't hexadecimal"))
}

pub fn fixed<const N: usize>(digits: &str) -> [u8; N] {
    let bytes = bytes_of(digits);
    <[u8; N]>::try_from(bytes.as_slice())
        .unwrap_or_else(|_| panic!("{digits} has {} bytes, not {N}", bytes.len()))
}

/// A text that is a member of an object, or of one in it: `text(&file, "crypto/kdf/function")`.
pub fn text<'a>(value: &'a Json, path: &str) -> &'a str {
    match at(value, path) {
        Json::Text(text) | Json::Number(text) => text,
        _ => panic!("{path} is no text"),
    }
}

pub fn at<'a>(value: &'a Json, path: &str) -> &'a Json {
    let mut value = value;
    for name in path.split('/') {
        value = value
            .get(name)
            .unwrap_or_else(|| panic!("there is no {name} for {path}"));
    }
    value
}

pub fn number(value: &Json, path: &str) -> u64 {
    text(value, path)
        .parse()
        .unwrap_or_else(|_| panic!("{path} is no number"))
}

/// Whether two values say the same. The order of members doesn't count, nor do capital
/// letters in hexadecimal digits.
pub fn is_same(ours: &Json, theirs: &Json) -> bool {
    difference(ours, theirs, "").is_none()
}

/// The first place where two values differ.
pub fn difference(ours: &Json, theirs: &Json, place: &str) -> Option<String> {
    let differs = || {
        let cut = |value: &Json| -> String { json::write(value).chars().take(90).collect() };
        Some(format!("{place}: {} and {}", cut(ours), cut(theirs)))
    };
    match (ours, theirs) {
        (Json::Object(a), Json::Object(b)) => {
            for (name, value) in a {
                match theirs.get(name) {
                    Some(other) => {
                        let found = difference(value, other, &format!("{place}.{name}"));
                        if found.is_some() {
                            return found;
                        }
                    }
                    None => return Some(format!("{place}.{name} is only in the first")),
                }
            }
            for (name, _) in b {
                if ours.get(name).is_none() {
                    return Some(format!("{place}.{name} is only in the second"));
                }
            }
            None
        }
        (Json::List(a), Json::List(b)) => {
            if a.len() != b.len() {
                return differs();
            }
            for (i, (value, other)) in a.iter().zip(b).enumerate() {
                let found = difference(value, other, &format!("{place}[{i}]"));
                if found.is_some() {
                    return found;
                }
            }
            None
        }
        (Json::Text(a), Json::Text(b)) => {
            if a == b || a.starts_with("0x") && a.eq_ignore_ascii_case(b) {
                None
            } else {
                differs()
            }
        }
        (Json::Number(a), Json::Number(b)) if a == b => None,
        (Json::Bool(a), Json::Bool(b)) if a == b => None,
        (Json::Null, Json::Null) => None,
        _ => differs(),
    }
}

/// A copy, which `Json` can't make.
pub fn copy(value: &Json) -> Json {
    json::parse(json::write(value).as_bytes()).unwrap()
}

/// The same value with a member put in place of the one at a path, or taken out with `None`.
pub fn with(value: &Json, path: &str, new: Option<Json>) -> Json {
    let mut out = copy(value);
    let mut place = &mut out;
    let (way, last) = path.rsplit_once('/').unwrap_or(("", path));
    for name in way.split('/').filter(|name| !name.is_empty()) {
        let Json::Object(members) = place else {
            panic!("{name} isn't in an object");
        };
        let found = members.iter_mut().find(|(member, _)| member == name);
        place = &mut found.unwrap_or_else(|| panic!("there is no {name}")).1;
    }
    let Json::Object(members) = place else {
        panic!("{last} isn't in an object");
    };
    members.retain(|(member, _)| member != last);
    if let Some(new) = new {
        members.push((last.to_string(), new));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_compared_whatever_their_order() {
        let a = json::parse(br#"{"a":"0xAB","b":[1,null]}"#).unwrap();
        let b = json::parse(br#"{"b":[1,null],"a":"0xab"}"#).unwrap();
        assert!(is_same(&a, &b));
        let c = with(&b, "b", None);
        assert_eq!(
            difference(&a, &c, ""),
            Some(".b is only in the first".to_string())
        );
        let d = with(&b, "a", Some(Json::Null));
        assert!(!is_same(&a, &d));
    }

    #[test]
    fn the_values_of_a_call() {
        let source = "a, [1, 2], f(b, \"),\"), { c: (3, 4) }).isOk() )";
        let (values, after) = arguments(source);
        let values: Vec<&str> = values.iter().map(|value| value.trim()).collect();
        assert_eq!(values, ["a", "[1, 2]", "f(b, \"),\")", "{ c: (3, 4) }"]);
        assert_eq!(after, ".isOk() )");
        assert_eq!(arguments(")x"), (vec![], "x"));
    }

    #[test]
    fn a_member_deep_inside_is_replaced() {
        let value = json::parse(br#"{"a":{"b":{"c":1,"d":2}}}"#).unwrap();
        let changed = with(&value, "a/b/c", Some(Json::Text("x".to_string())));
        assert_eq!(text(&changed, "a/b/c"), "x");
        assert_eq!(text(&changed, "a/b/d"), "2");
        assert_eq!(text(&value, "a/b/c"), "1");
    }

    #[test]
    #[should_panic(expected = "see above")]
    fn a_wrong_case_fails_at_the_end() {
        let mut tally = Tally::new("somewhere");
        tally.check("first", false);
        tally.check("second", true);
        tally.end();
    }

    #[test]
    #[should_panic(expected = "nothing was compared")]
    fn no_case_at_all_fails_too() {
        Tally::new("somewhere").end();
    }
}
