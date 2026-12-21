// The path and the query of a request.

/// The bytes that `%` and two hexadecimal digits stand for. `None` if it isn't
/// text afterwards.
fn decode(text: &str) -> Option<String> {
    if !text.contains('%') {
        return Some(text.to_string());
    }
    let mut bytes = Vec::new();
    // The digits that are still missing, and the value of those so far.
    let mut missing = 0u8;
    let mut value = 0u8;
    for byte in text.bytes() {
        if missing > 0 {
            let digit = (byte as char).to_digit(16)? as u8;
            value = value << 4 | digit;
            missing = missing.saturating_sub(1);
            if missing == 0 {
                bytes.push(value);
            }
        } else if byte == b'%' {
            missing = 2;
            value = 0;
        } else {
            bytes.push(byte);
        }
    }
    if missing > 0 {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// What a request asks for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Target {
    /// The parts of the path between its slashes.
    pub parts: Vec<String>,
    query: Vec<(String, String)>,
}

impl Target {
    /// Reads `/a/b?c=d&c=e`. `None` if it isn't text.
    pub fn parse(text: &str) -> Option<Target> {
        let text = match text.split_once('#') {
            Some((text, _)) => text,
            None => text,
        };
        let (path, asked) = match text.split_once('?') {
            Some((path, asked)) => (path, asked),
            None => (text, ""),
        };
        let mut parts = Vec::new();
        for part in path.strip_prefix('/')?.split('/') {
            parts.push(decode(part)?);
        }
        // `/a/` is the same as `/a`.
        if parts.last().is_some_and(|part| part.is_empty()) {
            parts.pop();
        }
        let mut query = Vec::new();
        for entry in asked.split('&') {
            let (name, value) = match entry.split_once('=') {
                Some((name, value)) => (name, value),
                None => (entry, ""),
            };
            if !name.is_empty() {
                query.push((decode(name)?, decode(value)?));
            }
        }
        Some(Target { parts, query })
    }

    /// The first value of a parameter.
    pub fn value(&self, name: &str) -> Option<&str> {
        for (found, value) in &self.query {
            if found == name {
                return Some(value);
            }
        }
        None
    }

    /// All values of a parameter, which are separated by commas or come one by
    /// one: clients do both.
    pub fn values(&self, name: &str) -> Vec<&str> {
        let mut found = Vec::new();
        for (other, value) in &self.query {
            if other == name {
                for part in value.split(',') {
                    found.push(part);
                }
            }
        }
        found
    }
}
