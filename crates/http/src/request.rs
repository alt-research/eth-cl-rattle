// Where to ask, and how.

/// Where a server listens.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Address {
    /// The host and the port, as `connect` takes them.
    pub host: String,
    pub path: String,
}

impl Address {
    /// Reads `http://HOST:PORT` with a path or without. There is no TLS. `port` is
    /// for an address without one.
    pub fn parse(url: &str, port: u16) -> Option<Address> {
        let rest = url.strip_prefix("http://")?;
        let (host, path) = match rest.find('/') {
            Some(at) => (rest.get(..at)?, rest.get(at..)?),
            None => (rest, "/"),
        };
        if host.is_empty() || host.contains(['@', '?', '#', ' ']) {
            return None;
        }
        let host = if host.contains(':') && !host.ends_with(']') {
            host.to_string()
        } else {
            format!("{host}:{port}")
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

/// A request for what is at a path under the address, in one format, such as
/// `application/json`.
pub fn get(address: &Address, path: &str, format: &str) -> Vec<u8> {
    let base = match address.path.strip_suffix('/') {
        Some(base) => base,
        None => address.path.as_str(),
    };
    format!(
        "GET {base}{path} HTTP/1.1\r\nHost: {}\r\nAccept: {format}\r\n\r\n",
        address.host
    )
    .into_bytes()
}
