// Where to ask, and how.

/// Where a server listens.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Address {
    /// The host and the port, as `connect` takes them.
    pub host: String,
    pub path: String,
    /// For `https://`: what TLS needs. The program that connects reads its files.
    pub tls: Option<Tls>,
}

/// How to reach a server over TLS 1.3. Its certificate is always checked: there is no
/// way to turn that off.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tls {
    /// The name that the certificate has to hold: the host without its port.
    pub name: String,
    /// A PEM file of the roots to trust, instead of the system's.
    pub roots: Option<String>,
    /// PEM files of a certificate of our own, for a server that asks for one, and of its
    /// key.
    pub identity: Option<(String, String)>,
}

/// The port of `https://` when the address has none (RFC 9110, 4.2.2).
pub const HTTPS_PORT: u16 = 443;

/// The host of `HOST:PORT` or `[IPv6]:PORT`, without its port or brackets.
pub fn host_name(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return match rest.find(']') {
            Some(at) => rest.get(..at).unwrap_or(rest),
            None => rest,
        };
    }
    match host.rfind(':') {
        Some(at) => host.get(..at).unwrap_or(host),
        None => host,
    }
}

impl Tls {
    /// For a host as `Address` has it, with the system's roots and no certificate.
    pub fn of(host: &str) -> Tls {
        Tls {
            name: host_name(host).to_string(),
            roots: None,
            identity: None,
        }
    }
}

impl Address {
    /// Reads `http://HOST:PORT` or `https://HOST:PORT`, with a path or without. `port` is
    /// for an `http://` address without one; `https://` has 443.
    pub fn parse(url: &str, port: u16) -> Option<Address> {
        let (rest, is_tls) = match url.strip_prefix("https://") {
            Some(rest) => (rest, true),
            None => (url.strip_prefix("http://")?, false),
        };
        let (host, path) = match rest.find('/') {
            Some(at) => (rest.get(..at)?, rest.get(at..)?),
            None => (rest, "/"),
        };
        if host.is_empty() || host.contains(['@', '?', '#', ' ']) {
            return None;
        }
        let port = if is_tls { HTTPS_PORT } else { port };
        let host = if host.contains(':') && !host.ends_with(']') {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let tls = if is_tls { Some(Tls::of(&host)) } else { None };
        Some(Address {
            host,
            path: path.to_string(),
            tls,
        })
    }

    /// The same, with these roots for TLS. Nothing changes for `http://`.
    pub fn with_roots(mut self, roots: Option<&str>) -> Address {
        if let Some(tls) = &mut self.tls {
            tls.roots = roots.map(str::to_string);
        }
        self
    }

    /// The same, with a certificate of our own and its key for TLS.
    pub fn with_identity(mut self, identity: Option<(&str, &str)>) -> Address {
        if let Some(tls) = &mut self.tls {
            tls.identity = identity.map(|(cert, key)| (cert.to_string(), key.to_string()));
        }
        self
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
    format!(
        "GET {}{path} HTTP/1.1\r\nHost: {}\r\nAccept: {format}\r\n\r\n",
        base(address),
        address.host
    )
    .into_bytes()
}

/// A request that hands something to a path under the address. `fields` are more lines for
/// the head, such as the format of the body, and neither names nor values may have line
/// ends.
pub fn post_to(address: &Address, path: &str, fields: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "POST {}{path} HTTP/1.1\r\nHost: {}\r\n",
        base(address),
        address.host
    );
    for (name, value) in fields {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// The address's own path, to which others are added.
fn base(address: &Address) -> &str {
    match address.path.strip_suffix('/') {
        Some(base) => base,
        None => address.path.as_str(),
    }
}
