// Addresses on the router, and which addresses others can reach. A router is trusted no
// more than any node: only `http://` addresses with the router's own IPv4 address are
// followed, so that nothing is looked up and no other host is asked.

/// The longest address that is read.
const MOST_URL: usize = 512;

/// An `http://` address with an IPv4 address and no name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Place {
    pub ip: [u8; 4],
    pub port: u16,
    /// It starts with `/`, and has only printable ASCII without spaces.
    pub path: String,
}

/// An IPv4 address in dotted decimal, such as `192.168.1.1`.
pub fn read_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let mut count = 0usize;
    for part in text.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        for byte in part.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
        }
        let number = u8::from_str_radix(part, 10).ok()?;
        if let Some(slot) = ip.get_mut(count) {
            *slot = number;
        }
        count += 1;
    }
    if count == 4 { Some(ip) } else { None }
}

/// The address in dotted decimal.
pub fn ipv4_text(ip: [u8; 4]) -> String {
    let [a, b, c, d] = ip;
    format!("{a}.{b}.{c}.{d}")
}

/// Whether a path can go into the first line of a request as it is.
fn is_path(text: &str) -> bool {
    if !text.starts_with('/') || text.len() > MOST_URL {
        return false;
    }
    for byte in text.bytes() {
        if byte <= b' ' || byte >= 0x7f {
            return false;
        }
    }
    true
}

impl Place {
    /// Reads `http://A.B.C.D[:PORT][/PATH]`. Port 80 is the default.
    pub fn read(url: &str) -> Option<Place> {
        let url = url.trim();
        if url.len() > MOST_URL {
            return None;
        }
        let scheme = url.get(..7)?;
        if !scheme.eq_ignore_ascii_case("http://") {
            return None;
        }
        let rest = url.get(7..)?;
        let (host, path) = match rest.find('/') {
            Some(at) => (rest.get(..at)?, rest.get(at..)?),
            None => (rest, "/"),
        };
        let (ip, port) = match host.split_once(':') {
            Some((ip, port)) => {
                if port.is_empty() || port.len() > 5 {
                    return None;
                }
                for byte in port.bytes() {
                    if !byte.is_ascii_digit() {
                        return None;
                    }
                }
                (ip, u16::from_str_radix(port, 10).ok()?)
            }
            None => (host, 80),
        };
        let ip = read_ipv4(ip)?;
        if port == 0 || !is_path(path) {
            return None;
        }
        Some(Place {
            ip,
            port,
            path: path.to_string(),
        })
    }

    /// What a description or an answer names, beside this place: a whole address, or a
    /// path on the same host.
    pub fn join(&self, reference: &str) -> Option<Place> {
        let reference = reference.trim();
        if let Some(scheme) = reference.get(..7)
            && scheme.eq_ignore_ascii_case("http://")
        {
            return Place::read(reference);
        }
        let path = if reference.starts_with('/') {
            reference.to_string()
        } else {
            format!("/{reference}")
        };
        if !is_path(&path) {
            return None;
        }
        Some(Place {
            ip: self.ip,
            port: self.port,
            path,
        })
    }

    /// The address, as `http::Address::parse` reads it.
    pub fn url(&self) -> String {
        format!("http://{}:{}{}", ipv4_text(self.ip), self.port, self.path)
    }
}

/// Whether an IPv4 address is of a home network, or of this machine: where a router may be
/// (RFC 1918, RFC 3927).
pub fn is_local(ip: [u8; 4]) -> bool {
    let [a, b, _, _] = ip;
    a == 10
        || a == 127
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
}

/// Whether nodes on the internet could reach an IPv4 address: it is in none of the ranges
/// of RFC 6890 that aren't global, such as those of private networks, of carriers' NAT
/// (RFC 6598), of documentation and of multicast.
pub fn is_public(ip: [u8; 4]) -> bool {
    let [a, b, c, _] = ip;
    let is_special = a == 0
        || is_local(ip)
        || (a == 100 && b >= 64 && b <= 127)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    !is_special
}
