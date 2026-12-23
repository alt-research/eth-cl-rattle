// The search for a router with UPnP (UPnP Device Architecture 1.1, 1.3): a datagram to a
// group that routers listen to, and answers that say where each router describes itself.

use crate::address::Place;

/// The group and the port that routers listen to.
pub const GROUP: [u8; 4] = [239, 255, 255, 250];
pub const PORT: u16 = 1900;

/// What is searched for. A gateway of version 2 answers to version 1 too.
pub const TARGET: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";

/// How many seconds a router may wait before it answers.
pub const WAIT: u8 = 2;

/// The longest answer that is read.
pub const MOST_ANSWER: usize = 2048;

/// The kinds of answer that come from a router that may map ports.
const KINDS: [&str; 3] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:",
    "urn:schemas-upnp-org:service:WANIPConnection:",
    "urn:schemas-upnp-org:service:WANPPPConnection:",
];

/// The datagram of a search.
pub fn search() -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {WAIT}\r\nST: {TARGET}\r\n\r\n"
    )
    .into_bytes()
}

/// The value of a line of the head, without the spaces around it.
fn value_of<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let (known, value) = line.split_once(':')?;
    if known.trim().eq_ignore_ascii_case(name) {
        Some(value.trim())
    } else {
        None
    }
}

/// Where the router that sent an answer describes itself, if the answer is from one that
/// may map ports.
pub fn location(answer: &[u8]) -> Option<Place> {
    if answer.len() > MOST_ANSWER {
        return None;
    }
    let text = core::str::from_utf8(answer).ok()?;
    let mut lines = text.split('\n');
    let first = lines.next()?.trim();
    let (version, rest) = first.split_once(' ')?;
    if !version.starts_with("HTTP/1.") || !rest.trim().starts_with("200") {
        return None;
    }
    let mut place = None;
    let mut is_gateway = false;
    for line in lines {
        if let Some(url) = value_of(line, "LOCATION") {
            place = Place::read(url);
        } else if let Some(kind) = value_of(line, "ST") {
            for known in KINDS {
                if kind.starts_with(known) {
                    is_gateway = true;
                }
            }
        }
    }
    if is_gateway { place } else { None }
}
