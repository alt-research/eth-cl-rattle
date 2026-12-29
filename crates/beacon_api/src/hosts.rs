// What clients call this machine, in the header `Host`, and which web pages they are.
//
// The API has no password, and as a rule it only listens on this machine. But a web page in a
// browser on it can have the page's own name lead to 127.0.0.1, and then the browser lets the
// page talk to the API as if to its own server. It still sends the page's name as the host, so
// a server that goes by names that others can't have keeps such pages out. Geth and Teku do
// that for their APIs.
//
// A page can also ask 127.0.0.1 by that address. It can't read the answer, and what it sends
// doesn't count, as both need a permission that no answer here gives. But the node would do
// the work. Browsers say in `Sec-Fetch-Site`, and older ones for some requests in `Origin`,
// that a page from elsewhere asks. Both are read as Go's library does since version 1.25.

use crate::request::find_head;

/// Why a request isn't answered that calls this machine by a name that others could have.
const OTHER_HOST: &str =
    "The host of a request has to be localhost, an address or a name that this node allows";
/// Why a request isn't answered that a browser sends for some other server's page.
const OTHER_PAGE: &str = "Web pages from elsewhere can't use this node";
/// Why a request isn't answered that doesn't say who asks.
const UNREADABLE: &str = "The headers can't be read";

/// Whether there is nothing but digits.
fn is_number(text: &str) -> bool {
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return false;
        }
    }
    !text.is_empty()
}

/// Whether a host is an IPv4 address. No page has a name of numbers.
fn is_address(host: &str) -> bool {
    let mut count = 0u32;
    for part in host.split('.') {
        if !is_number(part) || part.len() > 3 {
            return false;
        }
        count = count.saturating_add(1);
    }
    count == 4
}

/// Whether a `Host` header names an address, `localhost`, or one of these names. An empty one
/// names nothing, which no browser sends.
fn is_known(host: &str, names: &[String]) -> bool {
    if let Some(rest) = host.strip_prefix('[') {
        // An IPv6 address. Browsers take nothing else in brackets.
        let Some((address, port)) = rest.split_once(']') else {
            return false;
        };
        for byte in address.bytes() {
            if !byte.is_ascii_hexdigit() && byte != b':' && byte != b'.' {
                return false;
            }
        }
        let has_port = port.strip_prefix(':').is_some_and(is_number);
        return !address.is_empty() && (port.is_empty() || has_port);
    }
    let name = match host.split_once(':') {
        Some((name, port)) if is_number(port) => name,
        Some(_) => return false,
        None => host,
    };
    name.is_empty()
        || name.eq_ignore_ascii_case("localhost")
        || is_address(name)
        || names.iter().any(|known| known.eq_ignore_ascii_case(name))
}

/// Whether a page's origin, such as `http://localhost:5052`, is the server that was asked. A
/// proxy before it may have added TLS.
fn is_own(origin: &str, host: Option<&str>) -> bool {
    match (origin.split_once("://"), host) {
        (Some((_, place)), Some(host)) => place.eq_ignore_ascii_case(host),
        _ => false,
    }
}

/// What a request says of who sends it.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Sender {
    /// What it calls this machine. Only HTTP/1.0 can leave it out.
    pub host: Option<String>,
    /// The server of the web page that sends it.
    origin: Option<String>,
    /// How that server is related to this one.
    site: Option<String>,
}

impl Sender {
    /// Takes a header, if it is one of these.
    pub fn take(&mut self, name: &str, value: &str) {
        let place = if name.eq_ignore_ascii_case("host") {
            &mut self.host
        } else if name.eq_ignore_ascii_case("origin") {
            &mut self.origin
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            &mut self.site
        } else {
            return;
        };
        // Browsers send each once, and two together are nothing that is allowed.
        let both = match place.as_deref() {
            Some(before) => format!("{before},{value}"),
            None => value.to_string(),
        };
        *place = Some(both);
    }

    /// Whether a browser sends it for a page that this server doesn't have. Without a page, as
    /// when somebody types the address, the site is `none`.
    fn is_other_page(&self) -> bool {
        match (self.site.as_deref(), self.origin.as_deref()) {
            (Some(site), _) => site != "same-origin" && site != "none",
            (None, Some(origin)) => !is_own(origin, self.host.as_deref()),
            (None, None) => false,
        }
    }

    /// Why a server that only goes by its addresses, `localhost` and these names doesn't answer.
    pub fn refusal(&self, names: &[String]) -> Option<&'static str> {
        if is_any(names) {
            return None;
        }
        if let Some(host) = &self.host
            && !is_known(host, names)
        {
            return Some(OTHER_HOST);
        }
        if self.is_other_page() {
            return Some(OTHER_PAGE);
        }
        None
    }
}

/// Whether any name will do. Then pages from elsewhere may ask, too.
fn is_any(names: &[String]) -> bool {
    names.iter().any(|name| name == "*")
}

/// Why a server that only goes by some names doesn't answer a request, if so, as `Connection`
/// does after `limit_hosts`. This is for servers without one. The request has to be there up to
/// the end of its headers.
pub fn refuses(request: &[u8], names: &[String]) -> Option<&'static str> {
    if is_any(names) {
        return None;
    }
    let head = match find_head(request, 0) {
        Ok(Some(end)) => request.get(..end),
        _ => None,
    };
    let Some(Ok(head)) = head.map(std::str::from_utf8) else {
        return Some(UNREADABLE);
    };
    let mut sender = Sender::default();
    for line in head.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            sender.take(name.trim(), value.trim());
        }
    }
    sender.refusal(names)
}

/// The names that a server should go by besides its own, or `None` if any will do: those that the
/// user gave, with commas between them, or else none if only this machine can reach it.
pub fn host_names(given: Option<&str>, is_only_here: bool) -> Option<Vec<String>> {
    let mut names = Vec::new();
    match given {
        Some(given) => {
            for name in given.split(',') {
                names.push(name.trim().to_string());
            }
        }
        None if is_only_here => {}
        None => return None,
    }
    Some(names)
}
