// What clients call this machine, in the header `Host`.
//
// The API has no password, and as a rule it only listens on this machine. But a web page in a
// browser on it can have the page's own name lead to 127.0.0.1, and then the browser lets the
// page talk to the API as if to its own server. It still sends the page's name as the host, so
// a server that goes by names that others can't have keeps such pages out. Geth and Teku do
// that for their APIs.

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

/// Whether a `Host` header names an address, `localhost`, or one of these names, of which `*`
/// is any. An empty one names nothing, which no browser sends.
pub(crate) fn is_known(host: &str, names: &[String]) -> bool {
    if names.iter().any(|name| name == "*") {
        return true;
    }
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
