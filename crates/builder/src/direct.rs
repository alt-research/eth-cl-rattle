// Builders that a proposer asks itself, from Gloas on, through the builder API of
// `ethereum/builder-specs` (`specs/gloas`): where they listen, what the proposer agreed with
// each, the requests and their answers as bytes, and what a bid is worth to the proposer.
//
// A builder's address comes from the validator's owner, but what it answers is untrusted:
// what can't be read is refused, and nothing here takes a length from it.

use crate::relay::Answer;
use crate::wei::Wei;
use beacon_api::{FromJson, ToJson};
use json::{Json, to_hex};
use transition::signing::{domain, signing_root};
use types::builder::{
    BuilderPreferencesRequest, BuilderRequestAuth, DOMAIN_BUILDER_REQUEST_AUTH, MOST_URL,
    SignedBuilderRequestAuth,
};
use types::{Fork, Pubkey, Root, SignedBeaconBlock, SignedExecutionPayloadBid, Spec, Ssz};

/// How long a builder may take for a bid, from when it is asked
/// (`BUILDER_PROPOSAL_DELAY_TOLERANCE`).
pub const BID_MS: u64 = 500;

/// The port of `http://` and `https://` when the address has none.
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;

/// The longest name of a host.
const MOST_NAME: usize = 253;

/// Where a builder listens.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BuilderUrl {
    /// As the validator client wrote it, which is how it is named back.
    pub text: String,
    /// The host's name, lowercased, or its address. One of IPv6 is in brackets, and written
    /// as short as RFC 5952 says.
    pub name: String,
    pub port: u16,
    /// The path before those of the API, without a `/` at the end.
    pub base: String,
    /// For `https://`: the connection has TLS.
    pub is_tls: bool,
}

/// Whether a byte may be part of a host's name. Names from beyond ASCII come in punycode.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || byte == b'_'
}

/// Whether a byte may be part of a path, which goes as it is into the head of a request.
fn is_path_byte(byte: u8) -> bool {
    (0x21..0x7f).contains(&byte) && byte != b'?' && byte != b'#'
}

impl BuilderUrl {
    /// Reads `http://HOST[:PORT][/PATH]` or the same with `https://`. Names of users, queries
    /// and fragments are refused, since none of them would reach the builder or name it.
    pub fn parse(text: &str) -> Result<BuilderUrl, String> {
        if text.len() as u64 > MOST_URL {
            return Err("the address is too long".to_string());
        }
        let lower = text.to_ascii_lowercase();
        let (start, is_tls) = if lower.starts_with("https://") {
            (8, true)
        } else if lower.starts_with("http://") {
            (7, false)
        } else {
            return Err("the address doesn't begin with http:// or https://".to_string());
        };
        let rest = text.get(start..).unwrap_or("");
        let (authority, path) = match rest.find('/') {
            Some(at) => (rest.get(..at).unwrap_or(""), rest.get(at..).unwrap_or("")),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err("the address names a user".to_string());
        }
        if text.contains(['?', '#']) {
            return Err("the address has a query or a fragment".to_string());
        }
        if !path.bytes().all(is_path_byte) {
            return Err("the address's path has a byte that it may not have".to_string());
        }
        let (name, port) = host_and_port(authority)?;
        let port = match port {
            Some(port) => port,
            None if is_tls => HTTPS_PORT,
            None => HTTP_PORT,
        };
        let base = path.strip_suffix('/').unwrap_or(path).to_string();
        Ok(BuilderUrl {
            text: text.to_string(),
            name,
            port,
            base,
            is_tls,
        })
    }

    /// The host and the port, as a connection takes them.
    pub fn host(&self) -> String {
        format!("{}:{}", self.name, self.port)
    }

    /// What a proposer and the builder agree on if they haven't otherwise: the host's name.
    pub fn default_auth_data(&self) -> Vec<u8> {
        self.name.as_bytes().to_vec()
    }

    /// The head of a request to a path of the API, which has a body of a type.
    fn post(
        &self,
        path: &str,
        s: &Spec,
        fields: &[(&str, String)],
        body_type: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut head = format!(
            "POST {}{path} HTTP/1.1\r\nHost: {}\r\n",
            self.base,
            self.host()
        );
        head.push_str("Accept: application/json\r\n");
        head.push_str(&format!("Content-Type: {body_type}\r\n"));
        head.push_str(&format!("Eth-Consensus-Version: {}\r\n", s.fork.name()));
        for (name, value) in fields {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    /// `POST /eth/v1/builder/execution_payload_bid/{slot}/{parent_hash}/{parent_root}/{proposer}`
    /// with what the proposer signed. `now_ms` is the time, in milliseconds since 1970, and the
    /// builder has to answer within `timeout_ms`.
    #[allow(clippy::too_many_arguments)]
    pub fn ask_bid(
        &self,
        s: &Spec,
        slot: u64,
        parent_hash: &Root,
        parent_root: &Root,
        proposer: &Pubkey,
        auth: &SignedBuilderRequestAuth,
        now_ms: u64,
        timeout_ms: u64,
    ) -> Vec<u8> {
        let path = format!(
            "/eth/v1/builder/execution_payload_bid/{slot}/{}/{}/{}",
            to_hex(parent_hash),
            to_hex(parent_root),
            to_hex(proposer)
        );
        let fields = [
            ("Date-Milliseconds", now_ms.to_string()),
            ("X-Timeout-Ms", timeout_ms.to_string()),
        ];
        let mut body = Vec::new();
        auth.put_json(s, &mut body);
        self.post(&path, s, &fields, "application/json", &body)
    }

    /// `POST /eth/v1/builder/builder_preferences/{proposer}`
    pub fn submit_preferences(
        &self,
        s: &Spec,
        proposer: &Pubkey,
        request: &BuilderPreferencesRequest,
    ) -> Vec<u8> {
        let path = format!("/eth/v1/builder/builder_preferences/{}", to_hex(proposer));
        let mut body = Vec::new();
        request.put_json(s, &mut body);
        self.post(&path, s, &[], "application/json", &body)
    }

    /// `POST /eth/v1/builder/beacon_blocks`, in SSZ, so that the builder whose bid is in the
    /// block learns it at once.
    pub fn submit_block(&self, s: &Spec, signed: &SignedBeaconBlock) -> Vec<u8> {
        let mut body = Vec::new();
        signed.write(s, &mut body);
        self.post(
            "/eth/v1/builder/beacon_blocks",
            s,
            &[],
            "application/octet-stream",
            &body,
        )
    }
}

/// The default auth data of any address, as the builder specs derive it: the host's name,
/// whatever user, port, path, query or fragment the address has. `BuilderUrl::parse` refuses
/// some of those, which can't name a builder.
pub fn auth_data_of(text: &str) -> Result<Vec<u8>, String> {
    let end = text.find(['?', '#']).unwrap_or(text.len());
    let text = text.get(..end).unwrap_or("");
    let lower = text.to_ascii_lowercase();
    let start = if lower.starts_with("https://") {
        8
    } else if lower.starts_with("http://") {
        7
    } else {
        return Err("the address doesn't begin with http:// or https://".to_string());
    };
    let rest = text.get(start..).unwrap_or("");
    let authority = rest
        .get(..rest.find('/').unwrap_or(rest.len()))
        .unwrap_or("");
    let host = match authority.rfind('@') {
        Some(at) => authority.get(at.saturating_add(1)..).unwrap_or(""),
        None => authority,
    };
    let (name, _) = host_and_port(host)?;
    Ok(name.into_bytes())
}

/// The name and the port of `HOST[:PORT]`, where the host can be `[IPv6]`.
fn host_and_port(authority: &str) -> Result<(String, Option<u16>), String> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("the address of IPv6 has no end".to_string());
        };
        let inside = rest.get(..end).unwrap_or("");
        let after = rest.get(end.saturating_add(1)..).unwrap_or("");
        let Some(groups) = ipv6_groups(inside) else {
            return Err("the address of IPv6 can't be read".to_string());
        };
        let port = match after {
            "" => None,
            _ => Some(
                after
                    .strip_prefix(':')
                    .ok_or("the address has a wrong port")?,
            ),
        };
        (format!("[{}]", ipv6_text(&groups)), port)
    } else {
        let (name, port) = match authority.rfind(':') {
            Some(at) => (
                authority.get(..at).unwrap_or(""),
                Some(authority.get(at.saturating_add(1)..).unwrap_or("")),
            ),
            None => (authority, None),
        };
        if name.is_empty() || name.len() > MOST_NAME || !name.bytes().all(is_name_byte) {
            return Err("the address has no host, or one that can't be read".to_string());
        }
        (name.to_ascii_lowercase(), port)
    };
    let port = match port {
        Some(digits) => {
            let port = parse_port(digits).ok_or("the address has a wrong port")?;
            Some(port)
        }
        None => None,
    };
    Ok((host, port))
}

fn parse_port(digits: &str) -> Option<u16> {
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut value = 0u32;
    for digit in digits.bytes() {
        value = value.saturating_mul(10).saturating_add((digit & 15) as u32);
    }
    if value == 0 || value > u16::MAX as u32 {
        return None;
    }
    Some(value as u16)
}

/// A group of up to four hexadecimal digits.
fn hex_group(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 4 {
        return None;
    }
    let mut value = 0u16;
    for byte in text.bytes() {
        let digit = (byte as char).to_digit(16)?;
        value = value.wrapping_shl(4) | digit as u16;
    }
    Some(value)
}

/// The four bytes of `a.b.c.d`, as two groups.
fn ipv4_groups(text: &str) -> Option<[u16; 2]> {
    let mut bytes = [0u16; 4];
    let mut count = 0usize;
    for part in text.split('.') {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // Zeros in front could be read as octal elsewhere.
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let mut value = 0u16;
        for digit in part.bytes() {
            value = value.saturating_mul(10).saturating_add((digit & 15) as u16);
        }
        if value > 255 {
            return None;
        }
        *bytes.get_mut(count)? = value;
        count = count.saturating_add(1);
    }
    if count != 4 {
        return None;
    }
    let [a, b, c, d] = bytes;
    Some([a.wrapping_shl(8) | b, c.wrapping_shl(8) | d])
}

/// The groups of the groups written between colons, where the last two may be an address of
/// IPv4.
fn groups_of(text: &str, out: &mut Vec<u16>) -> Option<()> {
    if text.is_empty() {
        return Some(());
    }
    let parts: Vec<&str> = text.split(':').collect();
    let last = parts.len().saturating_sub(1);
    for (i, part) in parts.iter().enumerate() {
        if i == last && part.contains('.') {
            let [high, low] = ipv4_groups(part)?;
            out.push(high);
            out.push(low);
        } else {
            out.push(hex_group(part)?);
        }
    }
    Some(())
}

/// The eight groups of an address of IPv6, as between the brackets of a URL.
pub fn ipv6_groups(text: &str) -> Option<[u16; 8]> {
    let mut front = Vec::new();
    let mut back = Vec::new();
    let has_gap = match text.find("::") {
        Some(at) => {
            groups_of(text.get(..at)?, &mut front)?;
            let after = text.get(at.saturating_add(2)..)?;
            if after.contains("::") {
                return None;
            }
            groups_of(after, &mut back)?;
            true
        }
        None => {
            groups_of(text, &mut front)?;
            false
        }
    };
    let count = front.len().saturating_add(back.len());
    if count > 8 || (has_gap && count == 8) || (!has_gap && count != 8) {
        return None;
    }
    let mut groups = [0u16; 8];
    for (i, group) in front.iter().enumerate() {
        *groups.get_mut(i)? = *group;
    }
    let start = 8usize.saturating_sub(back.len());
    for (i, group) in back.iter().enumerate() {
        *groups.get_mut(start.saturating_add(i))? = *group;
    }
    Some(groups)
}

/// An address of IPv6 as RFC 5952 writes it: lowercase, without zeros in front, and the
/// longest run of two or more zero groups, the first of those, as `::`. Never with IPv4.
pub fn ipv6_text(groups: &[u16; 8]) -> String {
    let (mut best_start, mut best_length) = (0usize, 0usize);
    let (mut start, mut length) = (0usize, 0usize);
    for (i, group) in groups.iter().enumerate() {
        if *group != 0 {
            length = 0;
            continue;
        }
        if length == 0 {
            start = i;
        }
        length = length.saturating_add(1);
        if length > best_length {
            (best_start, best_length) = (start, length);
        }
    }
    if best_length < 2 {
        return hex_groups(groups);
    }
    let end = best_start.saturating_add(best_length);
    format!(
        "{}::{}",
        hex_groups(groups.get(..best_start).unwrap_or(&[])),
        hex_groups(groups.get(end..).unwrap_or(&[]))
    )
}

/// Groups of IPv6 in lowercase hexadecimal, between colons.
fn hex_groups(groups: &[u16]) -> String {
    let mut text = String::new();
    for (i, group) in groups.iter().enumerate() {
        if i > 0 {
            text.push(':');
        }
        text.push_str(&format!("{group:x}"));
    }
    text
}

/// Why a builder answered with an error, if it said so in a few words.
fn refusal(answer: &Answer) -> String {
    let message = json::parse(&answer.body)
        .ok()
        .and_then(|body| body.get("message").and_then(Json::text).map(short));
    match message {
        Some(message) => format!("it answered {}: {message}", answer.status),
        None => format!("it answered {}", answer.status),
    }
}

/// At most 200 bytes of a builder's words, without line ends, for the log.
pub(crate) fn short(text: &str) -> String {
    let mut kept = String::new();
    for letter in text.chars() {
        if kept.len() >= 200 {
            kept.push('…');
            break;
        }
        kept.push(if letter.is_control() { ' ' } else { letter });
    }
    kept
}

/// A builder's bid, or `None` if it has none (204). It has to be of the fork of `s`.
pub fn read_direct_bid(
    s: &Spec,
    answer: &Answer,
) -> Result<Option<SignedExecutionPayloadBid>, String> {
    match answer.status {
        204 => return Ok(None),
        200 => {}
        _ => return Err(refusal(answer)),
    }
    let body = json::parse(&answer.body)
        .map_err(|error| format!("its answer is no JSON at {}", error.0))?;
    let named = body.get("version").and_then(Json::text);
    match named {
        Some(named) if named.eq_ignore_ascii_case(s.fork.name()) => {}
        Some(named) => return Err(format!("its bid is for {}", short(named))),
        None => return Err("its answer doesn't name its fork".to_string()),
    }
    let Some(data) = body.get("data") else {
        return Err("its answer has no data".to_string());
    };
    let bid = SignedExecutionPayloadBid::from_json(s, data)
        .map_err(|misread| format!("its bid can't be read at data{}", misread.0))?;
    Ok(Some(bid))
}

/// Whether a builder took preferences or a block (202, or another success).
pub fn read_taken(answer: &Answer) -> Result<(), String> {
    match answer.status {
        200..=299 => Ok(()),
        _ => Err(refusal(answer)),
    }
}

/// What a bid pays the proposer in all, in gwei: its value, and of the payment outside the
/// chain as much as counts. More than 64 bits count as all of them.
pub fn bid_total(value: u64, execution_payment: u64, max_execution_payment: u64) -> u64 {
    value.saturating_add(execution_payment.min(max_execution_payment))
}

/// What a bid weighs against others: what it pays in all, times its boost factor.
pub fn weight(total: u64, boost_factor: u64) -> u128 {
    (total as u128).wrapping_mul(boost_factor as u128)
}

/// Whether a bid that pays `total` gwei, with a boost factor, is worth more than the node's
/// own payload, which pays `local` wei and is weighed as 100. The own payload wins a tie. A
/// boost of 0 always means the own payload, and the highest one the bid.
pub fn beats_local(local: &Wei, total: u64, boost_factor: u64) -> bool {
    if boost_factor == u64::MAX {
        return true;
    }
    if boost_factor == 0 {
        return false;
    }
    let (bid, is_too_much) = Wei::from_gwei(total).times(boost_factor);
    let (own, is_own_too_much) = local.times(100);
    // Neither can take more than 256 bits but in a made-up case, which counts for the own.
    !is_too_much && !is_own_too_much && own.is_less_than(&bid)
}

/// The root that a proposer signs for its requests to a builder. As for registrations, it
/// is the same in all forks and networks of the same genesis version.
pub fn auth_root(s: &Spec, auth: &BuilderRequestAuth) -> Root {
    let version = s.version_of(Fork::Phase0);
    let domain = domain(s, DOMAIN_BUILDER_REQUEST_AUTH, version, [0; 32]);
    signing_root(s, auth, &domain)
}

/// Whether an address of IPv4 is one of the internet's. Those of a machine itself, of private
/// and shared networks, of links, for documents and tests, and for groups are not, so that
/// an address that a validator client names can't reach into the node's own network.
pub fn is_public_v4(octets: [u8; 4]) -> bool {
    let [a, b, c, _] = octets;
    let is_special = a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    !is_special
}

/// The same for IPv6. An address that holds one of IPv4 counts as that one.
pub fn is_public_v6(groups: [u16; 8]) -> bool {
    let [a, b, c, d, e, f, g, h] = groups;
    let low = [
        (g >> 8) as u8,
        (g & 0xff) as u8,
        (h >> 8) as u8,
        (h & 0xff) as u8,
    ];
    let starts_zero = a == 0 && b == 0 && c == 0 && d == 0 && e == 0;
    if starts_zero && (f == 0xffff || f == 0) {
        // Mapped or compatible, and `::` and `::1` with them.
        return f == 0xffff && is_public_v4(low);
    }
    // Translated by NAT64, as RFC 6052 has it.
    if a == 0x64 && b == 0xff9b && c == 0 && d == 0 && e == 0 && f == 0 {
        return is_public_v4(low);
    }
    // 6to4 has the address of IPv4 in front.
    if a == 0x2002 {
        let front = [
            (b >> 8) as u8,
            (b & 0xff) as u8,
            (c >> 8) as u8,
            (c & 0xff) as u8,
        ];
        return is_public_v4(front);
    }
    let is_special = (a & 0xfe00) == 0xfc00
        || (a & 0xffc0) == 0xfe80
        || (a & 0xffc0) == 0xfec0
        || (a & 0xff00) == 0xff00
        || (a == 0x2001 && b == 0x0db8)
        || (a == 0x0100 && b == 0 && c == 0 && d == 0)
        || (a == 0x64 && b == 0xff9b && c == 1)
        || (a == 0x2001 && b < 0x0200);
    !is_special
}
