// Where a builder listens, and the requests of the builder API, as bytes. MEV-Boost and the
// relays behind it speak it the same way.

use crate::direct::short;
use beacon_api::{FromJson, ToJson};
use json::{Json, to_hex};
use types::builder::{
    ExecutionPayloadAndBlobsBundle, SignedBlindedBeaconBlock, SignedBuilderBid,
    SignedValidatorRegistration,
};
use types::{ExecutionPayload, Fork, Pubkey, Root, Spec};

/// Where MEV-Boost listens, if the address doesn't say.
pub const PORT: u16 = 18550;

/// The port of `https://` when the address has none.
const HTTPS_PORT: u16 = 443;

/// A builder, or MEV-Boost in front of some.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Relay {
    /// The host and the port, as a connection takes them.
    pub host: String,
    /// The path before those of the API, without a `/` at the end.
    pub base: String,
    /// The key that has to sign its bids, if the address names one, as relays' addresses do.
    pub pubkey: Option<Pubkey>,
    /// For `https://`: the connection has TLS.
    pub is_tls: bool,
}

/// What a builder answered, if it did.
#[derive(Clone)]
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// What a builder gave for a signed blinded block: the payload, and from Deneb on its blobs.
pub struct Revealed {
    pub payload: ExecutionPayload,
    pub commitments: Vec<Pubkey>,
    pub proofs: Vec<Pubkey>,
    pub blobs: Vec<Vec<u8>>,
}

fn is_hex_digit(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

impl Relay {
    /// Reads `http://HOST:PORT` or `https://HOST:PORT`, with a key before the host as in
    /// `https://0xKEY@HOST` and a path after it, or without. Without a port, `http://` has
    /// MEV-Boost's and `https://` 443.
    pub fn parse(url: &str) -> Option<Relay> {
        let (rest, is_tls) = match url.strip_prefix("https://") {
            Some(rest) => (rest, true),
            None => (url.strip_prefix("http://")?, false),
        };
        let (authority, path) = match rest.find('/') {
            Some(at) => (rest.get(..at)?, rest.get(at..)?),
            None => (rest, ""),
        };
        let (pubkey, host) = match authority.find('@') {
            Some(at) => {
                let key = authority.get(..at)?;
                let digits = key.strip_prefix("0x")?;
                if digits.len() != 96 || !digits.bytes().all(is_hex_digit) {
                    return None;
                }
                let bytes = json::hex(key)?;
                (
                    Some(<Pubkey>::try_from(bytes.as_slice()).ok()?),
                    authority.get(at.saturating_add(1)..)?,
                )
            }
            None => (None, authority),
        };
        if host.is_empty() || host.contains(['@', '?', '#', ' ', '/']) {
            return None;
        }
        if path.contains(['?', '#', ' ', '\r', '\n']) {
            return None;
        }
        let host = if host.contains(':') && !host.ends_with(']') {
            host.to_string()
        } else {
            let port = if is_tls { HTTPS_PORT } else { PORT };
            format!("{host}:{port}")
        };
        let base = path.strip_suffix('/').unwrap_or(path).to_string();
        Some(Relay {
            host,
            base,
            pubkey,
            is_tls,
        })
    }

    fn head(&self, method: &str, path: &str, fields: &[(&str, String)]) -> String {
        let mut head = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\n",
            self.base, self.host
        );
        head.push_str("Accept: application/json\r\n");
        for (name, value) in fields {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head
    }

    fn get(&self, path: &str, fields: &[(&str, String)]) -> Vec<u8> {
        let mut head = self.head("GET", path, fields);
        head.push_str("\r\n");
        head.into_bytes()
    }

    fn post(&self, path: &str, fields: &[(&str, String)], body: &[u8]) -> Vec<u8> {
        let mut head = self.head("POST", path, fields);
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    /// `GET /eth/v1/builder/status`, which answers 200 if the builder can bid.
    pub fn status(&self) -> Vec<u8> {
        self.get("/eth/v1/builder/status", &[])
    }

    /// `POST /eth/v1/builder/validators`
    pub fn register(&self, s: &Spec, signed: &[SignedValidatorRegistration]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(b'[');
        for (i, registration) in signed.iter().enumerate() {
            if i > 0 {
                body.push(b',');
            }
            registration.put_json(s, &mut body);
        }
        body.push(b']');
        self.post("/eth/v1/builder/validators", &[], &body)
    }

    /// `GET /eth/v1/builder/header/{slot}/{parent_hash}/{pubkey}`. `now_ms` is the time, in
    /// milliseconds since 1970, and the builder has to answer within `timeout_ms`.
    pub fn header(
        &self,
        slot: u64,
        parent_hash: &Root,
        proposer: &Pubkey,
        now_ms: u64,
        timeout_ms: u64,
    ) -> Vec<u8> {
        let path = format!(
            "/eth/v1/builder/header/{slot}/{}/{}",
            to_hex(parent_hash),
            to_hex(proposer)
        );
        let fields = [
            ("Date-Milliseconds", now_ms.to_string()),
            ("X-Timeout-Ms", timeout_ms.to_string()),
        ];
        self.get(&path, &fields)
    }

    /// `POST /eth/v1/builder/blinded_blocks`, whose answer has the payload, or with
    /// `is_second` the same at `/eth/v2`, after which the builder publishes the block itself.
    pub fn submit(&self, s: &Spec, signed: &SignedBlindedBeaconBlock, is_second: bool) -> Vec<u8> {
        let mut body = Vec::new();
        signed.put_json(s, &mut body);
        let version = if is_second { "v2" } else { "v1" };
        let path = format!("/eth/{version}/builder/blinded_blocks");
        let fields = [("Eth-Consensus-Version", s.fork.name().to_string())];
        self.post(&path, &fields, &body)
    }
}

/// The value of `data` in an answer of the form `{"version": FORK, "data": ...}`, which has to
/// be of the fork of `s`.
fn versioned<T: FromJson>(s: &Spec, body: &[u8]) -> Result<T, String> {
    let answer =
        json::parse(body).map_err(|error| format!("its answer is no JSON at {}", error.0))?;
    let named = answer.get("version").and_then(Json::text);
    if let Some(named) = named
        && !named.eq_ignore_ascii_case(s.fork.name())
    {
        return Err(format!("its answer is for {named}, not {}", s.fork.name()));
    }
    let Some(data) = answer.get("data") else {
        return Err("its answer has no data".to_string());
    };
    T::from_json(s, data)
        .map_err(|misread| format!("its answer can't be read at data{}", misread.0))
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

/// A builder's bid, or `None` if it has none (204).
pub fn read_bid(s: &Spec, answer: &Answer) -> Result<Option<SignedBuilderBid>, String> {
    match answer.status {
        204 => Ok(None),
        200 => versioned(s, &answer.body).map(Some),
        _ => Err(refusal(answer)),
    }
}

/// What a builder gave for a blinded block at `/eth/v1`.
pub fn read_revealed(s: &Spec, answer: &Answer) -> Result<Revealed, String> {
    if answer.status != 200 {
        return Err(refusal(answer));
    }
    if !s.has(Fork::Deneb) {
        let payload: ExecutionPayload = versioned(s, &answer.body)?;
        return Ok(Revealed {
            payload,
            commitments: Vec::new(),
            proofs: Vec::new(),
            blobs: Vec::new(),
        });
    }
    let both: ExecutionPayloadAndBlobsBundle = versioned(s, &answer.body)?;
    let bundle = both.blobs_bundle;
    let mut blobs = Vec::with_capacity(bundle.blobs.len());
    for blob in bundle.blobs.into_vec() {
        blobs.push(blob.into_vec());
    }
    Ok(Revealed {
        payload: both.execution_payload,
        commitments: bundle.commitments.into_vec(),
        proofs: bundle.proofs.into_vec(),
        blobs,
    })
}

/// Whether a builder took a blinded block at `/eth/v2`, to publish it.
pub fn read_accepted(answer: &Answer) -> Result<(), String> {
    match answer.status {
        200 | 202 => Ok(()),
        _ => Err(refusal(answer)),
    }
}

/// Whether a builder said that it is there.
pub fn read_status(answer: &Answer) -> Result<(), String> {
    match answer.status {
        200 => Ok(()),
        _ => Err(refusal(answer)),
    }
}

/// Whether a builder took the registrations.
pub fn read_registered(answer: &Answer) -> Result<(), String> {
    read_status(answer)
}
