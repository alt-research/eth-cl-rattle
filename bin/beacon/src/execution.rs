// Calls to an execution client through the Engine API.

use crate::clock::milliseconds;
use crate::connection::Connection;
use crate::queue::Queue;
use engine::{
    BlobsBundle, Body, BuiltPayload, ClientVersion, CustodyColumns, Forkchoice, ForkchoiceAnswer,
    PayloadAttributes, PayloadId, PayloadStatus, Status,
};
use http::{Address, post};
use types::{NewPayloadRequest, Pubkey, Root, Spec};

/// Where execution clients listen, if the address doesn't say.
const PORT: u16 = 8551;

/// The longest answer that is read, which leaves room for a payload with its blobs.
const MOST_BODY: usize = 256 << 20;

/// How long the client may take to say which methods it has, as the Engine API wants.
const SHORT_MS: u64 = 1000;

/// The same for a payload that it has already built. The Engine API has one second, which
/// is little for a full one.
const FETCH_MS: u64 = 2000;

/// The same for the bodies of old payloads, as the Engine API wants.
const BODIES_MS: u64 = 10_000;

/// Why a call failed.
pub enum Trouble {
    /// The client can't be reached, or doesn't answer.
    Away(String),
    /// It is there, but has no answer to this call.
    Call(String),
}

impl Trouble {
    pub fn reason(self) -> String {
        match self {
            Trouble::Away(reason) | Trouble::Call(reason) => reason,
        }
    }
}

pub struct Engine {
    connection: Connection,
    /// How long the client may take to execute a payload, in milliseconds.
    wait_ms: u64,
    secret: [u8; 32],
    next_id: u64,
    /// The columns that the node keeps, which the client hears of from Gloas on (EIP-8070),
    /// so that it fetches their cells of new blobs itself. Only a node that keeps columns
    /// has them.
    pub custody: Option<CustodyColumns>,
}

impl Engine {
    /// Reads the secret, as 64 hexadecimal digits, and asks the client which
    /// methods it has, which also checks the secret.
    pub fn connect(url: &str, secret_path: &str, wait_ms: u64) -> Result<Engine, String> {
        let address = Address::parse(url, PORT)
            .ok_or_else(|| format!("{url} isn't http://HOST:PORT or https://HOST"))?;
        let text = crate::files::read(secret_path)?;
        let digits = String::from_utf8(text).map_err(|_| format!("{secret_path} isn't text"))?;
        let bytes = json::hex(digits.trim()).unwrap_or_default();
        let secret = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("{secret_path} doesn't have 32 bytes in hexadecimal"))?;
        let mut engine = Engine {
            connection: Connection::new(address, MOST_BODY),
            wait_ms,
            secret,
            next_id: 1,
            custody: None,
        };
        engine.probe().map_err(Trouble::reason)?;
        Ok(engine)
    }

    /// Asks the client which program it is. That is only for people to read, so a client
    /// that doesn't say is as good.
    pub fn version(&mut self) -> Option<ClientVersion> {
        let mut parts = crate::api::VERSION.split('/');
        let own = ClientVersion {
            code: "RC".to_string(),
            name: parts.next().unwrap_or("").to_string(),
            version: parts.next().unwrap_or("").to_string(),
            commit: "0x00000000".to_string(),
        };
        let id = self.id();
        let call = engine::get_client_version(&own, id);
        let answer = self.call(&call, SHORT_MS).ok()?;
        engine::read_client_version(&answer).ok()
    }

    /// Another connection to the same client.
    pub fn twin(&self) -> Engine {
        Engine {
            connection: Connection::new(self.connection.address.clone(), MOST_BODY),
            wait_ms: self.wait_ms,
            secret: self.secret,
            next_id: 1,
            custody: self.custody,
        }
    }

    /// What the client answers if it's asked for its methods.
    fn methods(&mut self) -> Result<String, Trouble> {
        let answer = self.call(&engine::exchange_capabilities(0), SHORT_MS)?;
        Ok(String::from_utf8_lossy(&answer).into_owned())
    }

    /// Whether the client has a method.
    pub fn has(&mut self, method: &str) -> Result<bool, Trouble> {
        Ok(self.methods()?.contains(method))
    }

    /// Whether the client is there, and has the methods that this node needs.
    pub fn probe(&mut self) -> Result<(), Trouble> {
        let answer = self.methods()?;
        if !answer.contains("engine_newPayload") {
            let host = &self.connection.address.host;
            let reason = format!("{host} has no engine_newPayload: {answer}");
            return Err(Trouble::Away(reason));
        }
        Ok(())
    }

    fn id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    /// A call as a request.
    fn request(&self, body: &str) -> Vec<u8> {
        let now = crate::clock::seconds();
        let address = &self.connection.address;
        post(address, &engine::token(&self.secret, now), body)
    }

    /// Sends a call and gives the body of the answer.
    fn call(&mut self, body: &str, wait_ms: u64) -> Result<Vec<u8>, Trouble> {
        let request = self.request(body);
        let answer = self.connection.ask(&request, wait_ms);
        self.body_of(answer)
    }

    /// The same for a call that a proposal waits for: the whole answer has to be there by
    /// `until`, in milliseconds since 1970, also if the client sends it slowly.
    fn call_by(&mut self, body: &str, wait_ms: u64, until: u64) -> Result<Vec<u8>, Trouble> {
        let now = milliseconds();
        if now >= until {
            return Err(Trouble::Call("it was too late to ask".to_string()));
        }
        let request = self.request(body);
        let until = until.min(now.saturating_add(wait_ms));
        let answer = self.connection.ask_by(&request, until);
        self.body_of(answer)
    }

    fn body_of(&self, answer: Result<(u16, Vec<u8>), String>) -> Result<Vec<u8>, Trouble> {
        let (status, answer) = answer.map_err(Trouble::Away)?;
        if status != 200 {
            let answer = String::from_utf8_lossy(&answer).into_owned();
            let host = &self.connection.address.host;
            let reason = format!("{host} answered {status}: {answer}");
            return Err(Trouble::Away(reason));
        }
        Ok(answer)
    }

    /// Hands over a payload, if there is one for its fork.
    pub fn new_payload(
        &mut self,
        s: &Spec,
        request: &NewPayloadRequest,
    ) -> Result<Option<PayloadStatus>, Trouble> {
        let id = self.id();
        let Some(body) = engine::new_payload(s, request, id) else {
            // Only pre-merge calls may skip the engine. The caller treats a
            // skipped call as valid, so an encoding error must be explicit.
            if engine::new_payload_version_for(s).is_some() {
                return Err(Trouble::Call(
                    "cannot encode the execution payload".to_string(),
                ));
            }
            return Ok(None);
        };
        let answer = self.call(&body, self.wait_ms)?;
        let status = engine::read_payload_status(&answer)
            .map_err(|error| Trouble::Call(format!("{error:?}")))?;
        if s.has_8288()
            && status.status == Status::Valid
            && (status.latest_valid_hash != Some(request.execution_payload.block_hash)
                || status.error.is_some())
        {
            return Err(Trouble::Call(
                "inconsistent VALID answer to newPayloadV7".to_string(),
            ));
        }
        Ok(Some(status))
    }

    /// Makes a payload the head, and says which ones are safe and final. Zeros stand for
    /// none yet.
    pub fn forkchoice(
        &mut self,
        s: &Spec,
        head: &Root,
        safe: &Root,
        finalized: &Root,
    ) -> Result<PayloadStatus, Trouble> {
        let id = self.id();
        let forkchoice = Forkchoice {
            head: *head,
            safe: *safe,
            finalized: *finalized,
        };
        let custody = self.custody.as_ref();
        // There is always such a call without attributes.
        let body = engine::forkchoice_call(s, &forkchoice, None, custody, id).unwrap_or_default();
        let answer = self.call(&body, self.wait_ms)?;
        engine::read_forkchoice_status(&answer).map_err(|error| Trouble::Call(format!("{error:?}")))
    }

    /// The same, and has it build a payload on that head. `s` has the rules of the new
    /// payload. The answer has to be there by `until`.
    pub fn order_payload(
        &mut self,
        s: &Spec,
        heads: &[Root; 3],
        attributes: &PayloadAttributes,
        until: u64,
    ) -> Result<ForkchoiceAnswer, Trouble> {
        let id = self.id();
        let [head, safe, finalized] = heads;
        let forkchoice = Forkchoice {
            head: *head,
            safe: *safe,
            finalized: *finalized,
        };
        let custody = self.custody.as_ref();
        let body = engine::forkchoice_call(s, &forkchoice, Some(attributes), custody, id)
            .ok_or_else(|| Trouble::Call("the fork has no such call".to_string()))?;
        let answer = self.call_by(&body, self.wait_ms, until)?;
        engine::read_forkchoice_answer(&answer).map_err(|error| Trouble::Call(format!("{error:?}")))
    }

    /// Gets the blobs with these commitments, if the client has all of them.
    pub fn blobs(
        &mut self,
        s: &Spec,
        commitments: &[Pubkey],
    ) -> Result<Option<BlobsBundle>, Trouble> {
        let id = self.id();
        let answer = self.call(&engine::get_blobs(commitments, id), SHORT_MS)?;
        engine::read_blobs(s, commitments, &answer)
            .map_err(|error| Trouble::Call(format!("{error:?}")))
    }

    /// Gets the transactions, withdrawals and block access lists of payloads by their hashes,
    /// at most `MOST_BODIES` at a time. `None` for one that the client doesn't have.
    pub fn bodies(&mut self, s: &Spec, hashes: &[Root]) -> Result<Vec<Option<Body>>, Trouble> {
        let id = self.id();
        let answer = self.call(&engine::get_bodies_for(s, hashes, id), BODIES_MS)?;
        engine::read_bodies(s, hashes.len(), &answer)
            .map_err(|error| Trouble::Call(format!("{error:?}")))
    }

    /// A canonical range may be short when the EL is catching up.
    pub fn bodies_by_range(
        &mut self,
        s: &Spec,
        start: u64,
        count: usize,
    ) -> Result<Vec<Option<Body>>, Trouble> {
        let call = engine::get_bodies_by_range(s, start, count, self.id())
            .ok_or_else(|| Trouble::Call("invalid payload range".to_string()))?;
        let answer = self.call(&call, BODIES_MS)?;
        engine::read_bodies_by_range(s, count, &answer)
            .map_err(|error| Trouble::Call(format!("{error:?}")))
    }

    /// Gets a payload that was ordered. It has to be there by `until`.
    pub fn fetch_payload(
        &mut self,
        s: &Spec,
        payload: &PayloadId,
        until: u64,
    ) -> Result<BuiltPayload, Trouble> {
        let id = self.id();
        let body = engine::get_payload(s, payload, id)
            .ok_or_else(|| Trouble::Call("the fork has no such call".to_string()))?;
        let start = std::time::Instant::now();
        let answer = self.call_by(&body, FETCH_MS, until)?;
        let rpc = start.elapsed();
        let built = engine::read_built_payload(s, &answer).map_err(|error| Trouble::Call(format!("{error:?}")))?;
        if s.has_8288() {
            eprintln!("FETCH13 slot={} rpc_us={} decode_us={} bytes={}", built.payload.slot_number,
                      rpc.as_micros(), (start.elapsed()-rpc).as_micros(), answer.len());
        }
        Ok(built)
    }
}

/// Looks for an execution client that is away, on a thread of its own. So nothing else waits
/// while it can't be reached.
pub struct Watcher {
    engine: Engine,
    /// Says that the client is away.
    lost: Queue<()>,
    /// Says that it is there again, and which program it is now, if it says that.
    found: Queue<Option<ClientVersion>>,
}

/// How long the watcher sleeps at most while it doesn't look for the client, in milliseconds.
/// Word that the client is away, or the chain's end going away, wakes it sooner.
const REST: u64 = 1000;
const FIRST_WAIT_MS: u64 = 250;
const LONGEST_WAIT_MS: u64 = 4000;

impl Watcher {
    pub fn new(engine: Engine, lost: Queue<()>, found: Queue<Option<ClientVersion>>) -> Watcher {
        Watcher {
            engine,
            lost,
            found,
        }
    }

    /// Goes on until nobody listens any more.
    pub fn run(mut self) {
        let mut wait = FIRST_WAIT_MS;
        let mut look_at = None;
        while !self.lost.is_alone() {
            let now = milliseconds();
            if !self.lost.take().is_empty() {
                wait = FIRST_WAIT_MS;
                look_at = Some(now.saturating_add(wait));
            }
            if look_at.is_some_and(|time| time <= now) {
                if self.engine.probe().is_ok() {
                    look_at = None;
                    let version = self.engine.version();
                    self.found.put(version);
                } else {
                    wait = wait.saturating_mul(2).min(LONGEST_WAIT_MS);
                    look_at = Some(milliseconds().saturating_add(wait));
                }
            }
            let sleep = match look_at {
                Some(time) => time.saturating_sub(milliseconds()).clamp(1, REST),
                None => REST,
            };
            self.lost.wait(sleep);
        }
    }
}

/// What the execution client says, as a word for the output.
pub fn word(status: &PayloadStatus) -> String {
    let word = match status.status {
        Status::Valid => "VALID",
        Status::Invalid => "INVALID",
        Status::Syncing => "SYNCING",
        Status::Accepted => "ACCEPTED",
        Status::InvalidBlockHash => "INVALID_BLOCK_HASH",
    };
    match &status.error {
        Some(error) => format!("{word} ({error})"),
        None => word.to_string(),
    }
}
