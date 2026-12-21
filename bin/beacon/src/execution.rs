// Calls to an execution client through the Engine API.

use crate::connection::Connection;
use engine::{BuiltPayload, ForkchoiceAnswer, PayloadAttributes, PayloadId, PayloadStatus, Status};
use http::{Address, post};
use types::{NewPayloadRequest, Root, Spec};

/// Where execution clients listen, if the address doesn't say.
const PORT: u16 = 8551;

/// The longest answer that is read, which leaves room for a payload with its blobs.
const MOST_BODY: usize = 256 << 20;

pub struct Engine {
    connection: Connection,
    secret: [u8; 32],
    next_id: u64,
}

impl Engine {
    /// Reads the secret, as 64 hexadecimal digits, and asks the client which
    /// methods it has, which also checks the secret.
    pub fn connect(url: &str, secret_path: &str) -> Result<Engine, String> {
        let address =
            Address::parse(url, PORT).ok_or_else(|| format!("{url} isn't http://HOST:PORT"))?;
        let text = crate::files::read(secret_path)?;
        let digits = String::from_utf8(text).map_err(|_| format!("{secret_path} isn't text"))?;
        let bytes = json::hex(digits.trim()).unwrap_or_default();
        let secret = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("{secret_path} doesn't have 32 bytes in hexadecimal"))?;
        let mut engine = Engine {
            connection: Connection::new(address, MOST_BODY),
            secret,
            next_id: 1,
        };
        let answer = engine.call(&engine::exchange_capabilities(0))?;
        let answer = String::from_utf8_lossy(&answer).into_owned();
        if !answer.contains("engine_newPayload") {
            return Err(format!("{url} has no engine_newPayload: {answer}"));
        }
        Ok(engine)
    }

    fn id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    /// Sends a call and gives the body of the answer.
    fn call(&mut self, body: &str) -> Result<Vec<u8>, String> {
        let now = crate::clock::seconds();
        let address = &self.connection.address;
        let request = post(address, &engine::token(&self.secret, now), body);
        let (status, answer) = self.connection.ask(&request)?;
        if status != 200 {
            let answer = String::from_utf8_lossy(&answer).into_owned();
            let host = &self.connection.address.host;
            return Err(format!("{host} answered {status}: {answer}"));
        }
        Ok(answer)
    }

    /// Hands over a payload, if there is one for its fork.
    pub fn new_payload(
        &mut self,
        s: &Spec,
        request: &NewPayloadRequest,
    ) -> Result<Option<PayloadStatus>, String> {
        let id = self.id();
        let Some(body) = engine::new_payload(s, request, id) else {
            return Ok(None);
        };
        let answer = self.call(&body)?;
        engine::read_payload_status(&answer)
            .map(Some)
            .map_err(|error| format!("{error:?}"))
    }

    /// Makes a payload the head, and says which ones are safe and final. Zeros stand for
    /// none yet.
    pub fn forkchoice(
        &mut self,
        s: &Spec,
        head: &Root,
        safe: &Root,
        finalized: &Root,
    ) -> Result<PayloadStatus, String> {
        let id = self.id();
        let body = engine::forkchoice_updated(s, head, safe, finalized, id);
        let answer = self.call(&body)?;
        engine::read_forkchoice_status(&answer).map_err(|error| format!("{error:?}"))
    }

    /// The same, and has it build a payload on that head. `s` has the rules of the new
    /// payload.
    pub fn order_payload(
        &mut self,
        s: &Spec,
        heads: &[Root; 3],
        attributes: &PayloadAttributes,
    ) -> Result<ForkchoiceAnswer, String> {
        let id = self.id();
        let [head, safe, finalized] = heads;
        let body = engine::forkchoice_updated_with(s, head, safe, finalized, attributes, id)
            .ok_or_else(|| "the fork has no such call".to_string())?;
        let answer = self.call(&body)?;
        engine::read_forkchoice_answer(&answer).map_err(|error| format!("{error:?}"))
    }

    /// Gets a payload that was ordered.
    pub fn fetch_payload(&mut self, s: &Spec, payload: &PayloadId) -> Result<BuiltPayload, String> {
        let id = self.id();
        let body = engine::get_payload(s, payload, id)
            .ok_or_else(|| "the fork has no such call".to_string())?;
        let answer = self.call(&body)?;
        engine::read_built_payload(s, &answer).map_err(|error| format!("{error:?}"))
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
