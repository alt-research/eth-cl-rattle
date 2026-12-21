// Calls to an execution client through the Engine API.

use engine::{Address, PayloadStatus, Reading, Status, post, read_response};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use types::{NewPayloadRequest, Root, Spec};

/// How many seconds a call may take. Executing a full block takes far less.
const WAIT_SECONDS: u64 = 30;

pub struct Engine {
    address: Address,
    secret: [u8; 32],
    /// The connection, which stays open between calls.
    stream: Option<TcpStream>,
    next_id: u64,
}

impl Engine {
    /// Reads the secret, as 64 hexadecimal digits, and asks the client which
    /// methods it has, which also checks the secret.
    pub fn connect(url: &str, secret_path: &str) -> Result<Engine, String> {
        let address = Address::parse(url).ok_or_else(|| format!("{url} isn't http://HOST:PORT"))?;
        let text = crate::files::read(secret_path)?;
        let digits = String::from_utf8(text).map_err(|_| format!("{secret_path} isn't text"))?;
        let bytes = json::hex(digits.trim()).unwrap_or_default();
        let secret = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("{secret_path} doesn't have 32 bytes in hexadecimal"))?;
        let mut engine = Engine {
            address,
            secret,
            stream: None,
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

    /// Sends a call and gives the body of the answer. A connection that the
    /// client closed in the meantime is opened again, once.
    fn call(&mut self, body: &str) -> Result<Vec<u8>, String> {
        let now = crate::clock::seconds();
        let request = post(&self.address, &engine::token(&self.secret, now), body);
        let mut last_error = String::new();
        for _ in 0..2 {
            let mut stream = match self.stream.take() {
                Some(stream) => stream,
                None => self.open()?,
            };
            match exchange(&mut stream, &request) {
                Ok((status, answer)) => {
                    self.stream = Some(stream);
                    if status != 200 {
                        let answer = String::from_utf8_lossy(&answer).into_owned();
                        let host = &self.address.host;
                        return Err(format!("{host} answered {status}: {answer}"));
                    }
                    return Ok(answer);
                }
                Err(error) => last_error = error,
            }
        }
        Err(format!("{}: {last_error}", self.address.host))
    }

    fn open(&self) -> Result<TcpStream, String> {
        let host = self.address.host.as_str();
        let stream = TcpStream::connect(host).map_err(|error| format!("{host}: {error}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(WAIT_SECONDS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(WAIT_SECONDS)));
        Ok(stream)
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

    /// Makes a payload the head.
    pub fn forkchoice(&mut self, s: &Spec, head: &Root) -> Result<PayloadStatus, String> {
        let id = self.id();
        let body = engine::forkchoice_updated(s, head, &[0; 32], &[0; 32], id);
        let answer = self.call(&body)?;
        engine::read_forkchoice_status(&answer).map_err(|error| format!("{error:?}"))
    }
}

/// Writes a request and reads its answer.
fn exchange(stream: &mut TcpStream, request: &[u8]) -> Result<(u16, Vec<u8>), String> {
    stream
        .write_all(request)
        .map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let count = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if count == 0 {
            return Err("the connection was closed".to_string());
        }
        bytes.extend_from_slice(buffer.get(..count).unwrap_or(&[]));
        match read_response(&bytes) {
            Reading::More => {}
            Reading::Done { status, body, .. } => return Ok((status, body)),
            Reading::Bad(reason) => return Err(format!("its answer is bad: {reason}")),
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
