// The answers of an execution client.

use crate::calls::PayloadId;
use json::{Json, parse};
use types::Root;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Valid,
    Invalid,
    /// It can't tell yet, since it lacks a block before this one.
    Syncing,
    /// It took the payload, but not as part of its chain yet.
    Accepted,
    InvalidBlockHash,
}

/// What an execution client says of a payload.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PayloadStatus {
    pub status: Status,
    /// The last valid payload in the chain of one that isn't valid.
    pub latest_valid_hash: Option<Root>,
    pub error: Option<String>,
}

/// The answer to `engine_forkchoiceUpdated`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ForkchoiceAnswer {
    pub status: PayloadStatus,
    /// The payload that it now builds, if it was asked for one and can.
    pub payload_id: Option<PayloadId>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EngineError {
    /// It answered with an error, with its code and message.
    Call(String, String),
    /// The answer isn't one of the Engine API.
    Answer(&'static str),
}

/// At most 200 bytes of the execution client's words, without line ends, for the log.
pub fn short_line(text: &str) -> String {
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

fn root(value: &Json) -> Result<Option<Root>, EngineError> {
    if value.is_null() {
        return Ok(None);
    }
    let bytes = value
        .bytes()
        .ok_or(EngineError::Answer("a hash isn't hexadecimal"))?;
    match <[u8; 32]>::try_from(bytes.as_slice()) {
        Ok(hash) => Ok(Some(hash)),
        Err(_) => Err(EngineError::Answer("a hash doesn't have 32 bytes")),
    }
}

/// The result of a call, or its error.
pub(crate) fn result(text: &[u8]) -> Result<Json, EngineError> {
    let Ok(answer) = parse(text) else {
        return Err(EngineError::Answer("it isn't JSON"));
    };
    if let Some(error) = answer.get("error")
        && !error.is_null()
    {
        let code = match error.get("code") {
            Some(Json::Number(digits)) => short_line(digits),
            _ => String::new(),
        };
        let message = match error.get("message").and_then(|value| value.text()) {
            Some(message) => short_line(message),
            None => String::new(),
        };
        return Err(EngineError::Call(code, message));
    }
    let Json::Object(members) = answer else {
        return Err(EngineError::Answer("it isn't an object"));
    };
    for (name, value) in members {
        if name == "result" {
            return Ok(value);
        }
    }
    Err(EngineError::Answer("it has no result"))
}

fn payload_status(value: &Json) -> Result<PayloadStatus, EngineError> {
    let status = match value.get("status").and_then(|value| value.text()) {
        Some("VALID") => Status::Valid,
        Some("INVALID") => Status::Invalid,
        Some("SYNCING") => Status::Syncing,
        Some("ACCEPTED") => Status::Accepted,
        Some("INVALID_BLOCK_HASH") => Status::InvalidBlockHash,
        _ => return Err(EngineError::Answer("a payload has no known status")),
    };
    let latest_valid_hash = match value.get("latestValidHash") {
        Some(hash) => root(hash)?,
        None => None,
    };
    let error = value
        .get("validationError")
        .and_then(|value| value.text())
        .map(short_line);
    Ok(PayloadStatus {
        status,
        latest_valid_hash,
        error,
    })
}

/// Reads the answer to `engine_newPayload`.
pub fn read_payload_status(text: &[u8]) -> Result<PayloadStatus, EngineError> {
    payload_status(&result(text)?)
}

/// Reads the answer to `engine_forkchoiceUpdated`.
pub fn read_forkchoice_answer(text: &[u8]) -> Result<ForkchoiceAnswer, EngineError> {
    let result = result(text)?;
    let status = match result.get("payloadStatus") {
        Some(value) => payload_status(value)?,
        None => return Err(EngineError::Answer("it has no payloadStatus")),
    };
    let payload_id = match result.get("payloadId") {
        None | Some(Json::Null) => None,
        Some(value) => match value.bytes() {
            Some(bytes) => match PayloadId::try_from(bytes.as_slice()) {
                Ok(id) => Some(id),
                Err(_) => return Err(EngineError::Answer("a payloadId doesn't have 8 bytes")),
            },
            None => return Err(EngineError::Answer("a payloadId isn't hexadecimal")),
        },
    };
    Ok(ForkchoiceAnswer { status, payload_id })
}

/// Reads the same answer, where no payload was asked for.
pub fn read_forkchoice_status(text: &[u8]) -> Result<PayloadStatus, EngineError> {
    Ok(read_forkchoice_answer(text)?.status)
}
