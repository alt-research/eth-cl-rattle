// Which programs the two sides are.

use crate::answers::{EngineError, result};
use crate::calls::{call, member};
use json::{Json, hex, to_hex};

/// The longest name or version that is kept, in bytes.
const MOST_TEXT: usize = 128;

/// A program and its version, as `ClientVersionV1` has them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ClientVersion {
    /// Two letters.
    pub code: String,
    pub name: String,
    pub version: String,
    /// The first four bytes of the commit's hash, in hexadecimal.
    pub commit: String,
}

/// The call that says which program this is, and asks which one the other side is.
pub fn get_client_version(own: &ClientVersion, id: u64) -> String {
    let own = Json::Object(vec![
        member("code", Json::Text(own.code.clone())),
        member("name", Json::Text(own.name.clone())),
        member("version", Json::Text(own.version.clone())),
        member("commit", Json::Text(own.commit.clone())),
    ]);
    call(id, "engine_getClientVersionV1".to_string(), vec![own])
}

fn text(value: &Json, name: &'static str) -> Result<String, EngineError> {
    match value.get(name).and_then(|value| value.text()) {
        Some(text) if text.len() <= MOST_TEXT => Ok(text.to_string()),
        _ => Err(EngineError::Answer("a client's version isn't whole")),
    }
}

/// Reads the answer to `engine_getClientVersionV1`. If several clients stand behind one
/// address, the first one counts, as the Beacon API wants it.
pub fn read_client_version(answer: &[u8]) -> Result<ClientVersion, EngineError> {
    let list = result(answer)?;
    let Some(client) = list.items().first() else {
        return Err(EngineError::Answer("there is no client"));
    };
    let code = text(client, "code")?;
    if code.len() != 2 || !code.is_ascii() {
        return Err(EngineError::Answer("a client's code isn't two letters"));
    }
    // Some clients leave out the 0x, and some give the whole hash.
    let commit = match hex(&text(client, "commit")?) {
        Some(bytes) => match bytes.get(..4) {
            Some(start) => to_hex(start),
            None => return Err(EngineError::Answer("a commit is too short")),
        },
        None => return Err(EngineError::Answer("a commit isn't hexadecimal")),
    };
    Ok(ClientVersion {
        code,
        name: text(client, "name")?,
        version: text(client, "version")?,
        commit,
    })
}
