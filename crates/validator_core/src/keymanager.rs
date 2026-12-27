// The key manager API (github.com/ethereum/keymanager-APIs): what a request asks for, and how
// the answers look. The program does what is asked, with its files and keys.

use crate::exits::epoch_in_query;
use crate::per_key::{fixed, graffiti_of, graffiti_text, number};
use beacon_api::to_json;
use json::{Json, to_hex};
use slashing_protection::Pubkey;
use types::{Address, Root, SignedVoluntaryExit, Spec};

/// What is chosen for each key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Setting {
    FeeRecipient,
    GasLimit,
    Graffiti,
}

/// A value of a `Setting`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Value {
    FeeRecipient(Address),
    GasLimit(u64),
    Graffiti(Root),
}

/// A keystore to import, with its password.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Import {
    pub keystores: Vec<String>,
    pub passwords: Vec<String>,
    /// What the keys have signed (EIP-3076).
    pub slashing_protection: Option<String>,
}

/// What a request asks for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Asked {
    Keystores,
    ImportKeystores(Import),
    DeleteKeystores(Vec<Pubkey>),
    RemoteKeys,
    /// The keys, and the signer of each if it isn't the program's.
    ImportRemoteKeys(Vec<(Pubkey, Option<String>)>),
    DeleteRemoteKeys(Vec<Pubkey>),
    Get(Setting, Pubkey),
    Set(Pubkey, Value),
    Forget(Setting, Pubkey),
    /// An exit to sign and give back, not to publish, from an epoch or from the current one.
    Exit(Pubkey, Option<u64>),
}

/// How it went with one key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Status {
    Imported,
    Duplicate,
    Deleted,
    /// The key isn't here, but what it signed is known.
    NotActive,
    NotFound,
    Error(String),
}

/// A status, and why.
pub type Refusal = (u16, String);

fn bad(text: &str) -> Refusal {
    (400, text.to_string())
}

/// The path without its query.
fn path_of(target: &str) -> &str {
    match target.split_once('?') {
        Some((path, _)) => path,
        None => target,
    }
}

fn pubkey(text: &str) -> Result<Pubkey, Refusal> {
    if !text.starts_with("0x") {
        return Err(bad("a public key is 0x and 96 hexadecimal digits"));
    }
    fixed(text).ok_or_else(|| bad("a public key is 0x and 96 hexadecimal digits"))
}

fn body_of(body: &[u8]) -> Result<Json, Refusal> {
    json::parse(body).map_err(|_| bad("the body isn't JSON"))
}

fn texts(value: Option<&Json>, name: &str) -> Result<Vec<String>, Refusal> {
    let Some(Json::List(items)) = value else {
        return Err(bad(&format!("{name} has to be a list")));
    };
    let mut found = Vec::with_capacity(items.len());
    for item in items {
        match item.text() {
            Some(text) => found.push(text.to_string()),
            None => return Err(bad(&format!("{name} has to be a list of texts"))),
        }
    }
    Ok(found)
}

fn pubkeys(body: &[u8]) -> Result<Vec<Pubkey>, Refusal> {
    let body = body_of(body)?;
    let mut found = Vec::new();
    for text in texts(body.get("pubkeys"), "pubkeys")? {
        found.push(pubkey(&text)?);
    }
    Ok(found)
}

fn import(body: &[u8]) -> Result<Import, Refusal> {
    let body = body_of(body)?;
    let keystores = texts(body.get("keystores"), "keystores")?;
    let passwords = texts(body.get("passwords"), "passwords")?;
    if keystores.len() != passwords.len() {
        return Err(bad("there have to be as many passwords as keystores"));
    }
    let slashing_protection = match body.get("slashing_protection") {
        None | Some(Json::Null) => None,
        Some(Json::Text(text)) => Some(text.clone()),
        Some(_) => return Err(bad("slashing_protection has to be text")),
    };
    Ok(Import {
        keystores,
        passwords,
        slashing_protection,
    })
}

fn remote_keys(body: &[u8]) -> Result<Vec<(Pubkey, Option<String>)>, Refusal> {
    let body = body_of(body)?;
    let Some(Json::List(items)) = body.get("remote_keys") else {
        return Err(bad("remote_keys has to be a list"));
    };
    let mut found = Vec::with_capacity(items.len());
    for item in items {
        let Some(key) = item.get("pubkey").and_then(Json::text) else {
            return Err(bad("a remote key has no pubkey"));
        };
        let url = match item.get("url") {
            None | Some(Json::Null) => None,
            Some(Json::Text(url)) => Some(url.clone()),
            Some(_) => return Err(bad("a url has to be text")),
        };
        found.push((pubkey(key)?, url));
    }
    Ok(found)
}

fn value(setting: Setting, body: &[u8]) -> Result<Value, Refusal> {
    let body = body_of(body)?;
    match setting {
        Setting::FeeRecipient => {
            let text = body.get("ethaddress").and_then(Json::text);
            let address: Address = match text.and_then(fixed) {
                Some(address) if text.is_some_and(|text| text.starts_with("0x")) => address,
                _ => return Err(bad("ethaddress has to be 0x and 40 hexadecimal digits")),
            };
            // The specs refuse the address 0x00…00.
            if address == [0; 20] {
                return Err(bad("the fee recipient can't be 0x00…00"));
            }
            Ok(Value::FeeRecipient(address))
        }
        Setting::GasLimit => match body.get("gas_limit").and_then(number) {
            Some(limit) if limit > 0 => Ok(Value::GasLimit(limit)),
            _ => Err(bad("gas_limit has to be a number above zero")),
        },
        Setting::Graffiti => match body
            .get("graffiti")
            .and_then(Json::text)
            .and_then(graffiti_of)
        {
            Some(graffiti) => Ok(Value::Graffiti(graffiti)),
            None => Err(bad("graffiti has to be text of up to 32 bytes")),
        },
    }
}

/// Reads what a request asks for.
pub fn read_request(method: &str, target: &str, body: &[u8]) -> Result<Asked, Refusal> {
    let path = path_of(target);
    match (method, path) {
        ("GET", "/eth/v1/keystores") => return Ok(Asked::Keystores),
        ("POST", "/eth/v1/keystores") => return Ok(Asked::ImportKeystores(import(body)?)),
        ("DELETE", "/eth/v1/keystores") => return Ok(Asked::DeleteKeystores(pubkeys(body)?)),
        ("GET", "/eth/v1/remotekeys") => return Ok(Asked::RemoteKeys),
        ("POST", "/eth/v1/remotekeys") => return Ok(Asked::ImportRemoteKeys(remote_keys(body)?)),
        ("DELETE", "/eth/v1/remotekeys") => return Ok(Asked::DeleteRemoteKeys(pubkeys(body)?)),
        _ => {}
    }
    let Some(rest) = path.strip_prefix("/eth/v1/validator/") else {
        return Err((404, "there is no such route".to_string()));
    };
    let Some((key, name)) = rest.split_once('/') else {
        return Err((404, "there is no such route".to_string()));
    };
    if name == "voluntary_exit" {
        if method != "POST" {
            return Err((405, "the route has no such method".to_string()));
        }
        let epoch = epoch_in_query(target).map_err(|reason| bad(&reason))?;
        return Ok(Asked::Exit(pubkey(key)?, epoch));
    }
    let setting = match name {
        "feerecipient" => Setting::FeeRecipient,
        "gas_limit" => Setting::GasLimit,
        "graffiti" => Setting::Graffiti,
        _ => return Err((404, "there is no such route".to_string())),
    };
    let key = pubkey(key)?;
    match method {
        "GET" => Ok(Asked::Get(setting, key)),
        "POST" => Ok(Asked::Set(key, value(setting, body)?)),
        "DELETE" => Ok(Asked::Forget(setting, key)),
        _ => Err((405, "the route has no such method".to_string())),
    }
}

/// Whether a request has the token, in the field `Authorization: Bearer TOKEN`. A missing or
/// malformed field gives 401 and a wrong token 403, as the specs say. The token is compared in
/// time that doesn't depend on where it differs.
pub fn check_token(field: Option<&str>, token: &str) -> Result<(), Refusal> {
    let Some(field) = field else {
        return Err((401, "the token is missing".to_string()));
    };
    // The case of a scheme doesn't matter (RFC 9110, 11.1).
    let given = match field.trim().split_once(' ') {
        Some((scheme, given)) if scheme.eq_ignore_ascii_case("Bearer") => given,
        _ => return Err((401, "the token has to come as Bearer".to_string())),
    };
    let (given, token) = (given.trim().as_bytes(), token.as_bytes());
    let mut differs = given.len() != token.len();
    let mut sum = 0u8;
    for i in 0..token.len() {
        let theirs = given.get(i).copied().unwrap_or(0);
        let ours = token.get(i).copied().unwrap_or(0);
        sum |= theirs ^ ours;
    }
    differs |= sum != 0;
    if differs {
        return Err((403, "the token is wrong".to_string()));
    }
    Ok(())
}

fn text(value: &str) -> Json {
    Json::Text(value.to_string())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    let mut out = Vec::with_capacity(members.len());
    for (name, value) in members {
        out.push((name.to_string(), value));
    }
    Json::Object(out)
}

fn data(value: Json) -> Vec<u8> {
    json::write(&object(vec![("data", value)])).into_bytes()
}

/// The answer to an error.
pub fn error(message: &str) -> Vec<u8> {
    json::write(&object(vec![("message", text(message))])).into_bytes()
}

/// The local keys: each with its derivation path and whether it can't be removed.
pub fn keystores(keys: &[(Pubkey, String, bool)]) -> Vec<u8> {
    let mut items = Vec::with_capacity(keys.len());
    for (pubkey, path, is_fixed) in keys {
        items.push(object(vec![
            ("validating_pubkey", text(&to_hex(pubkey))),
            ("derivation_path", text(path)),
            ("readonly", Json::Bool(*is_fixed)),
        ]));
    }
    data(Json::List(items))
}

/// The remote keys: each with its signer and whether it can't be removed.
pub fn remote_keys_list(keys: &[(Pubkey, String, bool)]) -> Vec<u8> {
    let mut items = Vec::with_capacity(keys.len());
    for (pubkey, url, is_fixed) in keys {
        items.push(object(vec![
            ("pubkey", text(&to_hex(pubkey))),
            ("url", text(url)),
            ("readonly", Json::Bool(*is_fixed)),
        ]));
    }
    data(Json::List(items))
}

fn status_list(statuses: &[Status]) -> Json {
    let mut items = Vec::with_capacity(statuses.len());
    for status in statuses {
        let (name, message) = match status {
            Status::Imported => ("imported", None),
            Status::Duplicate => ("duplicate", None),
            Status::Deleted => ("deleted", None),
            Status::NotActive => ("not_active", None),
            Status::NotFound => ("not_found", None),
            Status::Error(message) => ("error", Some(message)),
        };
        let mut members = vec![("status", text(name))];
        if let Some(message) = message {
            members.push(("message", text(message)));
        }
        items.push(object(members));
    }
    Json::List(items)
}

/// How it went with each key.
pub fn statuses(statuses: &[Status]) -> Vec<u8> {
    data(status_list(statuses))
}

/// How it went with each key that was to be deleted, and what those keys have signed.
pub fn deleted(statuses: &[Status], slashing_protection: &str) -> Vec<u8> {
    json::write(&object(vec![
        ("data", status_list(statuses)),
        ("slashing_protection", text(slashing_protection)),
    ]))
    .into_bytes()
}

/// The answer about a setting of a key.
pub fn setting(pubkey: &Pubkey, value: &Value) -> Vec<u8> {
    let key = ("pubkey", text(&to_hex(pubkey)));
    data(match value {
        Value::FeeRecipient(address) => object(vec![key, ("ethaddress", text(&to_hex(address)))]),
        Value::GasLimit(limit) => object(vec![key, ("gas_limit", text(&limit.to_string()))]),
        Value::Graffiti(graffiti) => {
            object(vec![key, ("graffiti", text(&graffiti_text(graffiti)))])
        }
    })
}

/// The answer with a signed exit, as the Beacon API writes one.
pub fn signed_exit(s: &Spec, signed: &SignedVoluntaryExit) -> Vec<u8> {
    let mut out = b"{\"data\":".to_vec();
    out.extend_from_slice(&to_json(s, signed));
    out.push(b'}');
    out
}

/// What a file of EIP-3076 says about some keys only, and which of them it knows.
pub fn only(text: &[u8], pubkeys: &[Pubkey]) -> Option<(String, Vec<bool>)> {
    let Json::Object(members) = json::parse(text).ok()? else {
        return None;
    };
    let mut known = vec![false; pubkeys.len()];
    let mut out = Vec::with_capacity(members.len());
    for (name, value) in members {
        if name != "data" {
            out.push((name, value));
            continue;
        }
        let Json::List(items) = value else {
            return None;
        };
        let mut kept = Vec::new();
        for item in items {
            let key: Pubkey = fixed(item.get("pubkey")?.text()?)?;
            let mut is_asked = false;
            for (asked, is_known) in pubkeys.iter().zip(known.iter_mut()) {
                if *asked == key {
                    *is_known = true;
                    is_asked = true;
                }
            }
            if is_asked {
                kept.push(item);
            }
        }
        out.push((name, Json::List(kept)));
    }
    Some((json::write(&Json::Object(out)), known))
}

/// The remote keys that the key manager has added, as their file has them.
pub fn remote_file(keys: &[(Pubkey, String)]) -> String {
    let mut items = Vec::with_capacity(keys.len());
    for (pubkey, url) in keys {
        items.push(object(vec![
            ("pubkey", text(&to_hex(pubkey))),
            ("url", text(url)),
        ]));
    }
    json::write(&Json::List(items))
}

pub fn read_remote_file(text: &[u8]) -> Option<Vec<(Pubkey, String)>> {
    let Json::List(items) = json::parse(text).ok()? else {
        return None;
    };
    let mut found = Vec::with_capacity(items.len());
    for item in &items {
        let key: Pubkey = fixed(item.get("pubkey")?.text()?)?;
        found.push((key, item.get("url")?.text()?.to_string()));
    }
    Some(found)
}
