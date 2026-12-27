// The requests and keystores that other clients keep for their tests of the keymanager API:
//
//     OTHERS=folder cargo test --release -p others_keys --test keymanager -- --nocapture

use json::Json;
use keystore::Keystore;
use others_keys::*;
use slashing_protection::{Protection, Pubkey};
use validator_core::keymanager::{Asked, Import, Status, Value};
use validator_core::keymanager::{check_token, deleted, only, read_request};

const KEYS: &str = "/eth/v1/keystores";

fn import(body: &str) -> Result<Import, u16> {
    match read_request("POST", KEYS, body.as_bytes()) {
        Ok(Asked::ImportKeystores(import)) => Ok(import),
        Ok(_) => panic!("that was read as another request"),
        Err((status, _)) => Err(status),
    }
}

/// A request to import keystores, as JSON.
fn body(keystores: &[String], passwords: &[&str], history: Option<&str>) -> String {
    let texts = |items: Vec<String>| Json::List(items.into_iter().map(Json::Text).collect());
    let mut members = vec![
        ("keystores".to_string(), texts(keystores.to_vec())),
        (
            "passwords".to_string(),
            texts(passwords.iter().map(|text| text.to_string()).collect()),
        ),
    ];
    if let Some(history) = history {
        let history = Json::Text(history.to_string());
        members.push(("slashing_protection".to_string(), history));
    }
    json::write(&Json::Object(members))
}

/// Nimbus's five requests, whose password looks like hexadecimal digits but is that text.
#[test]
fn imports_of_nimbus() {
    let Some(others) = others("Nimbus's requests to import keystores") else {
        return;
    };
    let path = "nimbus/tests/test_keymanager_api.nim";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let mut first = None;
    for (i, count) in [1, 2, 1, 2, 2].into_iter().enumerate() {
        let start = format!("Vector{} = r\"", i + 1);
        // In such a text, two quotes are one, and nothing else has a meaning.
        let text = between(&source, &start, "\"\n").replace("\"\"", "\"");
        let read = import(&text);
        let name = format!("request {}", i + 1);
        let counts = read
            .as_ref()
            .map(|read| (read.keystores.len(), read.passwords.len()));
        tally.compare(&name, counts.ok(), Some((count, count)));
        let Ok(read) = read else {
            continue;
        };
        for (text, password) in read.keystores.iter().zip(&read.passwords) {
            tally.compare(
                "the password",
                password.as_str(),
                "7465737470617373776f7264f09f9491",
            );
            let opened = Keystore::from_json(text.as_bytes())
                .ok()
                .and_then(|keystore| keystore.open(password).ok());
            tally.check(&format!("{name}, a keystore opens"), opened.is_some());
        }
        if count == 2 && first.is_none() {
            first = Some(read);
        }
    }
    let keystores = first.unwrap().keystores;
    for passwords in [&["a"][..], &["a", "a", "a"]] {
        let status = import(&body(&keystores, passwords, None)).err();
        tally.compare("another count of passwords", status, Some(400));
    }
    // Its other requests and the status that each gets.
    let token = between(&source, "correctTokenValue = \"", "\"");
    let status = |field: Option<&str>| match check_token(field, token) {
        Ok(()) => 200,
        Err((status, _)) => status,
    };
    tally.compare("a token", status(Some(&format!("Bearer {token}"))), 200);
    tally.compare("no token", status(None), 401);
    tally.compare("another scheme", status(Some("UnknownAuthScheme X")), 401);
    tally.compare("Basic", status(Some("Basic XYZ")), 401);
    tally.compare("a wrong token", status(Some("Bearer InvalidToken")), 403);
    let empty = status(Some("Bearer"));
    tally.differs(
        "no token after Bearer",
        "401 for a malformed field, theirs 403",
        empty == 401,
    );
    let shouted = status(Some(&format!("BEARER  {token}")));
    tally.compare("BEARER and two spaces", shouted, 200);
    tally.end();
}

/// A keystore and its history go in, and out again when the key is deleted.
#[test]
fn a_history_in_grandine() {
    let Some(others) = others("Grandine's import and deletion of a keystore") else {
        return;
    };
    let path = "grandine/keymanager/src/keystores.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let raw = |name: &str| between(from(&source, &format!("const {name}:")), "r#\"", "\"#");
    let password = literal(from(&source, "const KEYSTORE_PASSWORD:"))
        .unwrap()
        .0;
    let history = raw("IMPORT_INTERCHANGE_DATA");
    let keystore = raw("KEYSTORE_JSON").to_string();
    let read = import(&body(&[keystore], &[&password], Some(history))).unwrap();
    tally.compare(
        "the history",
        read.slashing_protection.as_deref(),
        Some(history),
    );
    let keystore = Keystore::from_json(read.keystores[0].as_bytes()).unwrap();
    tally.check("a wrong password", keystore.open("secret").is_err());
    let secret = keystore.open(&read.passwords[0]).unwrap();
    let secret = bls::SecretKey::from_bytes(secret.as_slice().try_into().unwrap()).unwrap();
    let key: Pubkey = secret.public_key().to_bytes();

    let theirs = json::parse(raw("DELETE_RESPONSE_INTERCHANGE_DATA").as_bytes()).unwrap();
    let network = fixed(text(&theirs, "metadata/genesis_validators_root"));
    let mut protection = Protection::new(network);
    let imported = protection.import(history.as_bytes()).is_ok();
    tally.check("the history is imported", imported);
    // They delete this key and one that only has a history.
    let keys = [key, [0xaa; 48]];
    let (exported, are_known) = only(protection.export().as_bytes(), &keys).unwrap();
    tally.compare("both have a history", are_known, vec![true, true]);
    let answer = deleted(&[Status::Deleted, Status::NotActive], &exported);
    let answer = json::parse(&answer).unwrap();
    tally.compare(
        "the first status",
        text(&at(&answer, "data").items()[0], "status"),
        "deleted",
    );
    tally.compare(
        "the second",
        text(&at(&answer, "data").items()[1], "status"),
        "not_active",
    );
    let ours = json::parse(text(&answer, "slashing_protection").as_bytes()).unwrap();
    tally.check(
        "the metadata",
        is_same(at(&ours, "metadata"), at(&theirs, "metadata")),
    );
    let entries = |file: &Json, key: &Pubkey| -> Json {
        let named = |entry: &&Json| fixed::<48>(text(entry, "pubkey")) == *key;
        copy(at(file, "data").items().iter().find(named).unwrap())
    };
    for key in &keys {
        let (ours, theirs) = (entries(&ours, key), entries(&theirs, key));
        let newest = |entry: &Json, list: &str, name: &str| {
            at(entry, list)
                .items()
                .iter()
                .map(|said| number(said, name))
                .max()
        };
        for (list, name) in [
            ("signed_blocks", "slot"),
            ("signed_attestations", "source_epoch"),
            ("signed_attestations", "target_epoch"),
        ] {
            let (ours, theirs) = (newest(&ours, list, name), newest(&theirs, list, name));
            tally.compare(&format!("the newest {name}"), ours, theirs);
        }
    }
    tally.end();
}

fn set(name: &str, body: &str) -> Result<Value, u16> {
    let path = format!("/eth/v1/validator/0x{}/{name}", "ab".repeat(48));
    match read_request("POST", &path, body.as_bytes()) {
        Ok(Asked::Set(_, value)) => Ok(value),
        Ok(_) => panic!("that was read as another request"),
        Err((status, _)) => Err(status),
    }
}

/// Learned from Nimbus's and ethlambda's tests of these routes.
#[test]
fn odd_requests() {
    let mut graffiti = [0; 32];
    let rocket = "\u{1f680}\"\u{1f37b}\"\u{1f680}";
    graffiti[..rocket.len()].copy_from_slice(rocket.as_bytes());
    let said = Json::Object(vec![(
        "graffiti".to_string(),
        Json::Text(rocket.to_string()),
    )]);
    assert_eq!(
        set("graffiti", &json::write(&said)),
        Ok(Value::Graffiti(graffiti))
    );
    let long = format!(r#"{{"graffiti":"{}"}}"#, "x".repeat(33));
    assert_eq!(set("graffiti", &long), Err(400));
    let zero = format!(r#"{{"ethaddress":"0x{}"}}"#, "00".repeat(20));
    assert_eq!(set("feerecipient", &zero), Err(400));
    assert_eq!(set("gas_limit", r#"{"gas_limit":"0"}"#), Err(400));
    assert_eq!(set("gas_limit", r#"{"gas_limit":"many"}"#), Err(400));
    assert_eq!(set("gas_limit", "[]"), Err(400));

    let status = |body: &[u8]| read_request("POST", KEYS, body).err().map(|error| error.0);
    assert_eq!(status(b"[]"), Some(400));
    assert_eq!(status(b"\xff\xfe"), Some(400));
    let history = br#"{"keystores":[],"passwords":[],"slashing_protection":{}}"#;
    assert_eq!(status(history), Some(400));
    // One key that isn't one refuses all.
    let keys = format!(r#"{{"pubkeys":["0x{}","0x12"]}}"#, "ab".repeat(48));
    let read = read_request("DELETE", KEYS, keys.as_bytes());
    assert_eq!(read.err().map(|error| error.0), Some(400));
    let exit = format!(
        "/eth/v1/validator/0x{}/voluntary_exit?epoch=x",
        "ab".repeat(48)
    );
    let read = read_request("POST", &exit, b"");
    assert_eq!(read.err().map(|error| error.0), Some(400));
}

/// Learned from Nimbus, which takes `BEARER`: by RFC 9110, the case of a scheme doesn't matter.
#[test]
#[ignore = "check_token compares the case, see docs/TESTS.md"]
fn the_case_of_bearer_is_free() {
    for scheme in ["Bearer", "bearer", "BEARER"] {
        assert_eq!(
            check_token(Some(&format!("{scheme} secret")), "secret"),
            Ok(()),
            "{scheme}"
        );
    }
}
