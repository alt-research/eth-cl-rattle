// The bids, payloads, blinded blocks and registrations that other clients keep for their
// tests of the builder API:
//
//     OTHERS=folder cargo test --release -p others_keys --test builder -- --nocapture

use beacon_api::{FromJson, ToJson, to_json};
use builder::{Answer, Revealed, auth_data_of, read_bid, read_revealed};
use json::Json;
use others_keys::*;
use types::builder::{ExecutionPayloadAndBlobsBundle, SignedBlindedBeaconBlock};
use types::builder::{SignedBuilderBid, SignedValidatorRegistration};
use types::{ExecutionPayload, Fork, Spec, Ssz, encode};
use validator_core::builders::{Builder, Definitions};

const FORKS: [Fork; 5] = [
    Fork::Bellatrix,
    Fork::Capella,
    Fork::Deneb,
    Fork::Electra,
    Fork::Fulu,
];

fn answer(body: &[u8]) -> Answer {
    Answer {
        status: 200,
        body: body.to_vec(),
    }
}

/// Reads a value from JSON, writes it as JSON again and as SSZ, reads that, and says what
/// isn't the same.
fn round_trip<T: FromJson + ToJson + Ssz>(s: &Spec, value: &Json) -> Option<String> {
    let read = match T::from_json(s, value) {
        Ok(read) => read,
        Err(misread) => return Some(format!("can't be read at {}", misread.0)),
    };
    let again = json::parse(&to_json(s, &read)).unwrap();
    if let Some(place) = difference(&again, value, "") {
        return Some(place);
    }
    let bytes = encode(s, &read);
    match T::read(s, &bytes) {
        Ok(back) if encode(s, &back) == bytes => None,
        _ => Some("isn't the same after SSZ".to_string()),
    }
}

/// The fork after a fork of the builder API, and the first one after the last.
fn another(fork: Fork) -> Fork {
    let place = FORKS.iter().position(|other| *other == fork).unwrap();
    FORKS[(place + 1) % FORKS.len()]
}

/// A bid that another client takes for its fork, and for no other.
fn check_bid(tally: &mut Tally, name: &str, fork: Fork, body: &[u8]) {
    let s = Spec::mainnet(fork);
    let file = json::parse(body).unwrap();
    let read = read_bid(&s, &answer(body));
    tally.compare(&format!("{name}, a bid"), read.as_ref().err(), None);
    let found = round_trip::<SignedBuilderBid>(&s, at(&file, "data"));
    tally.compare(&format!("{name}, the bid again"), found, None);
    if let Ok(Some(bid)) = read {
        let value = config::wide_number(text(&file, "data/message/value")).unwrap();
        tally.compare(&format!("{name}, its value"), bid.message.value, value);
        let hash = fixed(text(&file, "data/message/header/block_hash"));
        tally.compare(
            &format!("{name}, its hash"),
            bid.message.header.block_hash,
            hash,
        );
    }
    let other = Spec::mainnet(another(fork));
    let read = read_bid(&other, &answer(body));
    tally.check(&format!("{name} in the wrong fork"), read.is_err());
}

fn revealed(fork: Fork, body: &[u8]) -> Result<Revealed, String> {
    read_revealed(&Spec::mainnet(fork), &answer(body))
}

fn check_payload(tally: &mut Tally, name: &str, fork: Fork, body: &[u8]) {
    let s = Spec::mainnet(fork);
    let file = json::parse(body).unwrap();
    let data = at(&file, "data");
    let found = if fork >= Fork::Deneb {
        round_trip::<ExecutionPayloadAndBlobsBundle>(&s, data)
    } else {
        round_trip::<ExecutionPayload>(&s, data)
    };
    tally.compare(&format!("{name}, a payload again"), found, None);
    let read = revealed(fork, body);
    tally.compare(&format!("{name}, a payload"), read.as_ref().err(), None);
    if let Ok(read) = read {
        let payload = if fork >= Fork::Deneb {
            at(data, "execution_payload")
        } else {
            data
        };
        let hash = fixed(text(payload, "block_hash"));
        tally.compare(&format!("{name}, the hash"), read.payload.block_hash, hash);
        let blobs = data
            .get("blobs_bundle")
            .map_or(0, |bundle| at(bundle, "blobs").items().len());
        tally.compare(&format!("{name}, its blobs"), read.blobs.len(), blobs);
    }
    let other = revealed(another(fork), body);
    tally.check(&format!("{name} in the wrong fork"), other.is_err());
}

#[test]
fn answers_in_teku() {
    let Some(others) = others("Teku's answers of builders") else {
        return;
    };
    let folder = "teku/ethereum/executionclient/src/integration-test/resources/builder";
    let mut tally = Tally::new(folder);
    for fork in FORKS {
        let name = fork.name();
        let bytes = |file: &str| others.bytes(&format!("{folder}/{name}/{file}.json"));
        check_bid(&mut tally, name, fork, &bytes("signedBuilderBid"));
        check_payload(&mut tally, name, fork, &bytes("unblindedBuilderPayload"));
        let block = json::parse(&bytes("signedBlindedBeaconBlock")).unwrap();
        let s = Spec::mainnet(fork);
        let found = round_trip::<SignedBlindedBeaconBlock>(&s, &block);
        tally.compare(&format!("{name}, a blinded block"), found, None);
    }
    let s = Spec::mainnet(Fork::Bellatrix);
    let path = format!("{folder}/signedValidatorRegistrations.json");
    for registration in others.json(&path).items() {
        let found = round_trip::<SignedValidatorRegistration>(&s, registration);
        tally.compare("a registration", found, None);
    }
    // Its other answers: no bid, and errors with a message.
    let none = Answer {
        status: 204,
        body: Vec::new(),
    };
    tally.check("no bid", matches!(read_bid(&s, &none), Ok(None)));
    for (status, message) in [(400, "unknown validator"), (500, "Internal server error")] {
        let body = format!(r#"{{"code":{status},"message":"{message}"}}"#).into_bytes();
        let error = read_bid(&s, &Answer { status, body }).err();
        tally.check(message, error.is_some_and(|error| error.contains(message)));
    }
    tally.end();
}

#[test]
fn answers_in_prysm() {
    let Some(others) = others("Prysm's answers of builders") else {
        return;
    };
    let path = "prysm/api/client/builder/types_test.go";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let variable = |name: &str| literal(from(&source, &format!("var {name} = "))).unwrap().0;
    for (name, fork) in [
        ("", Fork::Bellatrix),
        ("Capella", Fork::Capella),
        ("Deneb", Fork::Deneb),
        ("Electra", Fork::Electra),
    ] {
        let body = variable(&format!("testExampleHeaderResponse{name}"));
        check_bid(&mut tally, fork.name(), fork, body.as_bytes());
    }
    let deneb = Spec::mainnet(Fork::Deneb);
    for name in ["UnknownVersion", "DenebTooManyBlobs", "DenebNoBundle"] {
        let body = variable(&format!("testExampleHeaderResponse{name}"));
        let read = read_bid(&deneb, &answer(body.as_bytes()));
        tally.check(&format!("{name} is refused"), read.is_err());
    }
    for (name, fork) in [("", Fork::Bellatrix), ("Capella", Fork::Capella)] {
        let body = variable(&format!("testExampleExecutionPayload{name}"));
        check_payload(&mut tally, fork.name(), fork, body.as_bytes());
    }
    // These have places for blobs, all of which are zeros.
    let blob = format!("0x{}", "00".repeat(131_072));
    let with_blobs = |name: &str| {
        let body = variable(&format!("testExampleExecutionPayload{name}"));
        body.replace("%s", &blob)
    };
    let body = with_blobs("Deneb");
    check_payload(&mut tally, "deneb", Fork::Deneb, body.as_bytes());
    for name in ["DenebDifferentCommitmentCount", "DenebDifferentProofCount"] {
        let read = revealed(Fork::Deneb, with_blobs(name).as_bytes()).unwrap();
        let counts = (read.commitments.len(), read.proofs.len(), read.blobs.len());
        tally.differs(
            &format!("{name}: {counts:?}"),
            "the node compares them with the block's before it publishes any",
            true,
        );
    }
    let many = json::write(&Json::List(
        (0..4098).map(|_| Json::Text(String::new())).collect(),
    ));
    let body = variable("testExampleExecutionPayloadDenebTooManyBlobs");
    let body = body.replace("%s", &many);
    let read = revealed(Fork::Deneb, body.as_bytes());
    tally.check(
        "too many blobs",
        json::parse(body.as_bytes()).is_ok() && read.is_err(),
    );
    tally.end();

    let folder = "prysm/api/client/builder/testdata";
    let mut tally = Tally::new(folder);
    for (file, fork) in [("", Fork::Bellatrix), ("-capella", Fork::Capella)] {
        let s = Spec::mainnet(fork);
        let payload = others.json(&format!("{folder}/execution-payload{file}.json"));
        let found = round_trip::<types::ExecutionPayloadHeader>(&s, &payload);
        tally.compare(&format!("{}, a header", fork.name()), found, None);
        let block = others.json(&format!("{folder}/blinded-block{file}.json"));
        // The files have a graffiti of seven bytes, where the API wants 32, one root of a
        // deposit's 33, one byte of the sync committee's bits, and half a signature.
        let read = types::builder::BlindedBeaconBlock::from_json(&s, &block);
        let place = read.err().map(|misread| misread.0);
        let is_so = place.as_deref() == Some(".body.graffiti");
        tally.differs(fork.name(), "its texts are shorter than the API's", is_so);
        let zeros = |bytes: usize| Some(Json::Text(format!("0x{}", "00".repeat(bytes))));
        let block = with(&block, "body/graffiti", zeros(32));
        let block = with(&block, "body/deposits", Some(Json::List(Vec::new())));
        let bits = "body/sync_aggregate/sync_committee_bits";
        let block = with(&block, bits, zeros(64));
        let signature = "body/sync_aggregate/sync_committee_signature";
        let block = with(&block, signature, zeros(96));
        let found = round_trip::<types::builder::BlindedBeaconBlock>(&s, &block);
        tally.compare(&format!("{}, a block", fork.name()), found, None);
    }
    tally.end();
}

#[test]
fn answers_in_grandine() {
    let Some(others) = others("Grandine's answers of builders") else {
        return;
    };
    let path = "grandine/builder_api/src/combined.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    for (i, case) in parts(from(&source, "mod tests {"), "#[test_case(")
        .iter()
        .enumerate()
    {
        let (value, rest) = relaxed(case, &[]).unwrap();
        let fork = between(rest, "Phase::", ";").to_lowercase();
        let fork = Fork::from_name(fork.trim()).unwrap();
        tally.compare("the version", text(&value, "version"), fork.name());
        let body = json::write(&value).into_bytes();
        let name = format!("case {i}, {}", fork.name());
        if at(&value, "data").get("message").is_some() {
            check_bid(&mut tally, &name, fork, &body);
        } else {
            check_payload(&mut tally, &name, fork, &body);
        }
    }
    tally.end();

    let path = "grandine/builder_api/src/gloas/containers.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    for case in parts(from(&source, "#default-auth-data>"), "#[test_case(\"") {
        let (url, rest) = case.split_once('"').unwrap();
        let theirs = literal(rest).unwrap().0;
        let ours = auth_data_of(url).map(|data| String::from_utf8(data).unwrap());
        tally.compare(url, ours, Ok(theirs));
    }
    let wrong = auth_data_of("user:secret@builder.example.com");
    tally.check("an address without http", wrong.is_err());
    tally.end();
}

/// Examples of the builder specs, each as JSON and as SSZ.
#[test]
fn examples_in_ethlambda() {
    let Some(others) = others("ethlambda's examples of the builder specs") else {
        return;
    };
    let folder = "ethlambda/crates/common/types/tests/fixtures/builder_specs";
    let mut tally = Tally::new(folder);
    fn check<T: FromJson + ToJson + Ssz>(
        tally: &mut Tally,
        name: &str,
        s: &Spec,
        value: &Json,
        bytes: &[u8],
    ) {
        tally.compare(&format!("{name}, JSON"), round_trip::<T>(s, value), None);
        let ours = T::from_json(s, value).ok().map(|read| encode(s, &read));
        tally.check(&format!("{name}, SSZ"), ours.as_deref() == Some(bytes));
        let read = T::read(s, bytes).ok().map(|read| to_json(s, &read));
        let read = read.map(|text| json::parse(&text).unwrap());
        let is_same = read.is_some_and(|read| is_same(&read, value));
        tally.check(&format!("{name}, from SSZ to JSON"), is_same);
    }
    let example = |name: &str| {
        let file = others.json(&format!("{folder}/{name}.json"));
        let value = file.get("value").map_or_else(|| copy(&file), copy);
        (value, others.bytes(&format!("{folder}/{name}.ssz")))
    };
    let s = Spec::mainnet(Fork::Fulu);
    let (value, bytes) = example("fulu/signed_builder_bid");
    check::<SignedBuilderBid>(&mut tally, "a bid", &s, at(&value, "data"), &bytes);
    check_bid(
        &mut tally,
        "a bid",
        Fork::Fulu,
        json::write(&value).as_bytes(),
    );
    let (value, bytes) = example("fulu/execution_payload_and_blobs_bundle");
    let data = at(&value, "data");
    check::<ExecutionPayloadAndBlobsBundle>(&mut tally, "a payload", &s, data, &bytes);
    check_payload(
        &mut tally,
        "a payload",
        Fork::Fulu,
        json::write(&value).as_bytes(),
    );
    let (value, bytes) = example("fulu/signed_blinded_beacon_block");
    let data = value.get("data").unwrap_or(&value);
    check::<SignedBlindedBeaconBlock>(&mut tally, "a block", &s, data, &bytes);
    let (value, bytes) = example("bellatrix/signed_validator_registrations");
    let mut all = Vec::new();
    for registration in value.items() {
        let found = round_trip::<SignedValidatorRegistration>(&s, registration);
        tally.compare("a registration", found, None);
        let read = SignedValidatorRegistration::from_json(&s, registration).unwrap();
        all.extend(encode(&s, &read));
    }
    tally.check("the registrations, SSZ", all == bytes && !all.is_empty());
    tally.end();
}

/// The least bid, the boost factor, and the payment that may be promised.
type Numbers = (u64, u64, u64);

/// What a key wants by a `builder_definitions.yml`: its least bid and boost factor, and each of
/// its builders with its own and the payment it may promise.
fn wanted(file: &str) -> Result<(u64, u64, Vec<Numbers>), String> {
    let wanted = Definitions::read(file.as_bytes())?.of(&[0xab; 48], 0, 100);
    let numbers = |builder: &Builder| {
        let least = builder.min_bid.unwrap();
        let boost = builder.builder_boost_factor.unwrap();
        (least, boost, builder.max_execution_payment)
    };
    let builders = wanted.builders.iter().map(numbers).collect();
    Ok((wanted.min_bid, wanted.builder_boost_factor, builders))
}

const GLOBAL: &str = "min_bid: 5
builder_boost_factor: 90
builders:
  - enabled: true
    url: \"https://builder.example\"
    max_execution_payment: 7
  - enabled: false
    url: \"https://disabled.example\"
    max_execution_payment: 9
";

fn with_key(key: &str, lines: &str) -> String {
    format!("{GLOBAL}validator_configs:\n  \"{key}\":\n{lines}")
}

/// Learned from the tests of Lighthouse's `builder_store`, which keeps the same file.
#[test]
fn builders_of_one_key() {
    let key = format!("0x{}", "ab".repeat(48));
    assert_eq!(wanted(GLOBAL), Ok((5, 90, vec![(5, 90, 7)])));
    // An empty list asks no builder, and what is left out is inherited.
    let none = with_key(&key, "    min_bid: 3\n    builders: []\n");
    assert_eq!(wanted(&none), Ok((3, 90, Vec::new())));
    let boosted = with_key(&key, "    builder_boost_factor: 80\n");
    assert_eq!(wanted(&boosted), Ok((5, 80, vec![(5, 80, 7)])));
    // The digits of a key can be large, but no key comes twice.
    let large = format!("0x{}", "AB".repeat(48));
    assert_eq!(
        wanted(&with_key(&large, "    min_bid: 3\n")),
        Ok((3, 90, vec![(3, 90, 7)]))
    );
    let twice = format!(
        "{}  \"{large}\":\n    min_bid: 4\n",
        with_key(&key, "    min_bid: 3\n")
    );
    assert!(wanted(&twice).is_err());
    assert!(wanted(&with_key("not-a-public-key", "    min_bid: 3\n")).is_err());
}

/// The same tests, where Lighthouse reads the file otherwise.
#[test]
#[ignore = "Definitions reads these otherwise, see docs/TESTS.md"]
fn builders_of_one_key_as_in_lighthouse() {
    let key = format!("0x{}", "ab".repeat(48));
    let mut other = Vec::new();
    // What a key wants comes before what the file has for a builder that the key inherits.
    let own = GLOBAL.replace(
        "    max_execution_payment: 7\n",
        "    max_execution_payment: 7\n    min_bid: 15\n    builder_boost_factor: 150\n",
    );
    let lines = "    min_bid: 3\n    builder_boost_factor: 80\n";
    let read = wanted(&format!("{own}validator_configs:\n  \"{key}\":\n{lines}"));
    if read != Ok((3, 80, vec![(3, 80, 7)])) {
        other.push(format!("a key's own limits: {read:?}"));
    }
    // A key's builder without a payment has that of the file's enabled one, else 0.
    let lines = "    builders:\n      - url: \"https://builder.example\"\n      - url: \"https://disabled.example\"\n";
    let read = wanted(&with_key(&key, lines));
    if read != Ok((5, 90, vec![(5, 90, 7), (5, 90, 0)])) {
        other.push(format!("a payment that is left out: {read:?}"));
    }
    // The same builder twice is a mistake.
    let twice = "builders:\n  - url: \"https://b.example\"\n    max_execution_payment: 7\n  - url: \"https://b.example\"\n    max_execution_payment: 8\n";
    if let Ok(read) = wanted(twice) {
        other.push(format!("a builder twice: {read:?}"));
    }
    assert!(other.is_empty(), "{other:#?}");
}
