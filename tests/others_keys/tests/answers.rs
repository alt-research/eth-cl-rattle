// What beacon nodes answer to validators in other clients' tests:
//
//     OTHERS=folder cargo test --release -p others_keys --test answers -- --nocapture

use beacon_api::{FromJson, ToJson, to_json};
use json::Json;
use others_keys::*;
use types::builder::BlindedBeaconBlock;
use types::{BeaconBlock, Fork, Spec, Ssz, encode};
use validator_core::answers::*;
use validator_core::selections;

/// Teku's tests say for these what each member is.
#[test]
fn answers_in_teku() {
    let Some(others) = others("Teku's answers of beacon nodes") else {
        return;
    };
    let folder = "teku/validator/remote/src/integration-test/resources";
    let mut tally = Tally::new(folder);
    let bytes = |name: &str| others.bytes(&format!("{folder}/responses/{name}.json"));
    let path = "tech/pegasys/teku/validator/remote/typedef/handlers/getGenesisRequest_200.json";
    let genesis = read_genesis(&others.bytes(&format!("{folder}/{path}")));
    let root = "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2";
    let theirs = Some((1_590_832_934, fixed(root)));
    let ours = genesis.map(|genesis| (genesis.time, genesis.validators_root));
    tally.compare("genesis", ours, theirs);

    let key = "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a";
    let duties = read_block_duties(&bytes("get_proposer_duties_response"));
    let ours = duties.map(|(root, duties)| {
        let duties: Vec<_> = duties
            .iter()
            .map(|duty| (duty.pubkey, duty.validator_index, duty.slot))
            .collect();
        (root, duties)
    });
    let theirs = Some((fixed(root), vec![(fixed(key), 1, 1)]));
    tally.compare("duties to propose", ours, theirs);

    let known = read_validators(&bytes("state_validators_response"));
    let ours = known.map(|known| {
        let entry = |one: &Known| (one.pubkey, one.index, one.status.clone());
        known.iter().map(entry).collect::<Vec<_>>()
    });
    let theirs = Some(vec![(fixed(key), 1, "active_ongoing".to_string())]);
    tally.compare("validators", ours, theirs);

    let syncing = read_syncing(&bytes("syncing_no_el_offline"));
    let ours = syncing.map(|syncing| {
        let is_ready =
            !syncing.is_syncing && !syncing.is_optimistic && !syncing.is_execution_offline;
        (syncing.head_slot, syncing.sync_distance, is_ready)
    });
    tally.compare(
        "syncing without el_offline",
        ours,
        Some((5_593_174, 0, true)),
    );

    for (name, is_sync) in [
        ("beacon_committee_selections", false),
        ("sync_committee_selections", true),
    ] {
        let read = selections::read(&bytes(name), is_sync);
        let ours = read.as_ref().map(|read| {
            let one =
                |one: &selections::Selection| (one.validator_index, one.slot, one.subcommittee);
            read.iter().map(one).collect::<Vec<_>>()
        });
        let theirs = Some(vec![(1, 1, is_sync.then_some(1))]);
        tally.compare(name, ours, theirs);
        let file = json::parse(&bytes(name)).unwrap();
        let again = json::parse(&selections::body(&read.unwrap_or_default())).unwrap();
        let found = difference(&again, at(&file, "data"), "");
        tally.compare(&format!("{name}, asked again"), found, None);
    }

    let s = Spec::minimal(Fork::Electra);
    for (name, fork) in [
        ("createAggregateAttestationResponse", Fork::Phase0),
        ("createAggregateAttestationResponseElectra", Fork::Electra),
    ] {
        let s = s.at(fork);
        let bytes = bytes(&format!("create_aggregate_attestation_responses/{name}"));
        let read = read_aggregate(&s, &bytes);
        if fork < Fork::Electra {
            // No network is in those forks any more, and the reader wants all members.
            let reason = "the validator reads aggregates of Electra and later";
            tally.differs(name, reason, read.is_none());
            continue;
        }
        let file = json::parse(&bytes).unwrap();
        let again = read.map(|read| json::parse(&to_json(&s, &read)).unwrap());
        let found = again.map(|again| difference(&again, at(&file, "data"), ""));
        tally.compare(name, found, Some(None));
    }
    tally.end();
}

/// Reads a block, writes it, and says what isn't the same, also after SSZ.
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

/// The blocks that a node made, of all forks from Phase 0 to Heze.
#[test]
fn blocks_in_teku() {
    let Some(others) = others("Teku's new blocks") else {
        return;
    };
    let folder =
        "teku/validator/remote/src/integration-test/resources/responses/produce_block_responses";
    let mut tally = Tally::new(folder);
    for path in others.files(folder, ".json") {
        let name = path.rsplit('/').next().unwrap();
        let file = others.json(&path);
        let fork = Fork::from_name(text(&file, "version")).unwrap();
        let s = Spec::minimal(fork);
        let data = at(&file, "data");
        let found = if name.starts_with("newBlinded") {
            round_trip::<BlindedBeaconBlock>(&s, data)
        } else {
            round_trip::<BeaconBlock>(&s, data.get("block").unwrap_or(data))
        };
        tally.compare(name, found, None);
    }
    tally.end();
}

/// Errors and settings as Nimbus reads them.
#[test]
fn errors_in_nimbus() {
    let Some(others) = others("Nimbus's errors of beacon nodes") else {
        return;
    };
    let path = "nimbus/tests/test_eth2_rest_serialization.nim";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let good = between(&source, "const GoodTestVectors = [", "\n    ]\n");
    let mut texts = good.split("\"\"\"");
    texts.next();
    while let (Some(body), Some(_)) = (texts.next(), texts.next()) {
        let said = read_error(body.as_bytes());
        tally.check(
            body,
            said.contains("block not found") && !said.contains('{'),
        );
    }
    // Settings with lists, as nodes answer them.
    let test = from(
        &source,
        "getSpec BLOB_SCHEDULE and GAS_LIMIT_SCHEDULE arrays",
    );
    let raw = |name: &str| between(from(test, &format!("const {name} =")), "\"\"\"", "\"\"\"");
    let read = |body: &str| read_spec(body.as_bytes());
    let wrapped = read(raw("wrappedSpec"));
    let ours = wrapped.map(|spec| (spec.slot_duration_ms, spec.gas_limit_schedule));
    tally.compare(
        "wrapped settings",
        ours,
        Ok((12_000, vec![(0, 60_000_000)])),
    );
    let ours = read(&format!(r#"{{"data":{}}}"#, raw("populatedSpec")))
        .map(|spec| (spec.blob_schedule, spec.gas_limit_schedule));
    let theirs = (vec![(269_568, 6)], vec![(500_000, 60_000_000)]);
    tally.compare("settings with lists", ours, Ok(theirs));
    let ours = read(&format!(r#"{{"data":{}}}"#, raw("emptySpec")))
        .map(|spec| (spec.blob_schedule, spec.gas_limit_schedule));
    tally.compare(
        "settings with empty lists",
        ours,
        Ok((Vec::new(), Vec::new())),
    );
    tally.end();
}
