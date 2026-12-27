// What other clients ask a remote signer in their tests, against what we ask for the same
// messages, and the signing roots that the examples have:
//
//     OTHERS=folder cargo test --release -p others_keys --test signer -- --nocapture

use beacon_api::FromJson;
use json::Json;
use others_keys::*;
use transition::constants::DOMAIN_BEACON_PROPOSER;
use transition::signing::{domain, signing_root};
use types::{BeaconBlock, BeaconBlockHeader, Fork, Root, Spec, Ssz, VoluntaryExit};
use validator_core::exits::leaving;
use validator_core::remote::{read_public_keys, read_signature, request};
use validator_core::signing::{Chain, Harmless, Message};

/// A network that has been in one fork since its genesis, with one version for it.
fn chain(preset: Spec, fork: Fork, version: [u8; 4], genesis_validators_root: Root) -> Chain {
    let mut spec = preset.at(fork);
    for index in 0..spec.epochs.len() {
        spec.versions[index] = version;
        spec.epochs[index] = if index <= fork.index() { 0 } else { u64::MAX };
    }
    Chain {
        spec,
        genesis_validators_root,
    }
}

fn read<T: FromJson>(s: &Spec, value: &Json) -> T {
    match T::from_json(s, value) {
        Ok(read) => read,
        Err(misread) => panic!("the message can't be read at {}", misread.0),
    }
}

fn both(harmless: Harmless) -> (Message, Root) {
    (harmless.message().clone(), *harmless.signing_root())
}

/// The message in another client's request, and the root that we would sign for it.
fn message(chain: &Chain, asked: &Json) -> Option<(Message, Root)> {
    let s = &chain.spec;
    // The newer types come with a version, and then the message is under `data`.
    let inner = |name: &str| -> Json {
        let value = at(asked, name);
        copy(match value.get("version") {
            Some(_) => at(value, "data"),
            None => value,
        })
    };
    let block = |header: BeaconBlockHeader| {
        let version = s.version_of(s.fork);
        let domain = domain(
            s,
            DOMAIN_BEACON_PROPOSER,
            version,
            chain.genesis_validators_root,
        );
        let root = signing_root(s, &header, &domain);
        (Message::Block(header), root)
    };
    let pubkey = [0; 48];
    Some(match text(asked, "type") {
        "BLOCK" | "BLOCK_V2" => {
            let holder = asked.get("beacon_block").unwrap_or(asked);
            match holder.get("block_header") {
                Some(header) => block(read(s, header)),
                None => {
                    let whole: BeaconBlock = read(s, at(holder, "block"));
                    let promise = chain.block(&pubkey, &whole);
                    (Message::block(s, &whole), promise.signing_root)
                }
            }
        }
        "ATTESTATION" => {
            let data = read(s, &inner("attestation"));
            let root = chain.vote(&pubkey, &data).signing_root;
            (Message::Vote(data), root)
        }
        "RANDAO_REVEAL" => {
            let epoch = number(asked, "randao_reveal/epoch");
            both(chain.randao(epoch * s.slots_per_epoch))
        }
        "AGGREGATION_SLOT" => both(chain.selection(number(asked, "aggregation_slot/slot"))),
        "AGGREGATE_AND_PROOF" | "AGGREGATE_AND_PROOF_V2" => {
            both(chain.aggregate(&read(s, &inner("aggregate_and_proof"))))
        }
        "SYNC_COMMITTEE_MESSAGE" => {
            let said = inner("sync_committee_message");
            let root = fixed(text(&said, "beacon_block_root"));
            both(chain.sync_message(number(&said, "slot"), &root))
        }
        "SYNC_COMMITTEE_SELECTION_PROOF" => {
            let said = asked.get("sync_aggregator_selection_data")?;
            let index = number(said, "subcommittee_index");
            both(chain.sync_selection(number(said, "slot"), index))
        }
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => {
            let said = asked.get("contribution_and_proof")?;
            both(chain.contribution(&read(s, said)))
        }
        "VALIDATOR_REGISTRATION" => {
            both(chain.registration(&read(s, at(asked, "validator_registration"))))
        }
        "VOLUNTARY_EXIT" => {
            let exit: VoluntaryExit = read(s, at(asked, "voluntary_exit"));
            let leaving = leaving(chain, &exit, exit.epoch);
            (leaving.message().clone(), *leaving.signing_root())
        }
        "EXECUTION_PAYLOAD_ENVELOPE" => {
            both(chain.payload(&read(s, &inner("execution_payload_envelope"))))
        }
        "PAYLOAD_ATTESTATION_MESSAGE" => {
            both(chain.payload_vote(&read(s, &inner("payload_attestation_message"))))
        }
        "PROPOSER_PREFERENCES" => both(chain.preferences(&read(s, &inner("proposer_preferences")))),
        "BUILDER_REQUEST_AUTH" => {
            both(chain.request_auth(&read(s, &inner("builder_request_auth"))))
        }
        _ => return None,
    })
}

/// Our request for the same message. The epoch in which the fork began is the example's, since
/// the examples have their forks begin after the messages.
fn ours(chain: &Chain, message: &Message, root: &Root, asked: &Json) -> Json {
    let ours = json::parse(&request(chain, message, root)).unwrap();
    match asked.get("fork_info") {
        Some(_) => {
            let epoch = copy(at(asked, "fork_info/fork/epoch"));
            with(&ours, "fork_info/fork/epoch", Some(epoch))
        }
        None => ours,
    }
}

fn fork_in(asked: &Json, otherwise: Fork) -> Fork {
    let Json::Object(members) = asked else {
        panic!("the request is no object");
    };
    for (_, value) in members {
        if let Some(Json::Text(version)) = value.get("version") {
            return Fork::from_name(&version.to_ascii_lowercase()).unwrap();
        }
    }
    otherwise
}

/// The examples of the Remote Signing API's own specs, which Nimbus keeps. Their signing roots
/// are those of the messages.
#[test]
fn examples_in_nimbus() {
    let Some(others) = others("Nimbus's examples of the Remote Signing API") else {
        return;
    };
    let path = "nimbus/tests/test_files/web3signer.examples.json";
    let mut tally = Tally::new(path);
    let Json::Object(examples) = others.json(path) else {
        panic!("the examples are no object");
    };
    for (name, example) in &examples {
        let asked = at(example, "value");
        let is_old = name.contains("DEPRECATED");
        let fork = fork_in(asked, if is_old { Fork::Deneb } else { Fork::Fulu });
        let (version, genesis) = match asked.get("fork_info") {
            Some(info) => {
                let version = fixed(text(info, "fork/current_version"));
                (version, fixed(text(info, "genesis_validators_root")))
            }
            None => ([0, 0, 0, 1], [0; 32]),
        };
        let chain = chain(Spec::mainnet(fork), fork, version, genesis);
        let Some((message, root)) = message(&chain, asked) else {
            tally.differs(name, "deposits aren't signed by a remote signer here", true);
            continue;
        };
        let is_so = json::to_hex(&root) == text(asked, "signingRoot");
        if [
            "AGGREGATE_AND_PROOF_V2 (ELECTRA)",
            "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",
        ]
        .contains(&name.as_str())
        {
            // Nimbus only reads and writes the examples. No domain and no preset gives these
            // two roots, while the containers' roots pass the consensus specs' own tests.
            let reason = "the example has a root that isn't this message's";
            tally.differs(&format!("{name}, the root"), reason, !is_so);
        } else {
            tally.check(&format!("{name}, the root"), is_so);
        }
        let ours = ours(&chain, &message, &root, asked);
        if is_old {
            let is_new = text(&ours, "type") == "AGGREGATE_AND_PROOF_V2";
            tally.differs(name, "we ask in the newer way, for all forks", is_new);
            continue;
        }
        let theirs = with(asked, "signingRoot", Some(Json::Text(json::to_hex(&root))));
        tally.compare(name, difference(&ours, &theirs, ""), None);
    }
    tally.end();
}

/// Teku's requests. Only its blocks come with their own signing roots, in the fork before,
/// since their slots are before the fork's epoch.
#[test]
fn requests_of_teku() {
    let Some(others) = others("Teku's requests to signers") else {
        return;
    };
    let folder =
        "teku/validator/client/src/test/resources/tech/pegasys/teku/validator/client/signer";
    let mut tally = Tally::new(folder);
    for path in others.files(folder, "ExternalSignerMessage.json") {
        let name = path
            .rsplit('/')
            .next()
            .unwrap()
            .trim_end_matches("ExternalSignerMessage.json");
        let asked = others.json(&path);
        let fork = if name.starts_with("phase0") {
            Fork::Phase0
        } else if name.starts_with("bellatrix") {
            Fork::Bellatrix
        } else {
            Fork::Altair
        };
        let (version, genesis) = match asked.get("fork_info") {
            Some(info) => {
                let version = fixed(text(info, "fork/previous_version"));
                (version, fixed(text(info, "genesis_validators_root")))
            }
            None => ([0, 0, 0, 1], [0; 32]),
        };
        let chain = chain(Spec::minimal(fork), fork, version, genesis);
        let Some((message, root)) = message(&chain, &asked) else {
            tally.differs(name, "the file lacks the message itself", true);
            continue;
        };
        let is_block = text(&asked, "type").starts_with("BLOCK");
        if is_block {
            tally.compare(
                &format!("{name}, the root"),
                json::to_hex(&root).as_str(),
                text(&asked, "signingRoot"),
            );
        }
        let theirs = with(&asked, "signingRoot", Some(Json::Text(json::to_hex(&root))));
        let mut ours = ours(&chain, &message, &root, &asked);
        if ours.get("fork_info").is_some() {
            let after = copy(at(&asked, "fork_info/fork/current_version"));
            ours = with(&ours, "fork_info/fork/current_version", Some(after));
        }
        if fork < Fork::Bellatrix && is_block {
            let is_header = at(&ours, "beacon_block").get("block_header").is_some();
            tally.differs(
                name,
                "of blocks before Bellatrix we send the header, too",
                is_header,
            );
        } else if text(&asked, "type") == "AGGREGATE_AND_PROOF" {
            let bare = at(&ours, "aggregate_and_proof/data");
            let found = difference(bare, at(&theirs, "aggregate_and_proof"), "");
            tally.compare(&format!("{name}, the message"), found, None);
            let is_new = text(&ours, "type") == "AGGREGATE_AND_PROOF_V2";
            tally.differs(name, "we ask in the newer way, for all forks", is_new);
        } else {
            tally.compare(name, difference(&ours, &theirs, ""), None);
        }
    }
    tally.end();
}

/// Grandine's requests. Its tests have no fork info and an empty signing root, so those are
/// left out.
#[test]
fn requests_of_grandine() {
    let Some(others) = others("Grandine's requests to signers") else {
        return;
    };
    let path = "grandine/signer/src/web3signer/types.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let s = Spec::minimal(Fork::Gloas);
    let gloas = chain(s, Fork::Gloas, [7, 0, 0, 1], [9; 32]);
    let check = |tally: &mut Tally, chain: &Chain, asked: &Json| {
        let name = text(asked, "type");
        let (message, root) = message(chain, asked).unwrap();
        let ours = json::parse(&request(chain, &message, &root)).unwrap();
        let info = ours.get("fork_info").map(copy);
        let theirs = with(asked, "signingRoot", Some(Json::Text(json::to_hex(&root))));
        let theirs = with(&theirs, "fork_info", info);
        tally.compare(name, difference(&ours, &theirs, ""), None);
    };
    for case in parts(from(&source, "mod tests {"), "json!(") {
        let asked = relaxed(case, &[]).unwrap().0;
        check(&mut tally, &gloas, &asked);
    }
    // Its envelope is zeros but for the builder.
    let mut envelope = types::ExecutionPayloadEnvelope::zero(&gloas.spec);
    envelope.builder_index = 7;
    let text_of = beacon_api::to_json(&gloas.spec, &envelope);
    let asked = format!(
        r#"{{"type":"EXECUTION_PAYLOAD_ENVELOPE","signingRoot":"0x00","execution_payload_envelope":{{"version":"GLOAS","data":{}}}}}"#,
        String::from_utf8(text_of).unwrap()
    );
    check(&mut tally, &gloas, &json::parse(asked.as_bytes()).unwrap());
    tally.end();

    // Blocks of zeros: Bellatrix's header has the root of its body.
    let path = "grandine/signer/src/types.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let test = from(&source, "fn test_bellatrix_block_serialization");
    let theirs = relaxed(from(test, "json!("), &[]).unwrap().0;
    let s = Spec::minimal(Fork::Bellatrix);
    let bellatrix = chain(s, Fork::Bellatrix, [2, 0, 0, 1], [9; 32]);
    let block = BeaconBlock::zero(&bellatrix.spec);
    let message = Message::block(&bellatrix.spec, &block);
    let ours = json::parse(&request(&bellatrix, &message, &[0; 32])).unwrap();
    let found = difference(at(&ours, "beacon_block"), at(&theirs, "beacon_block"), "");
    tally.compare("a Bellatrix block", found, None);
    tally.end();
}

/// What signers answer in the tests of Grandine and Teku.
#[test]
fn answers_of_signers() {
    let Some(others) = others("the answers of signers") else {
        return;
    };
    let path = "grandine/signer/src/web3signer/api.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let sample = |name: &str| {
        let part = from(&source, &format!("const {name}:"));
        format!("0x{}", literal(part).unwrap().0)
    };
    let keys = [sample("SAMPLE_PUBKEY"), sample("SAMPLE_PUBKEY_2")];
    let list = format!(r#"["{}","{}"]"#, keys[0], keys[1]);
    let theirs = vec![fixed(&keys[0]), fixed(&keys[1])];
    tally.compare(
        "a list of keys",
        read_public_keys(list.as_bytes()),
        Some(theirs),
    );
    let signature = sample("SAMPLE_SIGNATURE");
    let answer = format!(r#"{{"signature":"{signature}"}}"#);
    let theirs = Some(fixed(&signature));
    tally.compare("a signature", read_signature(answer.as_bytes()), theirs);
    tally.end();

    let path = "teku/validator/client/src/integration-test/java/tech/pegasys/teku/validator/client/signer/ExternalSignerIntegrationTest.java";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let wrong = between(&source, "withBody(\"", "\"");
    tally.compare(wrong, read_signature(wrong.as_bytes()), None);
    // It sends the signature as text alone.
    tally.compare("only text", read_signature(signature.as_bytes()), theirs);
    tally.end();
}
