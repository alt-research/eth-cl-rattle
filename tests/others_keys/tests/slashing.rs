// What other clients let a validator sign after what it has signed, and the files in which
// clients hand that over (EIP-3076):
//
//     OTHERS=folder cargo test --release -p others_keys --test slashing -- --nocapture
//
// The other clients keep all that a validator has signed. This one keeps only the newest slot
// and epochs, so it refuses some old messages that they would still sign. It must never sign
// what they refuse.

use hashes::sha256;
use json::{Json, to_hex};
use others_keys::*;
use slashing_protection::{BadFile, Danger, Protection, Pubkey, Root};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Said {
    Block(u64),
    Vote(u64, u64),
}

/// What a validator has signed last, as far as another client knows.
#[derive(Clone, Copy, Default)]
struct Last {
    slot: Option<u64>,
    source: Option<u64>,
    target: Option<u64>,
}

/// The same messages for another client and for this one.
struct Both {
    protection: Protection,
    last: BTreeMap<Pubkey, Last>,
}

const NETWORK: Root = [0; 32];

fn root(name: &str) -> Root {
    sha256(name.as_bytes())
}

fn key(number: u64) -> Pubkey {
    let mut key = [0; 48];
    key[..8].copy_from_slice(&number.to_be_bytes());
    key
}

fn sign(protection: &mut Protection, key: &Pubkey, said: Said, root: &Root) -> Result<(), Danger> {
    match said {
        Said::Block(slot) => protection.sign_block(key, slot, root),
        Said::Vote(source, target) => protection.sign_attestation(key, source, target, root),
    }
}

impl Both {
    fn new() -> Both {
        Both {
            protection: Protection::new(NETWORK),
            last: BTreeMap::new(),
        }
    }

    /// Notes what another client has signed or imported.
    fn note(&mut self, key: &Pubkey, said: Said) {
        let last = self.last.entry(*key).or_default();
        match said {
            Said::Block(slot) => last.slot = last.slot.max(Some(slot)),
            Said::Vote(source, target) => {
                last.source = last.source.max(Some(source));
                last.target = last.target.max(Some(target));
            }
        }
    }

    /// Whether a message comes after all that was signed before.
    fn is_newer(&self, key: &Pubkey, said: Said) -> bool {
        let last = self.last.get(key).copied().unwrap_or_default();
        match said {
            Said::Block(slot) => Some(slot) > last.slot,
            Said::Vote(source, target) => {
                source <= target && Some(target) > last.target && Some(source) >= last.source
            }
        }
    }

    /// A message for which the other client's answer is known. If it is only asked about, it
    /// doesn't become part of the history.
    fn say(
        &mut self,
        tally: &mut Tally,
        name: &str,
        key: &Pubkey,
        said: Said,
        root: &Root,
        (is_fine, is_question): (bool, bool),
    ) {
        let is_newer = self.is_newer(key, said);
        let ours = if is_question {
            let mut copy = Protection::new(NETWORK);
            copy.import(self.protection.export().as_bytes()).unwrap();
            sign(&mut copy, key, said, root)
        } else {
            sign(&mut self.protection, key, said, root)
        };
        let name = format!("{name}, {said:?}");
        if is_fine && !is_newer && ours.is_err() {
            tally.differs(&name, "it isn't newer than all before it", true);
        } else {
            tally.compare(&name, ours.is_ok(), is_fine);
        }
        if is_fine && !is_question {
            self.note(key, said);
        }
    }

    /// Hands over what was signed elsewhere.
    fn import(&mut self, key: &Pubkey, said: &[(Said, Option<Root>)]) -> Result<(), BadFile> {
        let mut blocks = Vec::new();
        let mut votes = Vec::new();
        for (said, root) in said {
            let root = match root {
                Some(root) => format!(r#","signing_root":"{}""#, to_hex(root)),
                None => String::new(),
            };
            match said {
                Said::Block(slot) => blocks.push(format!(r#"{{"slot":"{slot}"{root}}}"#)),
                Said::Vote(source, target) => votes.push(format!(
                    r#"{{"source_epoch":"{source}","target_epoch":"{target}"{root}}}"#
                )),
            }
        }
        let file = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{}"}},
            "data":[{{"pubkey":"{}","signed_blocks":[{}],"signed_attestations":[{}]}}]}}"#,
            to_hex(&NETWORK),
            to_hex(key),
            blocks.join(","),
            votes.join(",")
        );
        self.protection.import(file.as_bytes())?;
        for (said, _) in said {
            self.note(key, *said);
        }
        Ok(())
    }
}

/// A number in a source, such as `10_000` or `slot = Slot 10`.
fn counted(text: &str) -> Option<u64> {
    let digits = text.trim().rsplit(' ').next()?.replace('_', "");
    digits.parse().ok()
}

/// What a test of Lighthouse says will be signed, and the root of it.
fn message(text: &str, count: &mut usize) -> Option<(Said, String)> {
    if let Some(at) = text.find("attestation_data_builder(") {
        let (numbers, _) = arguments(&text[at + "attestation_data_builder(".len()..]);
        let said = Said::Vote(counted(numbers[0])?, counted(numbers[1])?);
        return Some((said, format!("{said:?}")));
    }
    let at = text.find("block(")?;
    let (numbers, _) = arguments(&text[at + "block(".len()..]);
    // Each block of these tests has random roots in it.
    *count += 1;
    Some((Said::Block(counted(numbers[0])?), format!("block {count}")))
}

#[test]
fn sequences_of_lighthouse() {
    let Some(others) = others("Lighthouse's sequences") else {
        return;
    };
    for file in ["attestation_tests", "block_tests"] {
        let path = format!("lighthouse/validator_client/slashing_protection/src/{file}.rs");
        let mut tally = Tally::new(&path);
        let source = others.text(&path);
        let mut count = 0;
        for test in parts(&source, "#[test]\nfn ") {
            let name = &test[..test.find('(').unwrap()];
            let (before, cases) = test.split_once("cases: vec![").unwrap();
            let mut known: BTreeMap<&str, (Said, String)> = BTreeMap::new();
            for line in before.lines() {
                if let Some((variable, value)) = line.trim().split_once(" = ") {
                    let variable = variable.trim_start_matches("let ");
                    let variable = variable.trim_start_matches("mut ");
                    if let Some(message) = message(value, &mut count) {
                        known.insert(variable, message);
                    } else if let Some((changed, _)) = variable.split_once('.') {
                        known.get_mut(changed).unwrap().1.push_str(value);
                    }
                }
            }
            let mut both = Both::new();
            for case in parts(cases, "Test::") {
                let (kind, rest) = case.split_once('(').unwrap();
                if kind == "default" {
                    continue;
                }
                let (mut values, after) = arguments(rest);
                let mut validator = 0;
                if kind == "with_pubkey" {
                    let number = values.remove(0);
                    let number = number.trim().trim_start_matches("pubkey(");
                    validator = counted(number.trim_end_matches(')')).unwrap();
                }
                let value = values[0].trim();
                let (said, mut root_of) = match known.get(value.trim_end_matches(".clone()")) {
                    Some(message) => message.clone(),
                    None => message(value, &mut count).unwrap(),
                };
                if let Some(at) = after.find(".with_domain(") {
                    root_of.push_str(&after[at..at + ".with_domain(domain1".len()]);
                }
                // Nothing here knows which keys there are. The program that signs does.
                if after.contains("UnregisteredValidator") {
                    continue;
                }
                let is_fine = !after.contains(".expect_invalid");
                let root = root(&root_of);
                let key = key(validator);
                both.say(&mut tally, name, &key, said, &root, (is_fine, false));
            }
        }
        tally.end();
    }
}

#[test]
fn sequences_of_nimbus() {
    let Some(others) = others("Nimbus's sequences") else {
        return;
    };
    let path = "nimbus/tests/slashing_protection/test_slashing_protection_db.nim";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let mut loops = 0;
    for (i, history) in parts(&source, "SlashingProtectionDB.init(")
        .iter()
        .enumerate()
    {
        let mut both = Both::new();
        for call in parts(history, "db.") {
            let Some((method, rest)) = call.split_once('(') else {
                continue;
            };
            let (is_block, is_question) = match method {
                "registerBlock" => (true, false),
                "registerAttestation" => (false, false),
                "checkSlashableBlockProposal" => (true, true),
                "checkSlashableAttestation" => (false, true),
                _ => continue,
            };
            let (values, after) = arguments(rest);
            let validator = values[1].trim().trim_start_matches("fakeValidator(");
            let validator = counted(validator.trim_end_matches(')'));
            let first = counted(values[2]);
            let second = values.get(3).and_then(|value| counted(value));
            let said = match (is_block, first, second) {
                (true, Some(slot), _) => Said::Block(slot),
                (false, Some(source), Some(target)) => Said::Vote(source, target),
                _ => {
                    loops += 1;
                    continue;
                }
            };
            let after = after.trim_start();
            let is_fine = after.starts_with(".isOk") || after.starts_with(".expect(");
            assert!(
                is_fine || after.starts_with(".isErr") || after.starts_with(".error.kind =="),
                "{after}"
            );
            let root = match values.last() {
                Some(value) if !is_question => root(value.trim()),
                _ => root("any other"),
            };
            let key = key(validator.unwrap());
            let name = format!("history {i}");
            both.say(&mut tally, &name, &key, said, &root, (is_fine, is_question));
        }
    }
    println!("{loops} calls with numbers of loops are left out");
    tally.end();
}

/// Where the text before a call ends, and what comes after the call.
fn is_refused(before: &str, after: &str) -> bool {
    before.trim_end().ends_with("rejectsWith(") || after.starts_with(").rejects")
}

/// The calls in a test, in order: where each starts, its name and its values.
fn calls<'a>(
    test: &'a str,
    names: &[&'static str],
) -> Vec<(usize, &'static str, Vec<&'a str>, &'a str)> {
    let mut found = Vec::new();
    for name in names {
        for (at, _) in test.match_indices(name) {
            let is_whole = !test[..at].ends_with(|char: char| char.is_alphanumeric());
            if is_whole {
                let (values, after) = arguments(&test[at + name.len()..]);
                found.push((at, *name, values, after));
            }
        }
    }
    found.sort_by_key(|(at, ..)| *at);
    found
}

#[test]
fn sequences_of_lodestar() {
    let Some(others) = others("Lodestar's sequences") else {
        return;
    };
    let folder = "lodestar/packages/validator/test/unit/slashingProtection";
    let key = key(1);
    let names: Names = &[("rootA", "\"0xaa\""), ("rootB", "\"0xbb\"")];
    let root_of = |entry: &Json| entry.get("root").map(|value| root(value.text().unwrap()));

    let path = format!("{folder}/import.test.ts");
    let mut tally = Tally::new(&path);
    for test in parts(&others.text(&path), "    it(\"") {
        let (name, body) = test.split_once('"').unwrap();
        let mut both = Both::new();
        for (at, call, values, after) in calls(
            body,
            &["signBlock(", "signAttestation(", "importInterchange("],
        ) {
            let numbers: Vec<Option<u64>> = values.iter().map(|value| counted(value)).collect();
            let signed = |value: &str| match value.trim() {
                "rootA" => root("0xaa"),
                _ => root("0xbb"),
            };
            let is_fine = !is_refused(&body[..at], after);
            let (said, root) = match call {
                "signBlock(" => (Said::Block(numbers[0].unwrap()), signed(values[1])),
                "signAttestation(" => (
                    Said::Vote(numbers[0].unwrap(), numbers[1].unwrap()),
                    signed(values[2]),
                ),
                _ => {
                    let mut said = Vec::new();
                    for entry in relaxed(values[0], names).unwrap().0.items() {
                        said.push((Said::Block(number(entry, "slot")), root_of(entry)));
                    }
                    for entry in relaxed(values[1], names).unwrap().0.items() {
                        let vote = Said::Vote(number(entry, "source"), number(entry, "target"));
                        said.push((vote, root_of(entry)));
                    }
                    tally.compare(name, both.import(&key, &said), Ok(()));
                    continue;
                }
            };
            both.say(&mut tally, name, &key, said, &root, (is_fine, false));
        }
    }
    tally.end();

    let path = format!("{folder}/attestation.test.ts");
    let mut tally = Tally::new(&path);
    let source = others.text(&path);
    let tests = between(&source, "it(\"rejects an attestation", "describe(");
    for test in parts(&format!("  it(\"{tests}"), "  it(\"") {
        let (name, body) = test.split_once('"').unwrap();
        let mut both = Both::new();
        for (at, call, values, after) in calls(body, &["sign(", "importInterchange("]) {
            let is_fine = !is_refused(&body[..at], after);
            if call == "sign(" {
                let said = Said::Vote(counted(values[0]).unwrap(), counted(values[1]).unwrap());
                let root = root(values.get(2).unwrap_or(&"1").trim());
                both.say(&mut tally, name, &key, said, &root, (is_fine, false));
                continue;
            }
            let mut said = Vec::new();
            for entry in relaxed(values[0], &[]).unwrap().0.items() {
                let epochs: Vec<u64> = entry
                    .items()
                    .iter()
                    .map(|epoch| config::number(epoch).unwrap())
                    .collect();
                said.push((Said::Vote(epochs[0], epochs[1]), None));
            }
            let read = both.import(&key, &said);
            if is_fine {
                tally.compare(name, read, Ok(()));
            } else {
                tally.differs(
                    name,
                    "EIP-3076 lets a client take a file with slashable votes, whose maxima count here",
                    read.is_ok(),
                );
            }
        }
    }
    tally.end();

    let path = format!("{folder}/block.test.ts");
    let mut tally = Tally::new(&path);
    let same = root("1");
    for test in parts(&others.text(&path), "  it(\"").iter().take(2) {
        let (name, body) = test.split_once('"').unwrap();
        let mut both = Both::new();
        for (_, call, values, _) in calls(
            body,
            &["propose(", "importBlocks(", "rejectsBelowLowerBound("],
        ) {
            if call == "importBlocks(" {
                let mut said = Vec::new();
                for slot in relaxed(values[0], &[]).unwrap().0.items() {
                    said.push((Said::Block(config::number(slot).unwrap()), Some(same)));
                }
                tally.compare(name, both.import(&key, &said), Ok(()));
            } else {
                let said = Said::Block(counted(values[0]).unwrap());
                let is_fine = call == "propose(";
                both.say(&mut tally, name, &key, said, &same, (is_fine, false));
            }
        }
    }
    tally.end();
}

/// Teku keeps only the newest slot and epochs, too, so its answers have to be the same. It
/// refuses even the same message once more, so all of these have a new root here.
#[test]
fn sequences_of_teku() {
    let Some(others) = others("Teku's sequences") else {
        return;
    };
    let path = "teku/ethereum/signingrecord/src/test/java/tech/pegasys/teku/ethereum/signingrecord/\
                ValidatorSigningRecordTest.java";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let values_of = |test: &str| -> Vec<u64> {
        let numbers = between(test, "startingRecord =", ";");
        let mut found = Vec::new();
        for value in parts(
            &numbers.replace("ONE", "UInt64.valueOf(1)"),
            "UInt64.valueOf(",
        ) {
            found.push(value[..value.find(')').unwrap()].parse().unwrap());
        }
        found
    };
    let started = |record: &[u64]| -> Both {
        let mut both = Both::new();
        let said = [
            (Said::Block(record[0]), None),
            (Said::Vote(record[1], record[2]), None),
        ];
        both.import(&key(1), &said).unwrap();
        both
    };

    let test = between(&source, "List<Arguments> blockCases()", "\n  }\n");
    let record = values_of(test);
    for case in parts(test, "Arguments.of(") {
        let (values, _) = arguments(case);
        let (mut both, slot) = if values[1].trim() == "startingRecord" {
            let slot = values[2].trim().trim_start_matches("UInt64.valueOf(");
            (
                started(&record),
                counted(slot.trim_end_matches(')')).unwrap(),
            )
        } else {
            (Both::new(), 1)
        };
        let is_fine = values[3].trim() != "Optional.empty()";
        let said = Said::Block(slot);
        let answer = sign(&mut both.protection, &key(1), said, &root("new"));
        tally.compare(values[0], answer.is_ok(), is_fine);
    }

    let test = between(&source, "List<Arguments> attestationCases()", "\n  }\n");
    let record = values_of(test);
    for case in parts(test, "attestationArguments(") {
        let (values, _) = arguments(case);
        let mut both = if values[2].trim() == "startingRecord" {
            started(&record)
        } else {
            Both::new()
        };
        let said = Said::Vote(counted(values[3]).unwrap(), counted(values[4]).unwrap());
        let is_fine = values[5].trim() != "disallowed()";
        let answer = sign(&mut both.protection, &key(1), said, &root("new"));
        let name = format!("source {}, target {}", values[0], values[1]);
        tally.compare(&name, answer.is_ok(), is_fine);
    }
    tally.end();
}

/// The key and the network of Teku's files.
const TEKU_KEY: &str = "b845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794\
                        106c91ca73acda5e5457122d58723bed";
const TEKU_NETWORK: &str = "0000000000000000000000000000000000000000000000000000000000123456";

#[test]
fn files_of_teku() {
    let Some(others) = others("Teku's files") else {
        return;
    };
    let folder = "teku/data/dataexchange/src/test/resources";
    let mut tally = Tally::new(folder);
    let key: Pubkey = fixed(TEKU_KEY);
    let import = |name: &str| {
        let mut protection = Protection::new(fixed(TEKU_NETWORK));
        let read = protection.import(&others.bytes(&format!("{folder}/{name}.json")));
        (protection, read)
    };
    for (name, has_roots) in [("format1_complete", true), ("format2_minimal", false)] {
        let (mut protection, read) = import(name);
        tally.compare(name, read, Ok(()));
        let export = json::parse(protection.export().as_bytes()).unwrap();
        let file = others.json(&format!("{folder}/{name}.json"));
        tally.compare(name, difference(&export, &file, ""), None);
        let (block, vote) = (
            fixed(&format!("{:064}", 1234)),
            fixed(&format!("{:064}", 123)),
        );
        for (said, root, is_fine) in [
            (Said::Block(81_951), [1; 32], false),
            (Said::Block(81_952), [1; 32], false),
            (Said::Block(81_952), block, has_roots),
            (Said::Block(81_953), [1; 32], true),
            (Said::Vote(2289, 3008), [1; 32], false),
            (Said::Vote(2290, 3007), [1; 32], false),
            (Said::Vote(2290, 3007), vote, has_roots),
            (Said::Vote(2290, 3008), [1; 32], true),
        ] {
            let answer = sign(&mut protection, &key, said, &root);
            tally.compare(&format!("{name}, {said:?}"), answer.is_ok(), is_fine);
        }
    }
    for (name, reason) in [
        (
            "format2_minimal_different_genesis_validators_root",
            BadFile::Network,
        ),
        ("oldMetadata", BadFile::Version),
        ("v4Metadata", BadFile::Version),
        ("futureMetadata", BadFile::Version),
        ("minimal_invalidKey", BadFile::Format),
        ("signedBlock", BadFile::Format),
        ("signedAttestation", BadFile::Format),
        ("metadata", BadFile::Format),
    ] {
        tally.compare(name, import(name).1, Err(reason));
    }
    tally.check("invalid_json", import("invalid_json").1.is_err());
    for name in ["emptySlashingData", "shouldExportSlashProtection"] {
        let read = import(name).1;
        tally.differs(
            name,
            "EIP-3076 wants the root of the network, which this file doesn't have",
            read == Err(BadFile::Format),
        );
    }
    tally.end();
}

#[test]
fn files_of_grandine() {
    let Some(others) = others("Grandine's files") else {
        return;
    };
    let path = "grandine/slashing_protection/src/interchange_format.rs";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let network: Root = fixed("04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673");
    let file = |test: &str| {
        let text = from(&source, &format!("fn {test}"));
        relaxed(from(text, "json!("), &[]).unwrap().0
    };
    for (test, network, expected) in [
        (
            "interchange_format_unsupported_version_test",
            network,
            Err(BadFile::Version),
        ),
        (
            "interchange_format_mismatched_genesis_validators_root",
            [0; 32],
            Err(BadFile::Network),
        ),
        ("interchange_format_valid_metadata", network, Ok(())),
        ("interchange_format_from_json_test", network, Ok(())),
    ] {
        let read = Protection::new(network).import_json(&file(test));
        tally.compare(test, read, expected);
    }
    let mut protection = Protection::new(network);
    let history = file("interchange_format_from_json_test");
    protection.import_json(&history).unwrap();
    let block = &at(&history.get("data").unwrap().items()[0], "signed_blocks").items()[0];
    let root: Root = fixed(text(block, "signing_root"));
    let key: Pubkey = fixed(TEKU_KEY);
    tally.compare("again", protection.sign_block(&key, 81_952, &root), Ok(()));
    let vote = protection.sign_attestation(&key, 2290, 3008, &[1; 32]);
    tally.compare("a vote without a root", vote, Err(Danger::DoubleVote));
    tally.end();
}

/// Learned from Prysm: a file with one number that can't be read changes nothing at all.
#[test]
fn a_bad_number_leaves_the_history_as_it_was() {
    let mut protection = Protection::new(NETWORK);
    let before = protection.export();
    let file = format!(
        r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{}"}},"data":[
        {{"pubkey":"{}","signed_blocks":[{{"slot":"7"}}],"signed_attestations":[]}},
        {{"pubkey":"{}","signed_blocks":[{{"slot":"BadSlot"}}],"signed_attestations":[]}}]}}"#,
        to_hex(&NETWORK),
        to_hex(&key(1)),
        to_hex(&key(2))
    );
    assert_eq!(protection.import(file.as_bytes()), Err(BadFile::Format));
    assert_eq!(protection.export(), before);
}
