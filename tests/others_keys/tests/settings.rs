// The settings of networks that other clients have, and the files that they refuse:
//
//     OTHERS=folder cargo test --release -p others_keys --test settings -- --nocapture

use config::read;
use json::Json;
use others_keys::*;
use std::collections::BTreeMap;
use transition::signing::fork_digest;
use types::{FAR_FUTURE, FORKS, Fork, Spec};

/// The settings of a file that aren't those of a network.
fn unlike(spec: &Spec, file: &Json) -> Vec<String> {
    let mut again = spec.clone();
    let mut found = Vec::new();
    for (name, value) in file.members() {
        let member = Json::Object(vec![(name.clone(), copy(value))]);
        config::configure(&mut again, &member).unwrap();
        // Not every file has the length of a slot in seconds only.
        if &again != spec {
            found.push(name.clone());
            again = spec.clone();
        }
    }
    found
}

/// Whether all that a file says has come over. Notes the settings that aren't used here.
fn check_values(
    tally: &mut Tally,
    path: &str,
    spec: &Spec,
    file: &Json,
    unused: &mut BTreeMap<String, usize>,
) {
    for (name, value) in file.members() {
        let lower = name.to_lowercase();
        let fork = |ending: &str| lower.strip_suffix(ending).and_then(Fork::from_name);
        if let Some(fork) = fork("_fork_epoch") {
            let theirs = config::number(value).unwrap();
            tally.compare(&format!("{path}, {name}"), spec.start_of(fork), theirs);
        } else if let Some(fork) = fork("_fork_version") {
            let theirs = config::fixed(value).unwrap();
            tally.compare(&format!("{path}, {name}"), spec.version_of(fork), theirs);
        } else if let Ok(theirs) = config::number(value) {
            let mut again = spec.clone();
            if again.set(&lower, theirs) {
                tally.compare(&format!("{path}, {name}"), &again == spec, true);
            } else {
                *unused.entry(name.clone()).or_default() += 1;
            }
        }
    }
    for fork in FORKS.iter().skip(1) {
        let name = format!("{}_FORK_EPOCH", fork.name().to_uppercase());
        if file.get(&name).is_none() {
            tally.compare(
                &format!("{path} without {name}"),
                spec.start_of(*fork),
                FAR_FUTURE,
            );
        }
    }
}

const NETWORKS: [(&str, &[&str]); 4] = [
    (
        "mainnet",
        &[
            "lighthouse/common/eth2_network_config/built_in_network_configs/mainnet/config.yaml",
            "ethlambda/bin/ethlambda/assets/mainnet/config.yaml",
            "teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/configs/mainnet.yaml",
        ],
    ),
    (
        "sepolia",
        &[
            "lighthouse/common/eth2_network_config/built_in_network_configs/sepolia/config.yaml",
            "ethlambda/bin/ethlambda/assets/sepolia/config.yaml",
            "teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/configs/sepolia.yaml",
        ],
    ),
    (
        "hoodi",
        &[
            "lighthouse/common/eth2_network_config/built_in_network_configs/hoodi/config.yaml",
            "ethlambda/bin/ethlambda/assets/hoodi/config.yaml",
            "teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/configs/hoodi.yaml",
        ],
    ),
    (
        "plataberget",
        &[
            "ethlambda/bin/ethlambda/assets/plataberget/config.yaml",
            "teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/configs/plataberget.yaml",
        ],
    ),
];

/// The same network in several clients is the same network here.
#[test]
fn networks() {
    let Some(others) = others("the settings of networks") else {
        return;
    };
    let mut unused = BTreeMap::new();
    for (name, paths) in NETWORKS {
        let mut tally = Tally::new(&format!("the network {name} in {} clients", paths.len()));
        let mut specs = Vec::new();
        let mut files = Vec::new();
        for path in paths {
            let bytes = others.bytes(path);
            let spec = read(&bytes).unwrap_or_else(|error| panic!("{path}: {error}"));
            let file = yaml::parse(&bytes).unwrap();
            check_values(&mut tally, path, &spec, &file, &mut unused);
            specs.push((path.split('/').next().unwrap(), spec));
            files.push((path.split('/').next().unwrap(), file));
        }
        if name == "mainnet" {
            specs.push(("the one built in here", Spec::mainnet(Fork::Phase0)));
        }
        // What one file says, against the network that another one gave.
        for (of_spec, spec) in &specs {
            for (of_file, file) in &files {
                let pair = format!("{of_spec} against {of_file}");
                for setting in unlike(spec, file) {
                    // Nobody has planned Heze yet, so most files don't have its version. And
                    // only ethlambda has the last block of proof of work, which is in the past.
                    let is_known = setting == "HEZE_FORK_VERSION"
                        || name == "sepolia" && setting.starts_with("TERMINAL_BLOCK_HASH");
                    if is_known {
                        tally.differs(&format!("{pair}, {setting}"), "the files differ", true);
                    } else {
                        tally.check(&format!("{pair}, {setting}"), false);
                    }
                }
                tally.check(&pair, true);
            }
        }
        tally.end();
    }
    println!("not used here: {:?}", unused.keys().collect::<Vec<_>>());
}

/// The other files that clients keep for tests, of networks that only they have.
#[test]
fn networks_of_tests() {
    let Some(others) = others("the settings of test networks") else {
        return;
    };
    let mut unused = BTreeMap::new();
    let mut tally = Tally::new("networks that only one client has");
    for path in [
        "lighthouse/common/eth2_network_config/built_in_network_configs/holesky/config.yaml",
        "lighthouse/consensus/types/configs/minimal.yaml",
        "lighthouse/consensus/types/configs/mainnet.yaml",
        "lighthouse/lighthouse/environment/tests/testnet_dir/config.yaml",
        "ethlambda/bin/ethlambda/tests/fixtures/networks/devnet/config.yaml",
        "ethlambda/bin/ethlambda/tests/fixtures/networks/devnet-electra/config.yaml",
        "prysm/config/params/testdata/e2e_config.yaml",
        "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config/standard/mainnet.yaml",
        "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config/standard/minimal.yaml",
        "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config/standard/with-overrides.yaml",
    ] {
        let bytes = others.bytes(path);
        let file = yaml::parse(&bytes).unwrap();
        match read(&bytes) {
            Ok(spec) => check_values(&mut tally, path, &spec, &file, &mut unused),
            Err(error) => tally.check(&format!("{path}: {error}"), false),
        }
    }
    // These have presets of their own, with other lengths of lists. Nothing here has them.
    for path in [
        "lighthouse/common/eth2_network_config/built_in_network_configs/gnosis/config.yaml",
        "lighthouse/common/eth2_network_config/built_in_network_configs/chiado/config.yaml",
        "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config/standard/swift.yaml",
        "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config/standard/less-swift.yaml",
    ] {
        let read = read(&others.bytes(path));
        tally.differs(path, "there is no such preset here", read.is_err());
    }
    println!("not used here: {:?}", unused.keys().collect::<Vec<_>>());
    tally.end();
}

/// The presets that clients have, against the ones built in here.
#[test]
fn presets() {
    let Some(others) = others("the presets") else {
        return;
    };
    for (folder, names) in [
        ("lighthouse/consensus/types/presets", ["mainnet", "minimal"]),
        (
            "teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/presets",
            ["mainnet", "minimal"],
        ),
    ] {
        let mut tally = Tally::new(folder);
        for name in names {
            let ours = match name {
                "mainnet" => Spec::mainnet(Fork::Phase0),
                _ => Spec::minimal(Fork::Phase0),
            };
            for path in others.files(&format!("{folder}/{name}"), ".yaml") {
                let preset = yaml::parse(&others.bytes(&path)).unwrap();
                for (setting, value) in preset.members() {
                    let mut again = ours.clone();
                    let theirs = config::number(value).unwrap();
                    if again.set(&setting.to_lowercase(), theirs) {
                        tally.check(&format!("{path}, {setting}: {theirs}"), again == ours);
                    }
                }
            }
        }
        tally.end();
    }
}

/// Teku's files with something wrong in them. Most are from before files named their preset,
/// so they are read once more with one.
#[test]
fn files_that_teku_refuses() {
    let Some(others) = others("the files that Teku refuses") else {
        return;
    };
    let folder = "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config/invalid";
    let mut tally = Tally::new(folder);
    for path in others.files(folder, ".yaml") {
        let name = path.rsplit('/').next().unwrap().trim_end_matches(".yaml");
        let mut text = others.text(&path);
        if name == "unknownField" {
            // Teku refuses it only if it's told to be strict.
            tally.compare(name, read(text.as_bytes()).err(), None);
            continue;
        }
        tally.check(&format!("{name} as it is"), read(text.as_bytes()).is_err());
        if text.contains("\nPRESET_BASE:") || text.starts_with("PRESET_BASE:") {
            continue;
        }
        text.insert_str(0, "PRESET_BASE: 'mainnet'\n");
        let read = read(text.as_bytes());
        match name {
            "missingAltairField" => tally.differs(
                name,
                "with the forks of the preset, Altair would start after them",
                read == Err("a fork starts before the one before it".to_string()),
            ),
            "empty" | "almostEmpty" | "missingChurnLimit" => {
                tally.differs(
                    name,
                    "a setting that a file leaves out has the value of the preset, as in Prysm",
                    read.is_ok(),
                );
            }
            "invalidInteger_tooLarge" | "invalidLong_tooLarge" => tally.differs(
                name,
                "the number fits into 64 bits, but not into Java's type",
                read.is_ok(),
            ),
            _ => {
                let error = read.err();
                tally.check(&format!("{name} with a preset"), error.is_some());
                if let Some(error) = error {
                    println!("{name}: {error}");
                }
            }
        }
    }
    tally.end();
}

/// Settings as beacon nodes give them to a validator client, from Teku's and Lodestar's tests.
/// The five of Hoodi come from five clients.
#[test]
fn settings_of_nodes() {
    let Some(others) = others("the settings of nodes") else {
        return;
    };
    let answer = |settings: Json| {
        json::write(&Json::Object(vec![("data".to_string(), settings)])).into_bytes()
    };
    let folder = "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec/config";
    let mut tally = Tally::new(&format!("{folder}/*ForkSpec.json"));
    for (name, epoch) in [("altair", 74_240), ("merge", 74_240), ("bellatrix", 74_240)] {
        let settings = others.json(&format!("{folder}/{name}ForkSpec.json"));
        let spec = validator_core::answers::read_spec(&answer(settings));
        tally.compare(name, spec.as_ref().err(), None);
        let spec = spec.unwrap();
        tally.compare(name, spec.start_of(Fork::Altair), epoch);
        tally.compare(name, spec.start_of(Fork::Gloas), FAR_FUTURE);
        tally.compare(name, spec.slot_duration_ms, 12_000);
    }
    tally.end();

    let path = "lodestar/packages/config/test/unit/interopConfigs.ts";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let hoodi = read(&others.bytes(NETWORKS[2].1[0])).unwrap();
    for part in parts(&source, "export const ") {
        let name = &part[..part.find(' ').unwrap()];
        let settings = relaxed(&part[part.find('=').unwrap()..], &[]).unwrap().0;
        let spec = validator_core::answers::read_spec(&answer(copy(&settings)));
        tally.compare(name, spec.as_ref().err(), None);
        let spec = spec.unwrap();
        for (setting, value) in settings.members() {
            let mut again = spec.clone();
            if let Ok(value) = config::number(value)
                && again.set(&setting.to_lowercase(), value)
            {
                tally.check(&format!("{name}, {setting}"), again == spec);
            }
        }
        for fork in FORKS {
            if spec.start_of(fork) != FAR_FUTURE {
                tally.compare(name, spec.start_of(fork), hoodi.start_of(fork));
            }
            if settings
                .get(&format!("{}_FORK_VERSION", fork.name().to_uppercase()))
                .is_some()
            {
                tally.compare(name, spec.version_of(fork), hoodi.version_of(fork));
            }
        }
        let theirs: Vec<(u64, u64)> = at(&settings, "BLOB_SCHEDULE")
            .items()
            .iter()
            .map(|entry| (number(entry, "EPOCH"), number(entry, "MAX_BLOBS_PER_BLOCK")))
            .collect();
        tally.compare(name, &spec.blob_schedule, &theirs);
        tally.compare(name, &hoodi.blob_schedule, &theirs);
    }
    tally.end();
}

/// Prysm's cases of slots in seconds, in milliseconds or in both, and of when attesters can't
/// be slashed any more.
#[test]
fn small_files_of_prysm() {
    let Some(others) = others("Prysm's small files") else {
        return;
    };
    let path = "prysm/config/params/loader_test.go";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let far_future = "farFuture := params.MainnetConfig().FarFutureEpoch";
    let test = between(&source, "func TestUnmarshalConfig_SlotDuration", "\n}\n");
    for case in parts(test, "name: ") {
        let name = literal(case).unwrap().0;
        let text = literal(from(case, "yaml:")).unwrap().0;
        let read = read(text.as_bytes()).map(|spec| spec.slot_duration_ms);
        if case.contains("wantErrParts:") {
            if name == "both, contradictory" {
                tally.differs(
                    &name,
                    "SLOT_DURATION_MS counts, since the specs have no SECONDS_PER_SLOT any more",
                    read == Ok(12_000),
                );
            } else {
                tally.check(&name, read.is_err());
            }
        } else {
            let theirs = between(case, "wantMillis:", ",").trim().parse().unwrap();
            tally.compare(&name, read, Ok(theirs));
        }
    }
    let test = between(
        &source,
        "func TestUnmarshalConfig_AttesterSlashings",
        "\n}\n",
    );
    assert!(test.contains(far_future));
    for case in parts(test, "name: ") {
        let name = literal(case).unwrap().0;
        let text = literal(from(case, "yaml:")).unwrap().0;
        let theirs = match between(case, "want:", ",").trim() {
            "farFuture" => FAR_FUTURE,
            // Mainnet's, as in EIP-8560.
            value if value.contains("AttesterSlashingsDisabledEpoch") => 501_248,
            number => number.parse().unwrap(),
        };
        let mut ours = read(text.as_bytes()).map(|spec| spec.attester_slashings_disabled_epoch);
        if text.contains("GLOAS_FORK_EPOCH") {
            tally.differs(
                &name,
                "this file starts Gloas before the forks that come before it",
                ours == Err("a fork starts before the one before it".to_string()),
            );
            let mut text = text.clone();
            for fork in ["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU"] {
                text.push_str(&format!("{fork}_FORK_EPOCH: 0\n"));
            }
            ours = read(text.as_bytes()).map(|spec| spec.attester_slashings_disabled_epoch);
        }
        if theirs == FAR_FUTURE && !text.contains("minimal") {
            // Prysm goes by the name of the settings, we by genesis version and chain id, which
            // are mainnet's if a file has none.
            let reason = "without a genesis version and a chain id, a file is for mainnet";
            tally.differs(&name, reason, ours == Ok(501_248));
            continue;
        }
        tally.compare(&name, ours, Ok(theirs));
    }
    tally.end();
}

/// Lighthouse's two networks with limits that change without a fork.
#[test]
fn schedules_of_lighthouse() {
    let Some(others) = others("Lighthouse's schedules") else {
        return;
    };
    let path = "lighthouse/consensus/types/src/core/chain_spec.rs";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let spec_in = |test: &str| {
        let text = literal(from(&source, &format!("fn {test}()"))).unwrap().0;
        // The whole text is indented.
        let lines: Vec<&str> = text
            .lines()
            .map(|line| line.strip_prefix("        ").unwrap_or(line))
            .collect();
        read(lines.join("\n").as_bytes()).unwrap()
    };
    let spec = spec_in("blob_schedule_max_blobs_per_block");
    for (epoch, theirs) in [
        (64, 6),
        (127, 6),
        (128, 9),
        (256, 9),
        (511, 9),
        (512, 12),
        (767, 12),
        (768, 15),
        (1023, 15),
        (1024, 18),
        (1279, 18),
        (1280, 9),
        (1583, 9),
        (1584, 20),
        (u64::MAX, 20),
    ] {
        tally.compare(
            &format!("blobs in epoch {epoch}"),
            spec.max_blobs(epoch),
            theirs,
        );
    }
    let spec = spec_in("gas_limit_schedule");
    for (epoch, theirs) in [
        (0, None),
        (511, None),
        (512, Some(60_000_000)),
        (767, Some(60_000_000)),
        (768, Some(75_000_000)),
        (u64::MAX, Some(75_000_000)),
    ] {
        let ours = spec.scheduled_gas_limit(epoch);
        tally.compare(&format!("gas in epoch {epoch}"), ours, theirs);
    }
    tally.end();
}

/// The digests of Lodestar's network, whose limit of blobs changes five times.
#[test]
fn digests_of_lodestar() {
    let Some(others) = others("Lodestar's fork digests") else {
        return;
    };
    let path = "lodestar/packages/config/test/unit/forkDigest.test.ts";
    let source = others.text(path);
    let mut tally = Tally::new(path);
    let settings = between(&source, "createChainForkConfig({", "});");
    let mut file = "PRESET_BASE: 'mainnet'\n".to_string();
    for fork in ["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU"] {
        let epoch = between(settings, &format!("{fork}_FORK_EPOCH: "), ",");
        file.push_str(&format!("{fork}_FORK_EPOCH: {epoch}\n"));
    }
    let version = between(settings, "FULU_FORK_VERSION: b(\"", "\"");
    file.push_str(&format!("FULU_FORK_VERSION: {version}\nBLOB_SCHEDULE:\n"));
    for entry in parts(from(settings, "BLOB_SCHEDULE: ["), "{EPOCH: ") {
        let (epoch, rest) = entry.split_once(',').unwrap();
        let blobs = between(rest, "MAX_BLOBS_PER_BLOCK: ", "}");
        file.push_str(&format!(
            "  - EPOCH: {epoch}\n    MAX_BLOBS_PER_BLOCK: {blobs}\n"
        ));
    }
    let spec = read(file.as_bytes()).unwrap();
    let cases = between(
        &source,
        "describe(\"computeForkDigest\"",
        "for (const testCase",
    );
    for case in parts(cases, "epoch: ") {
        let epoch = case.split(',').next().unwrap().parse().unwrap();
        let theirs = fixed(between(case, "expectedForkDigest: \"", "\""));
        let ours = fork_digest(&spec, epoch, [0; 32]);
        tally.compare(&format!("epoch {epoch}"), ours, theirs);
    }
    tally.end();
}

/// A file for a network of its own, with these lines in it.
fn small(lines: &str) -> Result<Spec, String> {
    read(format!("PRESET_BASE: 'mainnet'\nCONFIG_NAME: 'testnet'\n{lines}").as_bytes())
}

/// Learned from ethlambda and Lighthouse.
#[test]
fn numbers_and_names() {
    let seconds = u64::MAX / 1000;
    let longest = small(&format!("SECONDS_PER_SLOT: {seconds}")).unwrap();
    assert_eq!(longest.slot_duration_ms, seconds * 1000);
    assert!(small(&format!("SECONDS_PER_SLOT: {}", seconds + 1)).is_err());
    assert!(small("ALTAIR_FORK_EPOCH: [1, 2]").is_err());
    assert_eq!(
        small("SECONDS_PER_SLOTT: 1").unwrap().slot_duration_ms,
        12_000
    );
    let wide = small("TERMINAL_TOTAL_DIFFICULTY: 58750000000000000000000").unwrap();
    let number = 58_750_000_000_000_000_000_000u128.to_le_bytes();
    assert_eq!(wide.terminal_total_difficulty[..16], number);
}

/// The forks before Fulu, all from the first epoch on.
const OLDER: &str = "ALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0\nCAPELLA_FORK_EPOCH: 0\n\
    DENEB_FORK_EPOCH: 0\nELECTRA_FORK_EPOCH: 0\nFULU_FORK_EPOCH: 500000\n\
    GLOAS_FORK_EPOCH: 600000\n";

/// Learned from Lodestar, Grandine and ethlambda, which refuse such schedules. The specs say
/// that no two entries have the same epoch, that no limit is above
/// `MAX_BLOB_COMMITMENTS_PER_BLOCK`, and that no gas limit is from before Gloas.
#[test]
fn schedules_that_the_specs_forbid() {
    let right = "BLOB_SCHEDULE:\n  - EPOCH: 500000\n    MAX_BLOBS_PER_BLOCK: 4096\nGAS_LIMIT_SCHEDULE:\n  - EPOCH: 600000\n    GAS_LIMIT: 100000000\n";
    assert!(small(&format!("{OLDER}{right}")).is_ok());
    let mut taken = Vec::new();
    for (name, lines) in [
        (
            "two blob limits from one epoch on",
            "BLOB_SCHEDULE:\n  - EPOCH: 500000\n    MAX_BLOBS_PER_BLOCK: 15\n  - EPOCH: 500000\n    MAX_BLOBS_PER_BLOCK: 20\n",
        ),
        (
            "more blobs than a block can have",
            "BLOB_SCHEDULE:\n  - EPOCH: 500000\n    MAX_BLOBS_PER_BLOCK: 4097\n",
        ),
        (
            "a blob limit from before Fulu",
            "BLOB_SCHEDULE:\n  - EPOCH: 499999\n    MAX_BLOBS_PER_BLOCK: 15\n",
        ),
        (
            "two gas limits from one epoch on",
            "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 600000\n    GAS_LIMIT: 100000000\n  - EPOCH: 600000\n    GAS_LIMIT: 200000000\n",
        ),
        (
            "a gas limit from before Gloas",
            "GAS_LIMIT_SCHEDULE:\n  - EPOCH: 599999\n    GAS_LIMIT: 100000000\n",
        ),
    ] {
        if small(&format!("{OLDER}{lines}")).is_ok() {
            taken.push(name);
        }
    }
    assert!(taken.is_empty(), "taken: {taken:?}");
}

/// Learned from Teku, Nimbus, Lighthouse and Grandine, in all of which a fork that a file
/// leaves out never comes. The same holds for the schedules, which are empty then.
#[test]
fn forks_that_a_file_leaves_out_never_start() {
    let mut kept = Vec::new();
    if let Err(reason) = small("ALTAIR_FORK_EPOCH: 18446744073709551615") {
        kept.push(format!("a network that stays in Phase 0: {reason}"));
    }
    let spec = small("ALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0").unwrap();
    for fork in FORKS {
        let epoch = spec.start_of(fork);
        if fork > Fork::Bellatrix && epoch != FAR_FUTURE {
            kept.push(format!("{} in epoch {epoch}", fork.name()));
        }
    }
    let schedules = (&spec.blob_schedule, &spec.gas_limit_schedule);
    if schedules != (&Vec::new(), &Vec::new()) {
        kept.push(format!("{schedules:?}"));
    }
    assert!(kept.is_empty(), "{kept:#?}");
}
