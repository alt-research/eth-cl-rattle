// The exits of the consensus specs' test vectors, signed once more as `validator exit` signs
// them. BLS signatures don't depend on chance, so the same key and signing root give the same
// bytes: each valid exit has to come out as the vector has it, and each one that is invalid for
// its version or signature has to come out otherwise.
//
// The vectors aren't in this repository. Run with the folder that has `minimal` and `mainnet`:
//
//     EXIT_VECTORS=../vectors/consensus/tests cargo test --release -p validator_core --test exit_vectors -- --nocapture

use bls::SecretKey;
use std::fs;
use types::{BeaconState, FORKS, Fork, SignedVoluntaryExit, Spec, Ssz};
use validator_core::exits::leaving;
use validator_core::signing::Chain;

/// The keys of the specs' tests: the secret of validator `i` is `i + 1`.
fn key(index: u64) -> SecretKey {
    let mut secret = [0; 32];
    secret[24..].copy_from_slice(&(index + 1).to_be_bytes());
    SecretKey::from_bytes(&secret).unwrap()
}

fn read<T: Ssz>(s: &Spec, path: &str) -> Option<T> {
    let packed = fs::read(path).ok()?;
    let bytes = snappy::decompress(&packed, 1 << 30).ok()?;
    T::read(s, &bytes).ok()
}

#[derive(Default, Debug)]
struct Count {
    same: usize,
    other: usize,
    skipped: usize,
}

/// One case. `None` if it says nothing about signing.
fn case(preset: &str, fork: Fork, folder: &str, name: &str) -> Option<bool> {
    let mut s = if preset == "mainnet" {
        Spec::mainnet(fork)
    } else {
        Spec::minimal(fork)
    };
    let config = fs::read(format!("{folder}/config.yaml")).ok()?;
    config::configure(&mut s, &yaml::parse(&config).ok()?).ok()?;
    let pre: BeaconState = read(&s, &format!("{folder}/pre.ssz_snappy"))?;
    let signed: SignedVoluntaryExit = read(&s, &format!("{folder}/voluntary_exit.ssz_snappy"))?;
    let index = signed.message.validator_index;
    let validator = pre.validators.to_vec().get(index as usize)?.clone();
    let key = key(index);
    if key.public_key().to_bytes() != validator.pubkey {
        return None;
    }
    // The chain as its state says: the state's fork began at its epoch.
    if fork != Fork::Phase0 {
        s.epochs[fork.index()] = pre.fork.epoch;
        for earlier in FORKS {
            if earlier < fork && s.epochs[earlier.index()] > pre.fork.epoch {
                s.epochs[earlier.index()] = pre.fork.epoch;
            }
        }
    }
    let chain = Chain {
        spec: s.clone(),
        genesis_validators_root: pre.genesis_validators_root,
    };
    let current = pre.slot / s.slots_per_epoch;
    let message = leaving(&chain, &signed.message, current);
    let ours = key.sign(message.signing_root()).to_bytes();
    let is_valid = fs::metadata(format!("{folder}/post.ssz_snappy")).is_ok();
    let is_about_signing = name.contains("fork_version") || name.contains("signature");
    if is_valid {
        assert!(ours == signed.signature, "{preset} {fork:?} {name}");
        Some(true)
    } else if is_about_signing {
        assert!(ours != signed.signature, "{preset} {fork:?} {name}");
        Some(false)
    } else {
        None
    }
}

#[test]
fn exits_of_the_specs() {
    let Ok(root) = std::env::var("EXIT_VECTORS") else {
        eprintln!("EXIT_VECTORS isn't set, so nothing is compared");
        return;
    };
    for preset in ["minimal", "mainnet"] {
        for fork in FORKS {
            let folder = format!(
                "{root}/{preset}/{}/operations/voluntary_exit/pyspec_tests",
                fork.name()
            );
            let Ok(entries) = fs::read_dir(&folder) else {
                continue;
            };
            let mut count = Count::default();
            let mut names: Vec<String> = entries
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            for name in names {
                match case(preset, fork, &format!("{folder}/{name}"), &name) {
                    Some(true) => count.same += 1,
                    Some(false) => count.other += 1,
                    None => count.skipped += 1,
                }
            }
            eprintln!(
                "{preset} {}: {} valid exits signed the same, {} with a wrong version or signature \
                 signed otherwise, {} about other things",
                fork.name(),
                count.same,
                count.other,
                count.skipped
            );
            assert!(count.same > 0, "{preset} {fork:?}");
        }
    }
}
