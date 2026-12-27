// What other clients expect of a node's record and of the subnets that its name gives.
//
// The files are those of the clients' own repositories, in a folder with one folder for each
// client, which `OTHERS` names.

use crate::network::Clock;
use crate::network::subnets::long_lived;
use std::path::Path;
use types::{FAR_FUTURE, Fork, Root, Spec};

/// A file of a client. Nothing if there is no folder of them.
fn read(path: &str) -> Option<String> {
    let Some(folder) = std::env::var_os("OTHERS") else {
        println!("OTHERS isn't set, so this test does nothing");
        return None;
    };
    let path = Path::new(&folder).join(path);
    let text = std::fs::read_to_string(&path);
    Some(text.unwrap_or_else(|error| panic!("{}: {error}", path.display())))
}

/// A number with decimal digits, as 32 bytes with the large ones first.
fn large_number(digits: &str) -> Root {
    let mut number = [0u8; 32];
    for digit in digits.bytes() {
        let mut carry = (digit - b'0') as u32;
        for byte in number.iter_mut().rev() {
            carry += *byte as u32 * 10;
            *byte = carry as u8;
            carry >>= 8;
        }
        assert_eq!(carry, 0, "more than 32 bytes");
    }
    number
}

/// Learned from Lodestar's `util.test.ts`, whose rows have a node's name, an epoch and the
/// subnets of votes that the node has to be in then.
#[test]
fn subnets_of_lodestar() {
    let path = "lodestar/packages/beacon-node/test/unit/network/subnets/util.test.ts";
    let Some(source) = read(path) else { return };
    let (_, rows) = source.split_once("const testCases").unwrap();
    let s = Spec::mainnet(Fork::Phase0);
    let after = |row: &str, mark: &str, end: char| -> String {
        let (_, rest) = row.split_once(mark).unwrap();
        rest.split_once(end).unwrap().0.trim().to_string()
    };
    let mut count = 0;
    for row in rows.split("nodeId: \"").skip(1) {
        let (name, rest) = row.split_once('"').unwrap();
        let epoch = after(rest, "epoch: ", ',')
            .replace('_', "")
            .parse()
            .unwrap();
        let list = after(rest, "expected: [", ']');
        let subnets = list
            .split(',')
            .map(|subnet| subnet.trim().parse::<u64>().unwrap());
        let theirs = subnets.fold(0u64, |all, subnet| all | 1 << subnet);
        let ours = long_lived(&s, &large_number(name), epoch);
        assert_eq!(ours, theirs, "{name} at epoch {epoch}: [{list}]");
        count += 1;
    }
    println!("Lodestar, subnets: {count} passed");
    assert!(count >= 10, "only {count} rows were found");
}

/// What ethlambda has from EthLib, a formal model of the protocol, about a node's record: the
/// fork that comes next, when it comes, and its digest.
#[test]
fn records_of_ethlib() {
    let Some(source) = read("ethlambda/soundness/ethlib_vectors.txt") else {
        return;
    };
    let (mut count, mut unreachable, mut without) = (0, 0, 0);
    for line in source.lines() {
        let Some(facts) = line.strip_prefix("enr_fork_id ") else {
            continue;
        };
        let value = |name: &str| -> &str {
            let mut pairs = facts
                .split_whitespace()
                .filter_map(|part| part.split_once('='));
            pairs.find(|(known, _)| *known == name).unwrap().1
        };
        let epoch: u64 = value("epoch").parse().unwrap();
        if epoch == FAR_FUTURE {
            // In that epoch even the forks without a date would have come. Ours knows more of
            // them than the model does. No node gets there.
            unreachable += 1;
            continue;
        }
        let mut spec = Spec::mainnet(Fork::Phase0);
        spec.epochs = [FAR_FUTURE; 10];
        spec.epochs[0] = 0;
        for (i, epoch) in value("forks").split(',').enumerate() {
            spec.epochs[i + 1] = epoch.parse().unwrap();
        }
        let blobs = value("blobs").split(',').filter(|epoch| *epoch != "-");
        let blobs = blobs
            .enumerate()
            .map(|(i, epoch)| (epoch.parse().unwrap(), 6 + i as u64));
        spec.blob_schedule = blobs.collect();
        let next_fork = Fork::from_name(value("next_fork")).unwrap();
        let clock = Clock {
            spec,
            genesis_time: 0,
            genesis_validators_root: [0; 32],
        };
        let (fork, next_digest) = clock.fork_id(epoch);
        assert_eq!(fork.digest, clock.digest(epoch), "{line}");
        assert_eq!(
            fork.next_version,
            clock.spec.version_of(next_fork),
            "{line}"
        );
        assert_eq!(fork.next_epoch.to_string(), value("next_epoch"), "{line}");
        let theirs = match value("nfd") {
            "zero" => [0; 4],
            // The record doesn't need it while Fulu has no date. Ours always has it, with the
            // same meaning.
            "none" => {
                without += 1;
                match fork.next_epoch {
                    FAR_FUTURE => [0; 4],
                    next => clock.digest(next),
                }
            }
            at => clock.digest(at.strip_prefix("at:").unwrap().parse().unwrap()),
        };
        assert_eq!(next_digest, theirs, "{line}");
        count += 1;
    }
    println!(
        "ethlambda, records in EthLib: {count} passed, {without} of them without a digest \
         there, {unreachable} at an epoch that never comes"
    );
    assert!(count >= 14, "only {count} rows were found");
}

/// Learned from Lighthouse's `enr_fork_id_next_fork_with_bpo`: which of Gloas and a change of
/// the number of blobs comes next at epoch 10.
#[test]
fn next_change_like_lighthouse() {
    let never = FAR_FUTURE;
    for (fulu, blobs, gloas, next_fork, next_epoch) in [
        (0, 20, 30, Fork::Fulu, 20),
        (0, 20, 20, Fork::Gloas, 20),
        (0, 30, 20, Fork::Gloas, 20),
        (0, 20, never, Fork::Fulu, 20),
        (0, 5, 30, Fork::Gloas, 30),
        (0, never, never, Fork::Fulu, never),
        (20, 30, never, Fork::Fulu, 20),
    ] {
        let mut spec = Spec::mainnet(Fork::Phase0);
        for fork in types::FORKS {
            spec.epochs[fork as usize] = match fork {
                Fork::Fulu => fulu,
                Fork::Gloas => gloas,
                fork if fork < Fork::Fulu => 0,
                _ => never,
            };
        }
        spec.blob_schedule = vec![(blobs, 21)];
        let clock = Clock {
            spec,
            genesis_time: 0,
            genesis_validators_root: [0; 32],
        };
        let (fork, _) = clock.fork_id(10);
        let case = format!("Fulu {fulu}, blobs {blobs}, Gloas {gloas}");
        assert_eq!(
            fork.next_version,
            clock.spec.version_of(next_fork),
            "{case}"
        );
        assert_eq!(fork.next_epoch, next_epoch, "{case}");
    }
}
