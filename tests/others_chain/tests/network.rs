// What a node's name and the epoch say about its place on the network: the columns that it
// keeps, and the digests of the forks.

use others_chain::*;
use sidecars::{columns_of_group, custody_groups, validators_custody_requirement};
use transition::signing::{domain, fork_digest};
use types::{Fork, Root, Spec};

fn value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_whitespace()
        .filter_map(|part| part.split_once('='))
        .find(|(known, _)| *known == name)
        .map(|(_, value)| value)
}

fn list(line: &str, name: &str) -> Option<Vec<u64>> {
    let list = value(line, name)?;
    if list == "-" {
        return Some(Vec::new());
    }
    Some(list.split(',').map(|item| item.parse().unwrap()).collect())
}

/// What ethlambda has from EthLib, a formal model of the protocol, about custody. A line gives
/// an error where our functions give nothing.
#[test]
fn custody_of_ethlib() {
    let Some(ethlambda) = client("ethlambda") else {
        return;
    };
    let source = text(&ethlambda.join("soundness/ethlib_vectors.txt"));
    let s = &Spec::mainnet(Fork::Fulu);
    let number = |line: &str, name: &str| value(line, name).unwrap().parse::<u64>().unwrap();
    let node = |line: &str| -> Root { root(value(line, "node_id").unwrap()) };
    let mut report = Report::new("ethlambda, custody in EthLib");
    for line in source.lines() {
        let (ours, theirs) = if line.starts_with("custody_groups ") {
            let ours = custody_groups(s, &node(line), number(line, "count"));
            (ours, list(line, "groups"))
        } else if line.starts_with("custody_columns ") {
            (
                columns_of_group(s, number(line, "group")),
                list(line, "columns"),
            )
        } else if line.starts_with("sampling ") {
            let size = number(line, "count").max(s.samples_per_slot);
            let groups = custody_groups(s, &node(line), size);
            let columns = groups.map(|groups| {
                let mut columns = Vec::new();
                for group in groups {
                    columns.extend(columns_of_group(s, group).unwrap());
                }
                columns.sort();
                columns
            });
            if value(line, "error").is_none() {
                assert_eq!(size, number(line, "size"), "{line}");
            }
            (columns, list(line, "columns"))
        } else {
            continue;
        };
        assert!(theirs.is_some() || value(line, "error").is_some(), "{line}");
        report.note(line, same("our list", ours, theirs));
    }
    report.end(36);
}

/// Learned from Teku, Lodestar and Prysm, which has them in `validator_test.go`: how many
/// groups a node with these validators keeps.
#[test]
fn custody_with_validators() {
    let s = &Spec::mainnet(Fork::Fulu);
    let eth = 1_000_000_000;
    let same_balance = |count: usize| vec![32; count];
    let cases: [(u64, Vec<u64>); 16] = [
        // Teku
        (8, vec![31]),
        (8, vec![32]),
        (8, vec![32, 32, 33, 34, 33, 32]),
        (15, same_balance(15)),
        (9, vec![48; 6]),
        (8, vec![48, 48]),
        (128, vec![32, 48, 1024, 2048, 1024]),
        (128, vec![2048, 2048]),
        // Lodestar
        (8, same_balance(2)),
        (10, same_balance(10)),
        (128, same_balance(129)),
        // Prysm
        (8, Vec::new()),
        (9, same_balance(9)),
        (100, same_balance(100)),
        (128, same_balance(128)),
        (128, same_balance(1000)),
    ];
    for (groups, balances) in cases {
        let balances: Vec<u64> = balances.iter().map(|balance| balance * eth).collect();
        assert_eq!(validators_custody_requirement(s, &balances), groups);
    }
}

/// Learned from Teku's `MiscHelpersFuluTest` and Lodestar's tests of its fork digests: each
/// change of the number of blobs has a digest of its own.
#[test]
fn digests() {
    let schedule = [(100, 100), (150, 175), (200, 200), (250, 275), (300, 300)];
    let network = |mut s: Spec, version: [u8; 4], schedule: &[(u64, u64)]| {
        for fork in types::FORKS {
            s.epochs[fork.index()] = match fork {
                Fork::Electra => 9,
                Fork::Fulu => 100,
                fork if fork < Fork::Electra => 0,
                _ => types::FAR_FUTURE,
            };
        }
        s.versions[Fork::Fulu.index()] = version;
        s.max_blobs_per_block_electra = 9;
        s.blob_schedule = schedule.to_vec();
        s
    };
    // The minimal network, as in Teku's test.
    let s = network(Spec::minimal(Fork::Fulu), [6, 0, 0, 1], &schedule);
    for (epoch, digest) in [
        (100, "44a571e8"),
        (101, "44a571e8"),
        (150, "1171afca"),
        (199, "1171afca"),
        (200, "427a30ab"),
        (201, "427a30ab"),
        (250, "d5310ef1"),
        (299, "d5310ef1"),
        (300, "51d229f7"),
        (301, "51d229f7"),
    ] {
        assert_eq!(
            fork_digest(&s, epoch, [0; 32]),
            fixed(digest),
            "epoch {epoch}"
        );
    }
    // Mainnet's preset, as in Lodestar's. It lists the blobs of Electra, too.
    let all = [&[(9, 9)][..], &schedule].concat();
    let s = network(Spec::mainnet(Fork::Fulu), [6, 0, 0, 0], &all);
    for (epoch, digest) in [
        (100, "df67557b"),
        (101, "df67557b"),
        (150, "8ab38b59"),
        (199, "8ab38b59"),
        (200, "d9b81438"),
        (201, "d9b81438"),
        (250, "4ef32a62"),
        (299, "4ef32a62"),
        (300, "ca100d64"),
        (301, "ca100d64"),
    ] {
        assert_eq!(
            fork_digest(&s, epoch, [0; 32]),
            fixed(digest),
            "epoch {epoch}"
        );
    }
    // The order of a schedule doesn't matter.
    let mut s = network(
        Spec::mainnet(Fork::Fulu),
        [6, 0, 0, 0],
        &[(200, 21), (150, 15)],
    );
    for _ in 0..2 {
        for (epoch, limit) in [
            (100, (9, 9)),
            (149, (9, 9)),
            (150, (150, 15)),
            (199, (150, 15)),
            (200, (200, 21)),
        ] {
            assert_eq!(s.blob_parameters(epoch), limit, "epoch {epoch}");
        }
        s.blob_schedule.reverse();
    }

    // Mainnet's own, which its nodes have used.
    let s = Spec::mainnet(Fork::Phase0);
    for (fork, digest) in [
        (Fork::Phase0, "b5303f2a"),
        (Fork::Altair, "afcaaba0"),
        (Fork::Bellatrix, "4a26c58b"),
        (Fork::Capella, "bba4da96"),
        (Fork::Deneb, "6a95a1a9"),
    ] {
        let ours = fork_digest(&s, s.start_of(fork), root(MAINNET));
        assert_eq!(ours, fixed(digest), "{}", fork.name());
    }
    // What deposits are signed under, which no network's root is part of.
    let ours = domain(&s, [3, 0, 0, 0], [0; 4], [0; 32]);
    let theirs = "03000000f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a9";
    assert_eq!(ours, root(theirs));
    // Exits and votes on mainnet since Altair.
    for (purpose, start) in [(4, "04000000"), (1, "01000000")] {
        let ours = domain(&s, [purpose, 0, 0, 0], [1, 0, 0, 0], root(MAINNET));
        let rest = "afcaaba0efab1ca832a15152469bb09bb84641c405171dfa2d3fb45f";
        assert_eq!(ours, root(&format!("{start}{rest}")));
    }
}

/// Learned from Nimbus's `test_fixture_fork_digest.nim`, which has the specs' examples and two
/// devnets, from Prysm's `signing_root_test.go` and from Grandine's `misc.rs`.
#[test]
fn digests_of_other_networks() {
    let set = |mut s: Spec, fork: Fork, epoch: u64, version: &str| {
        s.epochs[fork.index()] = epoch;
        s.versions[fork.index()] = fixed(version);
        s
    };
    let base = || {
        let mut s = from_start(Spec::mainnet(Fork::Electra));
        s.blob_schedule = Vec::new();
        s
    };
    // Other roots, and other versions.
    let mut s = set(base(), Fork::Electra, 9, "05000000");
    s.blob_schedule = vec![
        (300, 300),
        (250, 275),
        (200, 200),
        (150, 175),
        (100, 100),
        (9, 9),
    ];
    for (network, version, digest) in [
        (0, "06000000", "df67557b"),
        (1, "06000000", "fd3aa2a2"),
        (2, "06000000", "80c6bd97"),
        (3, "06000000", "f209fdfc"),
        (0, "06000001", "44a571e8"),
        (0, "07000000", "706f461a"),
        (0, "07000001", "1a3415c2"),
    ] {
        let s = set(s.clone(), Fork::Fulu, 100, version);
        assert_eq!(
            fork_digest(&s, 100, [network; 32]),
            fixed(digest),
            "{digest}"
        );
    }

    let mut s = set(base(), Fork::Fulu, 256, "70937544");
    s.versions[Fork::Electra.index()] = fixed("60937544");
    s.max_blobs_per_block_electra = 9;
    s.blob_schedule = vec![(1584, 20), (1280, 9), (1024, 18), (768, 15), (512, 12)];
    let network = root("d9d36cce7e1e5b021676d15cbc674ec2e02183a98373ca191a3cbcefca479f9b");
    assert_eq!(fork_digest(&s, 256, network), fixed("369f89f7"));

    let s = set(base(), Fork::Fulu, 0, "70000038");
    let mut s = set(s, Fork::Gloas, 1, "80000038");
    s.blob_schedule = vec![(0, 15)];
    let network = root("8488a6ea91e921a17cc3af3a9d79682ef38eb7c39da786e849b31feedd2aba6f");
    assert_eq!(fork_digest(&s, 0, network), fixed("c32b09c1"));
    assert_eq!(fork_digest(&s, 1, network), fixed("f2b514bc"));

    // Before Fulu it is the start of the root of a version and the network.
    for (version, start, digest) in [
        (b"ABCD", b"iop", "695c2647"),
        (b"imna", b"zab", "1c388458"),
        (b"bwrt", b"rdc", "83343888"),
    ] {
        let mut network = [0; 32];
        network[..3].copy_from_slice(start);
        let mut s = Spec::mainnet(Fork::Phase0);
        s.versions[0] = *version;
        assert_eq!(fork_digest(&s, 0, network), fixed(digest));
        let whole = domain(&s, [0; 4], *version, network);
        assert_eq!(whole[4..8], fixed::<4>(digest));
    }
    let s = Spec::minimal(Fork::Phase0);
    let theirs = "0100000018ae4ccbda9538839d79bb18ca09e23e24ae8c1550f56cbb3d84b053";
    assert_eq!(
        domain(&s, [1, 0, 0, 0], [0, 0, 0, 1], [0; 32]),
        root(theirs)
    );
}
