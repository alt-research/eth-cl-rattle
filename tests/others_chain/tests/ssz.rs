// Bytes that other clients' fuzzers found or start from, and tables of values with their
// roots.
//
// A corpus of a fuzzer says nothing about which inputs are valid. Here a few lines for each
// type say it, straight from the SSZ specs and without any of our reading code, so that both
// kinds of mistakes show: reading what is invalid, and refusing what isn't.

use others_chain::*;
use std::collections::HashMap;
use std::path::Path;
use transition::signing::fork_digest;
use types::light::*;
use types::network::*;
use types::{
    Attestation, AttestationData, AttesterSlashing, BeaconBlockHeader, BeaconState, Bits,
    Checkpoint, Deposit, Eth1Data, ExecutionRequests, FORKS, Fork, ForkRecord, IndexedAttestation,
    ProposerSlashing, Root, Seq, Shape, SignedBeaconBlock, SignedBeaconBlockHeader,
    SignedBlsToExecutionChange, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
    SignedVoluntaryExit, Spec, Ssz, Validator,
};

types::shapes! {
    UpTo2(_s) = Shape::List(2);
    UpTo8(_s) = Shape::List(8);
    UpTo16(_s) = Shape::List(16);
    UpTo32(_s) = Shape::List(32);
    UpTo64(_s) = Shape::List(64);
    UpTo128(_s) = Shape::List(128);
    UpTo256(_s) = Shape::List(256);
    UpTo1024(_s) = Shape::List(1024);
    UpTo2048(_s) = Shape::List(2048);
    UpToAMillion(_s) = Shape::List(1 << 20);
    All4(_s) = Shape::Vector(4);
    All32(_s) = Shape::Vector(32);
    All64(_s) = Shape::Vector(64);
    All128(_s) = Shape::Vector(128);
    All512(_s) = Shape::Vector(512);
}

types::container! {
    Pair {
        a: u64;
        b: u64;
    }
}

types::container! {
    ListAndNumber {
        a: Seq<u64, UpTo128>;
        b: u64;
    }
}

types::container! {
    Opaque {
        a: u64;
        b: [u8; 4];
        c: u64;
        d: Root;
    }
}

/// Reads bytes of a type that is no more than a number of bytes with some rule.
fn agrees<T: Ssz>(s: &Spec, bytes: &[u8], is_valid: bool) -> Outcome {
    match read::<T>(s, bytes) {
        Ok(_) if !is_valid => Err("read, but it's invalid".to_string()),
        Err(fault) if is_valid => Err(fault),
        // It must have failed to read, and not have been written in another way.
        Err(fault) if !fault.starts_with("can't be read") => Err(fault),
        _ => Ok(()),
    }
}

/// Whether the last byte ends a list of bits that isn't too long.
fn is_bit_list(bytes: &[u8], limit: usize) -> bool {
    match bytes.last() {
        None | Some(0) => false,
        Some(last) => bytes.len() * 8 - 1 - last.leading_zeros() as usize <= limit,
    }
}

fn is_bit_vector(bytes: &[u8], length: usize) -> bool {
    bytes.len() == length.div_ceil(8) && (length % 8 == 0 || bytes[length / 8] >> (length % 8) == 0)
}

fn is_list(bytes: &[u8], size: usize, limit: usize) -> bool {
    bytes.len() % size == 0 && bytes.len() / size <= limit
}

fn number(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes.try_into().unwrap()) as usize
}

/// Whether bytes are a list of lists of bytes.
fn is_list_of_bytes(bytes: &[u8], limit: usize, longest: usize) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.len() < 4 {
        return false;
    }
    let first = number(&bytes[..4]);
    if first == 0 || first % 4 != 0 || first / 4 > limit || first > bytes.len() {
        return false;
    }
    let mut offsets: Vec<usize> = bytes[..first].chunks(4).map(number).collect();
    offsets.push(bytes.len());
    offsets
        .windows(2)
        .all(|pair| pair[0] <= pair[1] && pair[1] - pair[0] <= longest)
}

/// Whether a container with one part of no fixed size has its only offset right.
fn starts_at(bytes: &[u8], place: usize, fixed: usize) -> bool {
    bytes.len() >= fixed && number(&bytes[place..place + 4]) == fixed
}

/// Runs what a fuzzer has kept for one of its targets. The first byte chooses the type.
fn corpus(lodestar: &Path, name: &str, least: usize, check: impl Fn(u8, &[u8]) -> Outcome) {
    let mut report = Report::new(&format!("Lodestar, corpus {name}"));
    for part in ["cmin", "initial"] {
        let folder = lodestar.join(format!("test/fuzz/corpus/{name}-{part}"));
        if !folder.is_dir() {
            continue;
        }
        for file in files(&folder) {
            // Its targets leave out what has less than two bytes.
            if let [kind, input @ ..] = bytes(&file).as_slice()
                && !input.is_empty()
            {
                report.note(
                    &format!("{part}/{}", others_chain::name(&file)),
                    check(*kind, input),
                );
            }
        }
    }
    report.end(least);
}

#[test]
fn corpora_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let s = &Spec::mainnet(Fork::Phase0);
    corpus(&lodestar, "ssz_basic", 20, |kind, x| match kind % 7 {
        0 => agrees::<bool>(s, x, x.len() == 1 && x[0] < 2),
        1 => agrees::<u8>(s, x, x.len() == 1),
        2 => agrees::<u16>(s, x, x.len() == 2),
        3 => agrees::<[u8; 4]>(s, x, x.len() == 4),
        4 => agrees::<u64>(s, x, x.len() == 8),
        5 => agrees::<[u8; 16]>(s, x, x.len() == 16),
        _ => agrees::<[u8; 32]>(s, x, x.len() == 32),
    });
    corpus(&lodestar, "ssz_bitlist", 20, |kind, x| match kind % 3 {
        0 => agrees::<Bits<UpTo8>>(s, x, is_bit_list(x, 8)),
        1 => agrees::<Bits<UpTo64>>(s, x, is_bit_list(x, 64)),
        _ => agrees::<Bits<UpTo2048>>(s, x, is_bit_list(x, 2048)),
    });
    corpus(&lodestar, "ssz_bitvector", 12, |kind, x| match kind % 4 {
        0 => agrees::<Bits<All4>>(s, x, is_bit_vector(x, 4)),
        1 => agrees::<Bits<All32>>(s, x, is_bit_vector(x, 32)),
        2 => agrees::<Bits<All64>>(s, x, is_bit_vector(x, 64)),
        _ => agrees::<Bits<All512>>(s, x, is_bit_vector(x, 512)),
    });
    corpus(&lodestar, "ssz_bytelist", 12, |kind, x| match kind % 3 {
        0 => agrees::<Seq<u8, UpTo32>>(s, x, x.len() <= 32),
        1 => agrees::<Seq<u8, UpTo256>>(s, x, x.len() <= 256),
        _ => agrees::<Seq<u8, UpTo1024>>(s, x, x.len() <= 1024),
    });
    corpus(&lodestar, "ssz_lists", 45, |kind, x| match kind % 4 {
        0 => agrees::<Seq<u64, UpTo128>>(s, x, is_list(x, 8, 128)),
        1 => agrees::<Seq<[u8; 4], UpTo256>>(s, x, is_list(x, 4, 256)),
        2 => {
            let is_valid = x.len() <= 64 && x.iter().all(|byte| *byte < 2);
            agrees::<Seq<bool, UpTo64>>(s, x, is_valid)
        }
        _ => {
            let is_valid = is_list_of_bytes(x, 16, 256);
            agrees::<Seq<Seq<u8, UpTo256>, UpTo16>>(s, x, is_valid)
        }
    });
    corpus(&lodestar, "ssz_containers", 40, |kind, x| match kind % 8 {
        0 => agrees::<ForkRecord>(s, x, x.len() == 16),
        1 => agrees::<Checkpoint>(s, x, x.len() == 40),
        2 => agrees::<AttestationData>(s, x, x.len() == 128),
        3 => agrees::<Eth1Data>(s, x, x.len() == 72),
        4 => agrees::<BeaconBlockHeader>(s, x, x.len() == 112),
        5 => agrees::<Validator>(s, x, x.len() == 121 && x[88] < 2),
        6 => {
            let is_valid = starts_at(x, 0, 228) && is_bit_list(&x[228..], 2048);
            agrees::<Attestation>(s, x, is_valid)
        }
        _ => {
            let is_valid = starts_at(x, 0, 228) && is_list(&x[228..], 8, 2048);
            agrees::<IndexedAttestation>(s, x, is_valid)
        }
    });
    corpus(&lodestar, "ssz_opaque_roundtrip", 2, |kind, x| {
        match kind % 4 {
            0 => agrees::<Seq<u64, UpToAMillion>>(s, x, is_list(x, 8, 1 << 20)),
            1 => agrees::<Seq<[u8; 4], UpToAMillion>>(s, x, is_list(x, 4, 1 << 20)),
            2 => agrees::<Opaque>(s, x, x.len() == 52),
            // A vector as long as the leaves of its own trees make it.
            _ => Ok(()),
        }
    });
}

/// Blocks of each fork, which its fuzzer starts from. The names say which fork they are of.
#[test]
fn blocks_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let mut report = Report::new("Lodestar, blocks for its fuzzer");
    for file in files(&lodestar.join("test/fuzz/corpus/ssz_signed_block-cmin")) {
        let name = others_chain::name(&file);
        let fork = name.split('-').nth(1).and_then(Fork::from_name);
        let Some(fork) = fork else {
            panic!("no fork in the name {name}");
        };
        let input = &bytes(&file)[1..];
        if fork == Fork::Heze {
            // This one is from when Heze had inclusion lists (EIP-7805) and didn't have the
            // registration of keys (EIP-8483): its bid has two bytes more, and its requests are
            // five lists instead of seven. Lodestar's types of today are like ours.
            let old = SignedBeaconBlock::read(&Spec::mainnet(fork), input);
            report.note(
                &format!("{name}, out of date"),
                ensure(old.is_err(), "it is read"),
            );
            continue;
        }
        let outcome = read::<SignedBeaconBlock>(&Spec::mainnet(fork), input).map(|_| ());
        // With bytes missing or added it must not be read.
        let outcome = outcome.and_then(|()| {
            let s = Spec::mainnet(fork);
            let short = SignedBeaconBlock::read(&s, &input[..100]).is_err();
            ensure(short, "its first 100 bytes are read")
        });
        report.note(&name, outcome);
    }
    report.end(9);
}

/// Keys and signatures. Which ones are valid isn't known, but one that is read has only one
/// way to be written.
#[test]
fn keys_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let one = |input: &[u8]| -> Outcome {
        if let Ok(key) = <[u8; 48]>::try_from(input)
            && let Some(read) = bls::PublicKey::from_bytes(&key)
        {
            return ensure(read.to_bytes() == key, "a key is written in another way");
        }
        if let Ok(signature) = <[u8; 96]>::try_from(input)
            && let Some(read) = bls::Signature::from_bytes(&signature)
        {
            return ensure(
                read.to_bytes() == signature,
                "a signature is written in another way",
            );
        }
        Ok(())
    };
    for (name, size) in [
        ("bls_public_key", 48),
        ("bls_signature", 96),
        ("bls_aggregate_pk", 48),
        ("bls_aggregate_sig", 96),
    ] {
        let mut report = Report::new(&format!("Lodestar, corpus {name}"));
        for file in files(&lodestar.join(format!("test/fuzz/corpus/{name}-cmin"))) {
            let input = bytes(&file);
            let mut outcome = one(&input);
            for part in input
                .chunks(size)
                .chain(input.get(1..).unwrap_or(&[]).chunks(size))
            {
                outcome = outcome.and_then(|()| one(part));
            }
            // Many at once must come to the same as one by one.
            if size == 48 {
                let (keys, _) = input.as_chunks::<48>();
                let all = bls::PublicKey::from_bytes_all(keys);
                for (key, found) in keys.iter().zip(all) {
                    let alone = bls::PublicKey::from_bytes(key).map(|key| key.to_bytes());
                    outcome = outcome
                        .and_then(|()| same("a key", found.map(|key| key.to_bytes()), alone));
                }
            }
            report.note(&others_chain::name(&file), outcome);
        }
        report.end(9);
    }
}

/// Tables of values and their roots, which stand as text in Lodestar's own tests.
#[test]
fn roots_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let s = &Spec::mainnet(Fork::Phase0);
    let mut report = Report::new("Lodestar, tables of roots");
    let mut table = |file: &str, start: &str, check: &dyn Fn(&[u8]) -> Result<Root, String>| {
        let source = text(&lodestar.join(format!("src/ssz/type/{file}_test.zig")));
        let part = until(after(&source, start), "\n}");
        let encodings = between(part, ".serializedHex = \"", "\"");
        let roots = between(part, ".rootHex = \"", "\"");
        assert!(
            !encodings.is_empty() && encodings.len() == roots.len(),
            "{start}"
        );
        for (encoding, expected) in encodings.iter().zip(roots) {
            let outcome = check(&hex(encoding))
                .and_then(|ours| same("the root", json::to_hex(&ours), expected.to_string()));
            report.note(&format!("{file}, {start}, {encoding}"), outcome);
        }
    };
    fn root_of<T: Ssz>(s: &Spec, input: &[u8]) -> Result<Root, String> {
        read::<T>(s, input).map(|value| value.root(s))
    }
    table("bit_list", "test \"BitListType\"", &|x| {
        root_of::<Bits<UpTo2048>>(s, x)
    });
    table("bit_vector", "test \"BitVectorType of 128", &|x| {
        root_of::<Bits<All128>>(s, x)
    });
    table("bit_vector", "test \"BitVectorType of 512", &|x| {
        root_of::<Bits<All512>>(s, x)
    });
    table("byte_list", "test \"ByteListType\"", &|x| {
        root_of::<Seq<u8, UpTo256>>(s, x)
    });
    table("container", "test \"ContainerType\"", &|x| {
        root_of::<Pair>(s, x)
    });
    table("container", "test \"ContainerType with", &|x| {
        root_of::<ListAndNumber>(s, x)
    });
    table("list", "const testCases", &|x| {
        root_of::<Seq<u64, UpTo128>>(s, x)
    });
    table("list", "test \"ListCompositeType of Root", &|x| {
        root_of::<Seq<Root, UpTo128>>(s, x)
    });
    table("list", "test \"ListCompositeType of Cont", &|x| {
        root_of::<Seq<Pair, UpTo128>>(s, x)
    });
    table("list", "test \"VariableListType of Fixed", &|x| {
        root_of::<Seq<Seq<u16, UpTo2>, UpTo2>>(s, x)
    });
    table("vector", "const testCases", &|x| {
        root_of::<Seq<u64, All4>>(s, x)
    });
    table("vector", "test \"VectorCompositeType of R", &|x| {
        root_of::<Seq<Root, All4>>(s, x)
    });
    table("vector", "test \"VectorCompositeType of C", &|x| {
        root_of::<Seq<Pair, All4>>(s, x)
    });
    report.end(31);
}

/// What one of ethlambda's fuzzers starts from. Learned from its `ssz_roundtrip`: a byte for
/// the type, for some types one for the fork, and then the value.
fn read_for_ethlambda(input: &[u8]) -> Outcome {
    let minimal = |fork: Fork| every_fork(Spec::minimal(fork));
    let (kind, rest) = input.split_first().ok_or("empty")?;
    let kind = kind % 38;
    fn one<T: Ssz>(s: &Spec, bytes: &[u8]) -> Outcome {
        read::<T>(s, bytes).map(|_| ())
    }
    if kind <= 2 || (32..=36).contains(&kind) {
        let (fork, x) = rest.split_first().ok_or("no fork")?;
        let s = &minimal(FORKS[*fork as usize % 8]);
        return match kind {
            0 => one::<SignedBeaconBlock>(s, x),
            1 => one::<BeaconState>(s, x),
            2 => one::<DataColumnSidecar>(s, x),
            32 => one::<LightClientHeader>(s, x),
            33 => one::<LightClientBootstrap>(s, x),
            34 => one::<LightClientUpdate>(s, x),
            35 => one::<LightClientFinalityUpdate>(s, x),
            _ => one::<LightClientOptimisticUpdate>(s, x),
        };
    }
    let (first, electra, gloas) = (
        &minimal(Fork::Capella),
        &minimal(Fork::Electra),
        &minimal(Fork::Gloas),
    );
    match kind {
        3 => one::<BeaconBlockHeader>(first, rest),
        4 => one::<SignedBeaconBlockHeader>(first, rest),
        5 => one::<Attestation>(first, rest),
        6 => one::<Attestation>(electra, rest),
        7 => one::<Attestation>(gloas, rest),
        8 => one::<SingleAttestation>(electra, rest),
        9 => one::<AttesterSlashing>(first, rest),
        10 => one::<AttesterSlashing>(electra, rest),
        11 => one::<AttesterSlashing>(gloas, rest),
        12 => one::<ProposerSlashing>(first, rest),
        13 => one::<SignedVoluntaryExit>(first, rest),
        14 => one::<SignedBlsToExecutionChange>(first, rest),
        15 => one::<SignedExecutionPayloadEnvelope>(gloas, rest),
        16 => one::<SignedExecutionPayloadBid>(gloas, rest),
        17 => one::<SignedProposerPreferences>(gloas, rest),
        18 => one::<PayloadAttestationMessage>(gloas, rest),
        19 => one::<SignedContributionAndProof>(first, rest),
        20 => one::<SyncCommitteeMessage>(first, rest),
        21 => one::<SignedAggregateAndProof>(first, rest),
        22 => one::<SignedAggregateAndProof>(electra, rest),
        23 => one::<SignedAggregateAndProof>(gloas, rest),
        24 => one::<Deposit>(first, rest),
        25 => one::<ExecutionRequests>(electra, rest),
        26 => one::<reqresp::StatusV1>(first, rest),
        27 => one::<reqresp::StatusV2>(first, rest),
        29 => one::<reqresp::MetaDataV2>(first, rest),
        30 => one::<reqresp::MetaDataV3>(first, rest),
        31 => one::<Checkpoint>(first, rest),
        37 => updates(&minimal(Fork::Phase0), rest),
        other => Err(format!("kind {other} isn't known here")),
    }
}

/// Updates as the Beacon API gives them: each has a length and a digest first.
fn updates(s: &Spec, mut rest: &[u8]) -> Outcome {
    let mut forks = HashMap::new();
    for fork in &FORKS[..8] {
        forks.insert(fork_digest(s, s.start_of(*fork), [0; 32]), *fork);
    }
    let mut count = 0;
    while !rest.is_empty() {
        let (length, after) = rest.split_at_checked(8).ok_or("no whole length")?;
        let length = u64::from_le_bytes(length.try_into().unwrap());
        let length = usize::try_from(length).map_err(|_| "too long")?;
        let (chunk, after) = after.split_at_checked(length).ok_or("no whole update")?;
        let (digest, update) = chunk.split_at_checked(4).ok_or("no digest")?;
        let digest: [u8; 4] = digest.try_into().unwrap();
        let fork = forks.get(&digest).ok_or("an unknown digest")?;
        read::<LightClientUpdate>(&s.at(*fork), update)?;
        count += 1;
        rest = after;
    }
    ensure((1..=128).contains(&count), "no updates, or too many")
}

#[test]
fn corpus_of_ethlambda() {
    let Some(ethlambda) = client("ethlambda") else {
        return;
    };
    // Its `generate_corpus` says which ones have to be read.
    let valid = [
        "phase0-block",
        "electra-block",
        "voluntary-exit",
        "phase0-state",
        "fulu-state",
        "light-client-header-fulu",
        "light-client-bootstrap-altair",
        "light-client-update-electra",
        "light-client-update-gloas",
        "light-client-finality-update-deneb",
        "light-client-optimistic-update-bellatrix",
        "light-client-updates-two-forks",
    ];
    let invalid = [
        "empty",
        "phase0-block-truncated",
        "light-client-header-bad-offset",
        "light-client-bootstrap-short-branch",
        "light-client-update-wrong-schema",
        "light-client-updates-none",
        "light-client-updates-context-only",
        "light-client-updates-trailing-byte",
        "light-client-updates-zero-length",
        "light-client-updates-max-length",
        "light-client-updates-129-chunks",
    ];
    let mut report = Report::new("ethlambda, SSZ");
    let folder = ethlambda.join("fuzz/corpus/ssz_roundtrip");
    let count = files(&folder).len();
    report.note(
        "files",
        same("their number", count, valid.len() + invalid.len()),
    );
    for name in valid {
        report.note(name, read_for_ethlambda(&bytes(&folder.join(name))));
    }
    for name in invalid {
        let outcome = read_for_ethlambda(&bytes(&folder.join(name)));
        if let Err(fault) = &outcome {
            println!("  {name}: {fault}");
        }
        report.note(name, ensure(outcome.is_err(), "read, but it's invalid"));
    }
    report.end(24);
}
