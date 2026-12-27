use crate::{read, wide_number};
use types::Fork;

/// A network that starts in Electra.
const TO_ELECTRA: &str = "PRESET_BASE: 'mainnet'\nALTAIR_FORK_EPOCH: 0\n\
    BELLATRIX_FORK_EPOCH: 0\nCAPELLA_FORK_EPOCH: 0\nDENEB_FORK_EPOCH: 0\nELECTRA_FORK_EPOCH: 0\n";

#[test]
fn a_file() {
    let text = b"PRESET_BASE: 'minimal'\nGENESIS_FORK_VERSION: 0x00000001\n\
        ALTAIR_FORK_EPOCH: 3\nALTAIR_FORK_VERSION: 0x01000001\n\
        BELLATRIX_FORK_EPOCH: 3\nCAPELLA_FORK_EPOCH: 3\nDENEB_FORK_EPOCH: 3\n\
        ELECTRA_FORK_EPOCH: 3\nFULU_FORK_EPOCH: 4\n\
        TERMINAL_TOTAL_DIFFICULTY: 256\nSECONDS_PER_ETH1_BLOCK: 14\n\
        BLOB_SCHEDULE:\n  - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 15\n";
    let spec = read(text).unwrap();
    assert_eq!(spec.slots_per_epoch, 8);
    assert_eq!(spec.epochs[Fork::Altair.index()], 3);
    assert_eq!(spec.versions[Fork::Altair.index()], [1, 0, 0, 1]);
    assert_eq!(spec.terminal_total_difficulty[..2], [0, 1]);
    assert_eq!(spec.blob_schedule, vec![(5, 15)]);
    assert_eq!(spec.start_of(Fork::Gloas), u64::MAX);
    assert!(read(b"PRESET_BASE: other").is_err() && read(b"{}").is_err());
    assert!(read(b"PRESET_BASE: mainnet\nALTAIR_FORK_EPOCH: x").is_err());
    assert!(read(b"PRESET_BASE: mainnet\nSLOTS_PER_EPOCH: 0").is_err());
}

// The forks of hegota-devnet-0. Its nodes would leave its chain if Izar ever began there.
#[test]
fn a_fork_that_the_file_does_not_plan() {
    let text = "PRESET_BASE: 'mainnet'\nALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0\n\
        CAPELLA_FORK_EPOCH: 0\nDENEB_FORK_EPOCH: 0\nELECTRA_FORK_EPOCH: 0\nFULU_FORK_EPOCH: 0\n\
        GLOAS_FORK_EPOCH: 0\nHEZE_FORK_VERSION: 0x90389525\nHEZE_FORK_EPOCH: 20\n";
    let spec = read(text.as_bytes()).unwrap();
    assert_eq!(spec.start_of(Fork::Izar), u64::MAX);
    assert_eq!(spec.fork_at(19), Fork::Gloas);
    assert_eq!(spec.fork_at(20), Fork::Heze);
    assert_eq!(spec.fork_at(u64::MAX - 1), Fork::Heze);
    let planned = read(format!("{text}IZAR_FORK_EPOCH: 30\n").as_bytes()).unwrap();
    assert_eq!(planned.fork_at(29), Fork::Heze);
    assert_eq!(planned.fork_at(30), Fork::Izar);
}

/// A network that ends in Electra doesn't go into Fulu or Gloas with mainnet.
#[test]
fn nothing_comes_from_mainnet() {
    let spec = read(TO_ELECTRA.as_bytes()).unwrap();
    assert_eq!(spec.fork_at(u64::MAX - 1), Fork::Electra);
    assert_eq!(
        (&spec.blob_schedule, &spec.gas_limit_schedule),
        (&vec![], &vec![])
    );
    let first = b"PRESET_BASE: 'mainnet'\nALTAIR_FORK_EPOCH: 18446744073709551615\n";
    assert_eq!(read(first).unwrap().fork_at(u64::MAX - 1), Fork::Phase0);
    // Fulu can't come before Altair does.
    assert!(read(b"PRESET_BASE: 'mainnet'\nFULU_FORK_EPOCH: 5\n").is_err());
}

/// The entries can be in any order. The specs let no two be of one epoch, and no block have more
/// blobs than commitments fit in.
#[test]
fn schedules() {
    let with = |name: &str, entries: &[(u64, u64)]| {
        let mut text = format!("{TO_ELECTRA}FULU_FORK_EPOCH: 3\nGLOAS_FORK_EPOCH: 5\n{name}:\n");
        let member = if name == "BLOB_SCHEDULE" {
            "MAX_BLOBS_PER_BLOCK"
        } else {
            "GAS_LIMIT"
        };
        for (epoch, limit) in entries {
            text.push_str(&format!("  - EPOCH: {epoch}\n    {member}: {limit}\n"));
        }
        read(text.as_bytes())
    };
    let blobs = |entries: &[(u64, u64)]| with("BLOB_SCHEDULE", entries);
    let spec = blobs(&[(5, 6), (3, 4)]).unwrap();
    assert_eq!(spec.blob_parameters(4), (3, 4));
    assert_eq!(spec.blob_parameters(99), (5, 6));
    assert!(blobs(&[(3, 4096)]).is_ok());
    let never = u64::MAX;
    assert!(blobs(&[(3, 9), (never, 0), (never, 0)]).is_ok());
    // One from before Fulu, which starts at 3. Until then, Electra's limit counts.
    let early = blobs(&[(1, 4), (2, 5)]).unwrap();
    assert_eq!((early.max_blobs(2), early.max_blobs(3)), (9, 5));
    for (wrong, reason) in [
        (blobs(&[(3, 4097)]), "4097 blobs"),
        (blobs(&[(5, 6), (4, 6), (5, 9)]), "epoch 5 has two"),
    ] {
        let error = wrong.unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    let gas = |entries: &[(u64, u64)]| with("GAS_LIMIT_SCHEDULE", entries);
    let spec = gas(&[(6, 200), (5, 100)]).unwrap();
    assert_eq!(spec.scheduled_gas_limit(5), Some(100));
    assert_eq!(spec.scheduled_gas_limit(4), None);
    let twice = gas(&[(5, 1), (5, 2)]).unwrap_err();
    assert!(twice.contains("epoch 5 has two"), "{twice}");
}

/// What a file says can't be lost without a word.
#[test]
fn odd_settings() {
    let base = "PRESET_BASE: 'mainnet'\n";
    let read_with = |more: &str| read(format!("{base}{more}").as_bytes());
    // Files from before SLOT_DURATION_MS.
    assert_eq!(
        read_with("SECONDS_PER_SLOT: 6\n").unwrap().slot_duration_ms,
        6000
    );
    let both = "SECONDS_PER_SLOT: 6\nSLOT_DURATION_MS: 4000\n";
    assert_eq!(read_with(both).unwrap().slot_duration_ms, 4000);
    // Numbers that don't fit, or aren't numbers.
    for wrong in ["18446744073709551616", "12#3", "0x10", "-1"] {
        assert!(read_with(&format!("SHARD_COMMITTEE_PERIOD: {wrong}\n")).is_err());
    }
    // Settings that this client doesn't know can be anything.
    assert!(read_with("CONFIG_NAME: 'mine'\nSOMETHING_NEW: 0x10\n").is_ok());
    // Forks out of order.
    assert!(read_with("ALTAIR_FORK_EPOCH: 5\nBELLATRIX_FORK_EPOCH: 4\n").is_err());
    let in_order = "ALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0\nCAPELLA_FORK_EPOCH: 0\n\
        DENEB_FORK_EPOCH: 0\nELECTRA_FORK_EPOCH: 0\nFULU_FORK_EPOCH: 0\nGLOAS_FORK_EPOCH: 3\n\
        HEZE_FORK_EPOCH: 18446744073709551615\nIZAR_FORK_EPOCH: 18446744073709551615\n";
    assert!(read_with(in_order).is_ok());
}

/// Public networks have the pause of slashings for votes even with a file from before it was
/// planned. Other networks only have it if their file says so.
#[test]
fn the_pause_of_attester_slashings() {
    let end_of = |more: &str| {
        let text = format!("PRESET_BASE: 'mainnet'\n{more}");
        read(text.as_bytes())
            .unwrap()
            .attester_slashings_disabled_epoch
    };
    let mainnet = "CONFIG_NAME: 'mainnet'\nGENESIS_FORK_VERSION: 0x00000000\nDEPOSIT_CHAIN_ID: 1\n";
    let sepolia = "GENESIS_FORK_VERSION: 0x90000069\nDEPOSIT_CHAIN_ID: 11155111\n";
    let hoodi = "GENESIS_FORK_VERSION: 0x10000910\nDEPOSIT_CHAIN_ID: 560048\n";
    let private = "GENESIS_FORK_VERSION: 0x10000038\nDEPOSIT_CHAIN_ID: 3151908\n";
    for (network, epoch) in [
        (mainnet, 501_248),
        (sepolia, 373_880),
        (hoodi, 148_672),
        (private, u64::MAX),
    ] {
        assert_eq!(end_of(network), epoch);
        // What the file says counts, even if that is never.
        for told in [7, u64::MAX] {
            let line = format!("ATTESTER_SLASHINGS_DISABLED_EPOCH: {told}\n");
            assert_eq!(end_of(&format!("{network}{line}")), told);
        }
    }
    let minimal = read(b"PRESET_BASE: 'minimal'\nDEPOSIT_CHAIN_ID: 1\n").unwrap();
    assert_eq!(minimal.attester_slashings_disabled_epoch, u64::MAX);
}

#[test]
fn large_numbers() {
    let most = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(wide_number(most), Ok([255; 32]));
    assert!(wide_number(&format!("{most}0")).is_err() && wide_number("1x").is_err());
}
