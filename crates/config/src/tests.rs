use crate::{read, wide_number};
use types::Fork;

#[test]
fn a_file() {
    let text = b"PRESET_BASE: 'minimal'\nGENESIS_FORK_VERSION: 0x00000001\n\
        ALTAIR_FORK_EPOCH: 3\nALTAIR_FORK_VERSION: 0x01000001\n\
        TERMINAL_TOTAL_DIFFICULTY: 256\nSECONDS_PER_ETH1_BLOCK: 14\n\
        BLOB_SCHEDULE:\n  - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 15\n";
    let spec = read(text).unwrap();
    assert_eq!(spec.slots_per_epoch, 8);
    assert_eq!(spec.epochs[Fork::Altair.index()], 3);
    assert_eq!(spec.versions[Fork::Altair.index()], [1, 0, 0, 1]);
    assert_eq!(spec.terminal_total_difficulty[..2], [0, 1]);
    assert_eq!(spec.blob_schedule, vec![(5, 15)]);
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

/// The specs take the first of two entries for the same epoch.
#[test]
fn a_schedule_with_an_epoch_twice() {
    let text =
        b"PRESET_BASE: 'mainnet'\nBLOB_SCHEDULE:\n  - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 6\n\
        \x20 - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 9\n  - EPOCH: 3\n    MAX_BLOBS_PER_BLOCK: 4\n";
    let spec = read(text).unwrap();
    assert_eq!(spec.blob_parameters(4), (3, 4));
    assert_eq!(spec.blob_parameters(5), (5, 6));
    assert_eq!(spec.blob_parameters(99), (5, 6));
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

#[test]
fn eip8288_needs_an_explicit_heze_network() {
    let spec = read(b"PRESET_BASE: minimal\nEIP8288: true\n").unwrap();
    assert!(!spec.at(Fork::Gloas).has_8288());
    assert!(spec.at(Fork::Heze).has_8288());
    assert!(
        !read(b"PRESET_BASE: minimal\n")
            .unwrap()
            .at(Fork::Heze)
            .has_8288()
    );
    assert!(read(b"PRESET_BASE: minimal\nEIP8288: perhaps").is_err());
}

#[test]
fn separate_proof_fork_does_not_change_heze_or_izar_versions() {
    let base = "PRESET_BASE: minimal\nALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0\nCAPELLA_FORK_EPOCH: 0\nDENEB_FORK_EPOCH: 0\nELECTRA_FORK_EPOCH: 0\nFULU_FORK_EPOCH: 0\nGLOAS_FORK_EPOCH: 0\nHEZE_FORK_EPOCH: 1\nIZAR_FORK_EPOCH: 4\n";
    let plain = read(base.as_bytes()).unwrap();
    let spec =
        read(format!("{base}EIP8288_FORK_EPOCH: 2\nEIP8288_FORK_VERSION: 0x11223344\n").as_bytes())
            .unwrap();
    assert_eq!(spec.fork_at(1), Fork::Heze);
    assert!(!spec.at(spec.fork_at(1)).has_8288());
    let proof = spec.fork_at(2);
    assert_eq!(proof.name(), "eip8288");
    assert_eq!(spec.start_of(proof), 2);
    assert_eq!(spec.version_of(proof), [17, 34, 51, 68]);
    assert!(spec.at(proof).has_8288());
    assert_eq!(spec.fork_at(4), Fork::Izar);
    assert!(spec.at(Fork::Izar).has_8288());
    assert!(!plain.at(Fork::Izar).has_8288());
    assert_eq!(spec.version_of(Fork::Izar), [9, 0, 0, 1]);
    for extra in [
        "EIP8288_FORK_EPOCH: 0",
        "EIP8288_FORK_EPOCH: 4",
        "EIP8288_FORK_EPOCH: 2\nEIP8288: true",
        "EIP8288_FORK_EPOCH: 2\nEIP8288_FORK_VERSION: 0x08000001",
    ] {
        assert!(read(format!("{base}{extra}").as_bytes()).is_err());
    }
}
