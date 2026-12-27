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

#[test]
fn large_numbers() {
    let most = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(wide_number(most), Ok([255; 32]));
    assert!(wide_number(&format!("{most}0")).is_err() && wide_number("1x").is_err());
}
