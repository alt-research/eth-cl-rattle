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

#[test]
fn large_numbers() {
    let most = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(wide_number(most), Ok([255; 32]));
    assert!(wide_number(&format!("{most}0")).is_err() && wide_number("1x").is_err());
}
