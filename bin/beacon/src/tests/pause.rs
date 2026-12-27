// The pause of slashings for votes (EIP-8560), as the options and the network's file set it.

use crate::commands::options;

fn end_with(text: &str) -> u64 {
    let arguments = text.split(' ').map(str::to_string).collect();
    options(arguments)
        .unwrap()
        .spec
        .attester_slashings_disabled_epoch
}

#[test]
fn the_pause_is_on_unless_it_is_turned_off() {
    let folder = std::env::temp_dir().join(format!("pause-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let folder = folder.to_str().unwrap();
    let hoodi =
        "PRESET_BASE: 'mainnet'\nGENESIS_FORK_VERSION: 0x10000910\nDEPOSIT_CHAIN_ID: 560048\n";
    std::fs::write(format!("{folder}/config.yaml"), hoodi).unwrap();
    assert_eq!(end_with("node"), 501_248);
    assert_eq!(end_with(&format!("node --network {folder}")), 148_672);
    // Before the network's file and after it.
    for text in [
        "node --disable-eip-8560".to_string(),
        format!("node --disable-eip-8560 --network {folder}"),
        format!("follow --config {folder}/config.yaml --disable-eip-8560"),
    ] {
        assert_eq!(end_with(&text), u64::MAX, "{text}");
    }
    std::fs::remove_dir_all(folder).unwrap();
}
