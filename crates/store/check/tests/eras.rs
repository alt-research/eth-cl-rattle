// Reads era files that others published, and writes them again. `ERAS` names a folder with
// some, such as those of https://sepolia.era.nimbus.team. Without it, this does nothing.

use std::fs;
use store::era;
use types::{BeaconState, Fork, SignedBeaconBlock, Spec, Ssz};

/// Unpacks Snappy's framed format. It doesn't look at the checksums.
fn unframe(mut framed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let [kind, a, b, c, rest @ ..] = framed {
        let size = u32::from_le_bytes([*a, *b, *c, 0]) as usize;
        let (chunk, after) = rest.split_at(size);
        match kind {
            0 => out.extend(snappy::decompress(&chunk[4..], 1 << 16).unwrap()),
            1 => out.extend_from_slice(&chunk[4..]),
            0xff => assert_eq!(chunk, b"sNaPpY"),
            _ => assert!(*kind >= 0x80),
        }
        framed = after;
    }
    assert!(framed.is_empty());
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The mainnet preset fits all public networks, but the forks come at other times.
fn read<T: Ssz>(bytes: &[u8], fits: impl Fn(&T, &Spec) -> bool) -> (Spec, T) {
    for fork in [
        Fork::Heze,
        Fork::Gloas,
        Fork::Fulu,
        Fork::Electra,
        Fork::Deneb,
        Fork::Capella,
        Fork::Bellatrix,
        Fork::Altair,
        Fork::Phase0,
    ] {
        let spec = Spec::mainnet(fork);
        if let Ok(value) = T::read(&spec, bytes) {
            if fits(&value, &spec) {
                return (spec, value);
            }
        }
    }
    panic!("this is of no fork");
}

#[test]
fn published_files_come_back() {
    let Ok(folder) = std::env::var("ERAS") else {
        return;
    };
    let mut files = 0;
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if !name.ends_with(".era") {
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        let groups = era::read(&bytes).unwrap();
        let [group] = &groups[..] else {
            panic!("{name} has {} groups", groups.len());
        };
        assert!(era::write(group).unwrap() == bytes, "{name} isn't the same");

        // The state has the roots of all blocks before it.
        let ssz = unframe(group.state.framed);
        let (_, state) = read::<BeaconState>(&ssz, |state, s| types::encode(s, state) == ssz);
        assert_eq!(state.slot, group.state.slot);
        for block in &group.blocks {
            let ssz = unframe(block.framed);
            let place = block.slot as usize % state.block_roots.len();
            let wanted = *state.block_roots.get(place).unwrap();
            let (_, signed) =
                read::<SignedBeaconBlock>(&ssz, |signed, s| signed.message.root(s) == wanted);
            assert_eq!(signed.message.slot, block.slot);
        }
        let era = group.state.slot / 8192;
        assert_eq!(group.slots, if era == 0 { 0 } else { 8192 });
        // A file is named after the last historical root, which is that of this period.
        if era == 0 {
            let root = &state.genesis_validators_root;
            let network = name.split('-').next().unwrap();
            assert_eq!(era::file_name(network, era, root), name);
        }
        println!(
            "{name}: {} blocks, a state of {} bytes, {}",
            group.blocks.len(),
            ssz.len(),
            hex(&state.genesis_validators_root[..4])
        );
        files += 1;
    }
    assert!(files > 0);
}
