// Signs messages that a slasher has to find, with a key of a private test network:
//
//     conflicts CONFIG ROOT KEYSTORE PASSWORD_FILE pubkey
//     conflicts CONFIG ROOT KEYSTORE PASSWORD_FILE vote SLOT INDEX BLOCK SOURCE ROOT TARGET ROOT
//     conflicts CONFIG ROOT KEYSTORE PASSWORD_FILE randao SLOT
//     conflicts CONFIG ROOT KEYSTORE PASSWORD_FILE block FILE
//
// CONFIG is the network's config.yaml and ROOT its genesis validators root. It prints the
// public key, or the signature of a vote, of a slot's epoch for RANDAO, or of a block that
// FILE has in SSZ, all in hexadecimal. It has no slashing protection: it signs whatever it
// is asked to, so it refuses the keys of the public networks. Never give it those.
// `tools/check_slasher.py` asks it for votes and blocks that conflict.

use bls::SecretKey;
use json::{hex, to_hex};
use keystore::Keystore;
use std::process::ExitCode;
use types::{AttestationData, BeaconBlock, Checkpoint, Root, Spec, Ssz};
use validator_core::signing::Chain;

/// The genesis validators roots of public networks: mainnet, Sepolia, Holesky, Hoodi,
/// Gnosis, Chiado and LUKSO.
const PUBLIC_ROOTS: [&str; 7] = [
    "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
    "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
    "9143aa7c615a7f7115e2b6aac319c03529df8242ae705fba9df39b79c59fa8b1",
    "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f",
    "f5dcb5564e829aab27264b9becd5dfaa017085611224cb3036f573368dbb9d47",
    "9d642dac73058fbf39c0ae41ab1e34e4d889043cb199851ded7095bc99eb4c1e",
    "a27edd68cde5c396f499157945d062a010308ce5ed5719a6b1e12ad2a51b97e6",
];

/// Their chain ids, in the same order.
const PUBLIC_CHAINS: [u64; 7] = [1, 11155111, 17000, 560048, 100, 10200, 42];

/// Their names in config.yaml.
const PUBLIC_NAMES: [&str; 7] = [
    "mainnet", "sepolia", "holesky", "hoodi", "gnosis", "chiado", "lukso",
];

fn bytes32(text: &str) -> Result<Root, String> {
    let bytes = hex(text).ok_or_else(|| format!("{text} isn't hexadecimal"))?;
    match bytes.first_chunk::<32>() {
        Some(root) if bytes.len() == 32 => Ok(*root),
        _ => Err(format!("{text} isn't 32 bytes")),
    }
}

fn number(text: &str) -> Result<u64, String> {
    text.parse().map_err(|_| format!("{text} isn't a number"))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("{path}: {error}"))
}

/// The network, unless it is a public one.
fn private_network(config: &str, root: &str) -> Result<Chain, String> {
    let text = read(config)?;
    let spec: Spec = config::read(&text).map_err(|error| format!("{config}: {error}"))?;
    let genesis_validators_root = bytes32(root)?;
    let digits = to_hex(&genesis_validators_root);
    let is_public_root = PUBLIC_ROOTS
        .iter()
        .any(|public| digits.strip_prefix("0x") == Some(public));
    let names = String::from_utf8_lossy(&text)
        .to_lowercase()
        .replace(['\'', '"'], "");
    let is_public_name = PUBLIC_NAMES
        .iter()
        .any(|name| names.contains(&format!("config_name: {name}")));
    let is_public_chain = PUBLIC_CHAINS.contains(&spec.deposit_chain_id);
    if is_public_root || is_public_name || is_public_chain {
        return Err("this is a public network: nothing is signed".to_string());
    }
    Ok(Chain {
        spec,
        genesis_validators_root,
    })
}

fn key(keystore: &str, password_file: &str) -> Result<SecretKey, String> {
    let keystore =
        Keystore::from_json(&read(keystore)?).map_err(|error| format!("{keystore}: {error:?}"))?;
    let password = String::from_utf8(read(password_file)?)
        .map_err(|_| format!("{password_file} isn't text"))?;
    let secret = keystore
        .open_key(password.trim_end_matches(['\n', '\r']))
        .map_err(|error| format!("{password_file}: {error:?}"))?;
    SecretKey::from_bytes(&secret).ok_or_else(|| "the keystore has no key".to_string())
}

fn checkpoint(epoch: &str, root: &str) -> Result<Checkpoint, String> {
    Ok(Checkpoint {
        epoch: number(epoch)?,
        root: bytes32(root)?,
    })
}

fn run(arguments: &[String]) -> Result<String, String> {
    let [config, root, keystore, password_file, what, rest @ ..] = arguments else {
        return Err(
            "usage: conflicts CONFIG ROOT KEYSTORE PASSWORD_FILE pubkey|vote|randao|block ..."
                .to_string(),
        );
    };
    let chain = private_network(config, root)?;
    let secret = key(keystore, password_file)?;
    let pubkey = secret.public_key().to_bytes();
    let signing_root = match (what.as_str(), rest) {
        ("pubkey", []) => return Ok(to_hex(&pubkey)),
        ("vote", [slot, index, block, source, source_root, target, target_root]) => {
            let data = AttestationData {
                slot: number(slot)?,
                index: number(index)?,
                beacon_block_root: bytes32(block)?,
                source: checkpoint(source, source_root)?,
                target: checkpoint(target, target_root)?,
            };
            chain.vote(&pubkey, &data).signing_root
        }
        ("randao", [slot]) => *chain.randao(number(slot)?).signing_root(),
        ("block", [path]) => {
            let bytes = read(path)?;
            let slot = match bytes.first_chunk::<8>() {
                Some(slot) => u64::from_le_bytes(*slot),
                None => return Err(format!("{path} is too short")),
            };
            let s = chain.spec_at(slot);
            let block = BeaconBlock::read(&s, &bytes)
                .map_err(|_| format!("{path} isn't a block of slot {slot}"))?;
            chain.block(&pubkey, &block).signing_root
        }
        _ => return Err(format!("{what} has the wrong arguments")),
    };
    Ok(to_hex(&secret.sign(&signing_root).to_bytes()))
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("conflicts: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder() -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("conflicts-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn public_networks_are_refused() {
        let folder = folder();
        let path = folder.join("config.yaml");
        let path = path.to_str().unwrap();
        let private = format!("0x{}", "ab".repeat(32));
        std::fs::write(path, "PRESET_BASE: 'mainnet'\nDEPOSIT_CHAIN_ID: 3151908\n").unwrap();
        assert!(private_network(path, &private).is_ok());
        for root in PUBLIC_ROOTS {
            assert!(private_network(path, &format!("0x{root}")).is_err());
        }
        std::fs::write(path, "PRESET_BASE: 'mainnet'\nDEPOSIT_CHAIN_ID: 560048\n").unwrap();
        assert!(private_network(path, &private).is_err());
        std::fs::write(path, "CONFIG_NAME: 'sepolia'\nDEPOSIT_CHAIN_ID: 3151908\n").unwrap();
        assert!(private_network(path, &private).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
