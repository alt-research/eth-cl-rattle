// Keys and passwords against files from elsewhere. The crate's README says how to get
// each of them. Without its variable, a test says so and does nothing.

use keystore::{Cost, Keystore, Path, hmac_sha256, key_at, normalize, pbkdf2, scrypt};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn file(name: &str) -> Option<PathBuf> {
    match std::env::var(name) {
        Ok(path) => Some(PathBuf::from(path)),
        Err(_) => {
            println!("{name} isn't set, so nothing was compared");
            None
        }
    }
}

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    json::hex(if text == "-" { "" } else { text }).unwrap()
}

/// Derived keys against OpenSSL's, from `tools/oracle.py`.
#[test]
fn derived_keys() {
    let Some(path) = file("ORACLE") else { return };
    let mut counts = BTreeMap::new();
    for line in fs::read_to_string(path).unwrap().lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        let number = |i: usize| parts[i].parse::<u32>().unwrap();
        let (password, salt, right) = (hex(parts[4]), hex(parts[5]), hex(parts[6]));
        let ours = match parts[0] {
            "hmac" => hmac_sha256(&password, &salt).to_vec(),
            "pbkdf2" => pbkdf2(&password, &salt, number(1), right.len()),
            _ => {
                let (n, r, p) = (number(1), number(2), number(3));
                let cost = Cost { n, r, p };
                scrypt(&password, &salt, &cost, right.len()).unwrap()
            }
        };
        assert_eq!(ours, right, "{line}");
        *counts.entry(parts[0].to_string()).or_insert(0) += 1;
    }
    println!("the same as OpenSSL: {counts:?}");
}

/// Every line of Unicode's NormalizationTest.txt, and each character that isn't in its
/// first part, which has to stay as it is.
#[test]
fn normal_forms() {
    let Some(path) = file("NORMALIZATION") else {
        return;
    };
    let text = |codes: &str| -> String {
        let code = |code| char::from_u32(u32::from_str_radix(code, 16).unwrap()).unwrap();
        codes.split(' ').map(code).collect()
    };
    let without_controls = |text: &str| -> Vec<u8> {
        let kept: String = text.chars().filter(|c| !c.is_control()).collect();
        kept.into_bytes()
    };
    let mut part = String::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    for line in fs::read_to_string(path).unwrap().lines() {
        if line.starts_with('@') {
            part = line[..6].to_string();
        } else if !line.starts_with('#') && !line.is_empty() {
            let columns: Vec<&str> = line.split(';').collect();
            for column in &columns[..5] {
                let ours = normalize(&text(column));
                assert_eq!(ours, without_controls(&text(columns[4])), "{line}");
            }
            if part == "@Part1" {
                seen.insert(text(columns[0]));
            }
            count += 1;
        }
    }
    let mut others = 0;
    for letter in '\0'..=char::MAX {
        let whole = letter.to_string();
        if !seen.contains(&whole) {
            assert_eq!(normalize(&whole), without_controls(&whole));
            others += 1;
        }
    }
    println!("{count} lines in all five forms, and {others} other characters");
}

/// Keystores of a network by ethereum-package: `keys/PUBKEY/voting-keystore.json`,
/// with the passwords in `secrets/PUBKEY`. With `SEED`, the seed of the network's words,
/// each key has to be the one at its number's path.
#[test]
fn network_keystores() {
    let Some(folder) = file("NETWORK_KEYS") else {
        return;
    };
    let mut derived = BTreeMap::new();
    if let Ok(seed) = std::env::var("SEED") {
        for i in 0..256 {
            let key = key_at(&hex(&seed), &Path::signing(i)).unwrap();
            derived.insert(key, i);
        }
    }
    let (mut count, mut known) = (0, 0);
    for entry in fs::read_dir(folder.join("keys")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let text = fs::read(entry.path().join("voting-keystore.json")).unwrap();
        let store = Keystore::from_json(&text).unwrap();
        assert_eq!(store.pubkey.unwrap().to_vec(), hex(&name));
        let password = fs::read_to_string(folder.join("secrets").join(&name)).unwrap();
        let key = store.open_key(&password).unwrap();
        known += derived.contains_key(&key) as usize;
        assert!(derived.is_empty() || derived.contains_key(&key), "{name}");
        let wrong = store.open_key(&format!("{password}x"));
        assert_eq!(wrong, Err(keystore::BadKeystore::Password));
        count += 1;
    }
    println!("{count} keystores opened, {known} of their keys derived from the seed");
}

/// Files of a deposit CLI in a folder, all with the password `PASSWORD`. Each path has to
/// lead to its key from `SEED`.
#[test]
fn deposit_keystores() {
    let Some(folder) = file("DEPOSIT_KEYS") else {
        return;
    };
    let password = std::env::var("PASSWORD").unwrap();
    let seed = std::env::var("SEED").unwrap();
    let mut count = 0;
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if !name.starts_with("keystore") {
            continue;
        }
        let store = Keystore::from_json(&fs::read(&path).unwrap()).unwrap();
        let key = store.open_key(&password).unwrap();
        let way = Path::parse(&store.path).unwrap();
        assert_eq!(key_at(&hex(&seed), &way), Some(key), "{name}");
        count += 1;
    }
    println!("{count} keystores opened, whose keys are at their paths from the seed");
}

/// The file `validators.json` of `lighthouse validator_manager create`, which holds
/// keystores with their passwords. Each path has to lead to its key from `SEED`.
#[test]
fn lighthouse_keystores() {
    let Some(path) = file("LIGHTHOUSE_KEYS") else {
        return;
    };
    let seed = hex(&std::env::var("SEED").unwrap());
    let list = json::parse(&fs::read(path).unwrap()).unwrap();
    for one in list.items() {
        let text = |name| one.get(name).unwrap().text().unwrap();
        let store = Keystore::from_json(text("voting_keystore").as_bytes()).unwrap();
        let key = store.open_key(text("voting_keystore_password")).unwrap();
        let way = Path::parse(&store.path).unwrap();
        assert_eq!(key_at(&seed, &way), Some(key));
        println!("opened {}", store.path);
    }
}

/// Writes keystores to `WRITE_KEYS` for another client to open. The crate's README says how
/// Lighthouse does it.
#[test]
fn written_keystores() {
    let Some(folder) = file("WRITE_KEYS") else {
        return;
    };
    let seed = hex(&std::env::var("SEED").unwrap());
    for i in 0..4u32 {
        let random = keystore::Random {
            salt: hmac_sha256(b"salt", &i.to_be_bytes()),
            start: hmac_sha256(b"start", &i.to_be_bytes())[..16]
                .try_into()
                .unwrap(),
            uuid: hmac_sha256(b"uuid", &i.to_be_bytes())[..16]
                .try_into()
                .unwrap(),
        };
        let way = Path::signing(i);
        let secret = key_at(&seed, &way).unwrap();
        let derivation = if i % 2 == 0 {
            keystore::Derivation::Scrypt {
                cost: keystore::USUAL_COST,
                salt: random.salt.to_vec(),
            }
        } else {
            keystore::Derivation::Pbkdf2 {
                rounds: keystore::USUAL_ROUNDS,
                salt: random.salt.to_vec(),
            }
        };
        let password = "Übung für ﬁve 𝔨eys 한글";
        let store =
            Keystore::seal_with(&secret, password, &way.text(), derivation, &random).unwrap();
        // The deposit CLI's names, which end in a time. Lighthouse looks for them.
        let name = format!("keystore-{}-1.json", way.text().replace('/', "_"));
        fs::write(folder.join(name), store.to_json()).unwrap();
    }
    println!("4 keystores written");
}
