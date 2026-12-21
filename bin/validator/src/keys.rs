// The secret keys, and all that is signed with them.
//
// A key signs two kinds of things only: what `Keeper` has approved, and what is harmless.

use crate::keeper::{Approved, lock};
use crate::threads::both;
use bls::SecretKey;
use keystore::Keystore;
use std::fs::{self, File};
use table::Table;
use types::{Pubkey, Signature};
use validator_core::signing::Harmless;

/// The name of a keystore in a folder of its own, which most clients give it.
const FILE: &str = "voting-keystore.json";

pub struct Keys {
    keys: Table<Pubkey, SecretKey>,
    /// Another program that asks can't use the same keystores.
    _lock: File,
}

/// A keystore and its password. Neither is ever printed.
struct Sealed {
    path: String,
    keystore: Keystore,
    password: String,
}

/// Where a folder says that keystores are: `NAME/voting-keystore.json` or `NAME.json`.
fn find(folder: &str) -> Result<Vec<(String, String)>, String> {
    let told = |error| format!("{folder}: {error}");
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).map_err(told)? {
        let entry = entry.map_err(told)?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(stem) = name.strip_suffix(".json") {
            found.push((format!("{folder}/{name}"), stem.to_string()));
            continue;
        }
        let path = format!("{folder}/{name}/{FILE}");
        if fs::metadata(&path).is_ok() {
            found.push((path, name));
        }
    }
    found.sort();
    Ok(found)
}

fn unseal(sealed: &Sealed) -> Result<(Pubkey, SecretKey), String> {
    let told = |error| format!("{}: {error:?}", sealed.path);
    let secret = sealed.keystore.open_key(&sealed.password).map_err(told)?;
    let Some(key) = SecretKey::from_bytes(&secret) else {
        return Err(format!("{} has no key", sealed.path));
    };
    Ok((key.public_key().to_bytes(), key))
}

type Opened = Vec<Result<(Pubkey, SecretKey), String>>;

/// Opens keystores on up to so many threads. Each takes about a second.
fn unseal_all(sealed: &[Sealed], threads: usize) -> Opened {
    let half = sealed.len() / 2;
    let (Some(left), Some(right)) = (sealed.get(..half), sealed.get(half..)) else {
        return Vec::new();
    };
    if threads < 2 || half == 0 {
        let mut opened = Vec::with_capacity(sealed.len());
        for one in sealed {
            opened.push(unseal(one));
        }
        return opened;
    }
    let (mut opened, more) = both(
        || unseal_all(left, threads / 2),
        || unseal_all(right, threads - threads / 2),
    );
    opened.extend(more);
    opened
}

impl Keys {
    /// Opens all keystores of a folder. The password for `NAME` is in the file `NAME` or
    /// `NAME.txt` of the other folder.
    pub fn open(folder: &str, passwords: &str, threads: usize) -> Result<Keys, String> {
        let file = File::open(folder).map_err(|error| format!("{folder}: {error}"))?;
        let lock = lock(file, folder)?;
        let mut sealed = Vec::new();
        for (path, name) in find(folder)? {
            let text = fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
            let keystore =
                Keystore::from_json(&text).map_err(|error| format!("{path}: {error:?}"))?;
            let password = match fs::read(format!("{passwords}/{name}")) {
                Ok(bytes) => bytes,
                Err(_) => fs::read(format!("{passwords}/{name}.txt"))
                    .map_err(|error| format!("{passwords}/{name}: {error}"))?,
            };
            let Ok(password) = String::from_utf8(password) else {
                return Err(format!("{passwords}/{name} isn't text"));
            };
            sealed.push(Sealed {
                path,
                keystore,
                password: password.trim_end_matches(['\r', '\n']).to_string(),
            });
        }
        let mut keys = Table::new();
        for opened in unseal_all(&sealed, threads) {
            let (pubkey, key) = opened?;
            keys.insert(pubkey, key);
        }
        if keys.is_empty() {
            return Err(format!("{folder} has no keystores"));
        }
        Ok(Keys { keys, _lock: lock })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn has(&self, pubkey: &Pubkey) -> bool {
        self.keys.contains(pubkey)
    }

    pub fn pubkeys(&self) -> Vec<Pubkey> {
        let mut pubkeys = Vec::with_capacity(self.keys.len());
        for (pubkey, _) in self.keys.entries() {
            pubkeys.push(*pubkey);
        }
        pubkeys
    }

    /// Signs a block or a vote. `None` if the key isn't here.
    pub fn sign(&self, approved: &Approved) -> Option<Signature> {
        let key = self.keys.get(approved.pubkey())?;
        Some(key.sign(approved.signing_root()).to_bytes())
    }

    /// Signs anything else.
    pub fn sign_harmless(&self, pubkey: &Pubkey, message: &Harmless) -> Option<Signature> {
        let key = self.keys.get(pubkey)?;
        Some(key.sign(message.signing_root()).to_bytes())
    }
}
