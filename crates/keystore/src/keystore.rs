// The file that holds one validator's secret key under a password (EIP-2335).

use crate::aes::aes128_ctr;
use crate::derive::Secret;
use crate::hmac::pbkdf2;
use crate::password::normalize;
use crate::path::with_digit;
use crate::scrypt::{Cost, scrypt};
use bls::SecretKey;
use hashes::Hasher;
use json::Json;
use types::Pubkey;

/// What clients and the deposit CLI use for new files.
pub const USUAL_COST: Cost = Cost {
    n: 1 << 18,
    r: 8,
    p: 1,
};
pub const USUAL_ROUNDS: u32 = 1 << 18;
/// More would take minutes. No tool writes nearly as many.
const MOST_ROUNDS: u32 = 80_000_000;

const VERSION: &str = "4";
/// How many bytes of the derived key count: half of them for the cipher, and
/// half for the checksum.
const KEY_LENGTH: usize = 32;

/// Why a keystore can't be read or opened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadKeystore {
    Json,
    /// A field is missing, or isn't what it has to be.
    Format,
    Version,
    /// It names a function that EIP-2335 doesn't have.
    Function,
    /// The numbers for the key derivation have no meaning, or are so large that
    /// someone may only want to use up memory or time.
    Cost,
    Password,
    /// What it holds isn't a secret key, or belongs to another public key.
    Key,
}

/// How to get from the password to the cipher's key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Derivation {
    Scrypt { cost: Cost, salt: Vec<u8> },
    Pbkdf2 { rounds: u32, salt: Vec<u8> },
}

impl Derivation {
    fn key(&self, password: &str) -> Result<([u8; 16], [u8; 16]), BadKeystore> {
        let password = normalize(password);
        let key = match self {
            Derivation::Scrypt { cost, salt } => {
                scrypt(&password, salt, cost, KEY_LENGTH).ok_or(BadKeystore::Cost)?
            }
            Derivation::Pbkdf2 { rounds, salt } => {
                if *rounds == 0 || *rounds > MOST_ROUNDS {
                    return Err(BadKeystore::Cost);
                }
                pbkdf2(&password, salt, *rounds, KEY_LENGTH)
            }
        };
        match (key.first_chunk::<16>(), key.last_chunk::<16>()) {
            (Some(first), Some(last)) => Ok((*first, *last)),
            _ => Err(BadKeystore::Cost),
        }
    }
}

/// Random bytes for a new keystore. The crates here know no source of them, so
/// the caller brings them. They must never be used twice.
#[derive(Clone)]
pub struct Random {
    pub salt: [u8; 32],
    pub start: [u8; 16],
    pub uuid: [u8; 16],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Keystore {
    pub derivation: Derivation,
    pub checksum: [u8; 32],
    /// Where the cipher's counter starts.
    pub start: [u8; 16],
    /// The secret, encrypted.
    pub message: Vec<u8>,
    /// Not checked before the keystore is opened.
    pub pubkey: Option<Pubkey>,
    /// As it was written, since some tools leave it out or have paths of their
    /// own. The key is just as good.
    pub path: String,
    pub uuid: String,
    pub description: Option<String>,
}

impl Keystore {
    /// Puts a secret key under a password. This needs 256 MiB of memory with
    /// `USUAL_COST`.
    pub fn seal(
        secret: &Secret,
        password: &str,
        path: &str,
        cost: Cost,
        random: &Random,
    ) -> Result<Keystore, BadKeystore> {
        let derivation = Derivation::Scrypt {
            cost,
            salt: random.salt.to_vec(),
        };
        Keystore::seal_with(secret, password, path, derivation, random)
    }

    /// The same for any derivation, whose salt counts and not the one in
    /// `random`.
    pub fn seal_with(
        secret: &Secret,
        password: &str,
        path: &str,
        derivation: Derivation,
        random: &Random,
    ) -> Result<Keystore, BadKeystore> {
        let key = SecretKey::from_bytes(secret).ok_or(BadKeystore::Key)?;
        let pubkey = key.public_key().to_bytes();
        Keystore::seal_bytes(secret, &pubkey, password, path, derivation, random)
    }

    /// Puts any secret under a password, with the public key that it names.
    pub(crate) fn seal_bytes(
        secret: &[u8],
        pubkey: &Pubkey,
        password: &str,
        path: &str,
        derivation: Derivation,
        random: &Random,
    ) -> Result<Keystore, BadKeystore> {
        if normalize(password).is_empty() {
            return Err(BadKeystore::Password);
        }
        let (cipher_key, check_key) = derivation.key(password)?;
        let message = aes128_ctr(&cipher_key, &random.start, secret);
        Ok(Keystore {
            derivation,
            checksum: checksum(&check_key, &message),
            start: random.start,
            message,
            pubkey: Some(*pubkey),
            path: String::from(path),
            uuid: uuid_text(&random.uuid),
            description: None,
        })
    }

    /// The bytes that it holds, if the password is right.
    pub fn open(&self, password: &str) -> Result<Vec<u8>, BadKeystore> {
        let (cipher_key, check_key) = self.derivation.key(password)?;
        if checksum(&check_key, &self.message) != self.checksum {
            return Err(BadKeystore::Password);
        }
        Ok(aes128_ctr(&cipher_key, &self.start, &self.message))
    }

    /// The secret key that it holds. If it names a public key, that has to be
    /// the one that belongs to it.
    pub fn open_key(&self, password: &str) -> Result<Secret, BadKeystore> {
        let bytes = self.open(password)?;
        let secret = Secret::try_from(bytes.as_slice()).map_err(|_| BadKeystore::Key)?;
        let key = SecretKey::from_bytes(&secret).ok_or(BadKeystore::Key)?;
        match &self.pubkey {
            Some(pubkey) if *pubkey != key.public_key().to_bytes() => Err(BadKeystore::Key),
            _ => Ok(secret),
        }
    }

    pub fn from_json(text: &[u8]) -> Result<Keystore, BadKeystore> {
        let file = json::parse(text).map_err(|_| BadKeystore::Json)?;
        match member(&file, "version")? {
            Json::Number(version) if version.as_str() == VERSION => {}
            _ => return Err(BadKeystore::Version),
        }
        let crypto = member(&file, "crypto")?;

        let kdf = member(crypto, "kdf")?;
        if !text_of(member(kdf, "message")?)?.is_empty() {
            return Err(BadKeystore::Format);
        }
        let params = member(kdf, "params")?;
        // A longer key starts with the same bytes, for both functions.
        if (number(member(params, "dklen")?)? as usize) < KEY_LENGTH {
            return Err(BadKeystore::Cost);
        }
        let salt = bytes_of(member(params, "salt")?)?;
        let derivation = match text_of(member(kdf, "function")?)? {
            "scrypt" => {
                let cost = Cost {
                    n: number(member(params, "n")?)?,
                    r: number(member(params, "r")?)?,
                    p: number(member(params, "p")?)?,
                };
                Derivation::Scrypt { cost, salt }
            }
            "pbkdf2" => {
                if text_of(member(params, "prf")?)? != "hmac-sha256" {
                    return Err(BadKeystore::Function);
                }
                let rounds = number(member(params, "c")?)?;
                Derivation::Pbkdf2 { rounds, salt }
            }
            _ => return Err(BadKeystore::Function),
        };

        let check = member(crypto, "checksum")?;
        let cipher = member(crypto, "cipher")?;
        if text_of(member(check, "function")?)? != "sha256"
            || text_of(member(cipher, "function")?)? != "aes-128-ctr"
        {
            return Err(BadKeystore::Function);
        }
        let pubkey = match optional(&file, "pubkey") {
            Some(pubkey) => Some(fixed(pubkey)?),
            None => None,
        };
        // EIP-2335 wants a path, but Prysm wrote files without one.
        let path = match optional(&file, "path") {
            Some(path) => String::from(text_of(path)?),
            None => String::new(),
        };
        let description = match optional(&file, "description") {
            Some(description) => Some(String::from(text_of(description)?)),
            None => None,
        };
        Ok(Keystore {
            derivation,
            checksum: fixed(member(check, "message")?)?,
            start: fixed(member(member(cipher, "params")?, "iv")?)?,
            message: bytes_of(member(cipher, "message")?)?,
            pubkey,
            path,
            uuid: String::from(text_of(member(&file, "uuid")?)?),
            description,
        })
    }

    pub fn to_json(&self) -> String {
        let (function, params) = match &self.derivation {
            Derivation::Scrypt { cost, salt } => (
                "scrypt",
                vec![
                    ("dklen", count(KEY_LENGTH as u32)),
                    ("n", count(cost.n)),
                    ("p", count(cost.p)),
                    ("r", count(cost.r)),
                    ("salt", hex(salt)),
                ],
            ),
            Derivation::Pbkdf2 { rounds, salt } => (
                "pbkdf2",
                vec![
                    ("dklen", count(KEY_LENGTH as u32)),
                    ("c", count(*rounds)),
                    ("prf", string("hmac-sha256")),
                    ("salt", hex(salt)),
                ],
            ),
        };
        let start = vec![("iv", hex(&self.start))];
        let crypto = vec![
            ("kdf", module(function, params, string(""))),
            ("checksum", module("sha256", vec![], hex(&self.checksum))),
            ("cipher", module("aes-128-ctr", start, hex(&self.message))),
        ];
        let mut members = vec![("crypto", object(crypto))];
        if let Some(description) = &self.description {
            members.push(("description", string(description)));
        }
        if let Some(pubkey) = &self.pubkey {
            members.push(("pubkey", hex(pubkey)));
        }
        members.push(("path", string(&self.path)));
        members.push(("uuid", string(&self.uuid)));
        members.push(("version", Json::Number(String::from(VERSION))));
        json::write(&object(members))
    }
}

/// Shows whether the password was right, and nothing about the key.
fn checksum(check_key: &[u8; 16], message: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(check_key);
    hasher.update(message);
    hasher.finish()
}

/// A random UUID, version 4 of RFC 9562.
fn uuid_text(random: &[u8; 16]) -> String {
    let mut bytes = *random;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let mut out = String::new();
    let mut i: u64 = 0;
    for letter in plain_hex(&bytes).chars() {
        if i == 8 || i == 12 || i == 16 || i == 20 {
            out.push('-');
        }
        out.push(letter);
        i = i.saturating_add(1);
    }
    out
}

/// Two digits for each byte, without the `0x` that other files have.
fn plain_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for letter in json::to_hex(bytes).chars().skip(2) {
        out.push(letter);
    }
    out
}

fn hex(bytes: &[u8]) -> Json {
    Json::Text(plain_hex(bytes))
}

fn string(text: &str) -> Json {
    Json::Text(String::from(text))
}

fn count(number: u32) -> Json {
    Json::Number(number.to_string())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    let mut out = Vec::with_capacity(members.len());
    for (name, member) in members {
        out.push((String::from(name), member));
    }
    Json::Object(out)
}

fn module(function: &str, params: Vec<(&str, Json)>, message: Json) -> Json {
    object(vec![
        ("function", string(function)),
        ("params", object(params)),
        ("message", message),
    ])
}

fn member<'a>(value: &'a Json, name: &str) -> Result<&'a Json, BadKeystore> {
    value.get(name).ok_or(BadKeystore::Format)
}

/// A member that may be missing, or null.
fn optional<'a>(value: &'a Json, name: &str) -> Option<&'a Json> {
    match value.get(name) {
        Some(member) if !member.is_null() => Some(member),
        _ => None,
    }
}

fn text_of(value: &Json) -> Result<&str, BadKeystore> {
    value.text().ok_or(BadKeystore::Format)
}

fn bytes_of(value: &Json) -> Result<Vec<u8>, BadKeystore> {
    value.bytes().ok_or(BadKeystore::Format)
}

fn fixed<const N: usize>(value: &Json) -> Result<[u8; N], BadKeystore> {
    let bytes = bytes_of(value)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| BadKeystore::Format)
}

fn number(value: &Json) -> Result<u32, BadKeystore> {
    let digits = match value {
        Json::Number(digits) => digits.as_bytes(),
        _ => return Err(BadKeystore::Format),
    };
    let mut number = 0;
    for digit in digits {
        // A number too large for 32 bits is also too large to try.
        number = with_digit(number, *digit).ok_or(BadKeystore::Format)?;
    }
    Ok(number)
}
