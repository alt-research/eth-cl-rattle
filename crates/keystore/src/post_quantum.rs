// The keystore of a validator's keys from Izar on: EIP-2335's file, whose secret is the seed
// of its leanXMSS key and that of its tree of secrets for RANDAO, with their public key and
// root, which take hours to make again. The checksum covers all four, so that nobody without
// the password can change one. The file names the key as deposits do, with eight zero bytes
// first, which no BLS key has.
//
// Beside it, a program may keep what `xmss::Key::cache` and `vrf::Tree::cache` write, which
// holds no secret: they are read only with the public key and the root from here.

use crate::keystore::{BadKeystore, Derivation, Keystore, Random};
use crate::scrypt::Cost;
use types::Pubkey;

/// The bytes of a post-quantum public key, and of the root of a tree of secrets.
const PUBLIC: usize = 40;
/// The bytes of a seed.
const SEED: usize = 32;
/// The bytes of all that the keystore holds.
const SECRET: usize = 2 * SEED + 2 * PUBLIC;
const DESCRIPTION: &str = "leanXMSS and VRF seeds";

/// A validator's secrets from Izar on, and what they make. Nothing here is ever printed.
#[derive(Clone, PartialEq, Eq)]
pub struct PqSecrets {
    /// What its leanXMSS key is made from.
    pub key_seed: [u8; SEED],
    /// What its tree of secrets for RANDAO is made from.
    pub vrf_seed: [u8; SEED],
    pub public_key: [u8; PUBLIC],
    pub vrf_root: [u8; PUBLIC],
}

impl PqSecrets {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SECRET);
        out.extend_from_slice(&self.key_seed);
        out.extend_from_slice(&self.vrf_seed);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.vrf_root);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<PqSecrets> {
        let (key_seed, rest) = bytes.split_first_chunk::<SEED>()?;
        let (vrf_seed, rest) = rest.split_first_chunk::<SEED>()?;
        let (public_key, rest) = rest.split_first_chunk::<PUBLIC>()?;
        let (vrf_root, rest) = rest.split_first_chunk::<PUBLIC>()?;
        if !rest.is_empty() {
            return None;
        }
        Some(PqSecrets {
            key_seed: *key_seed,
            vrf_seed: *vrf_seed,
            public_key: *public_key,
            vrf_root: *vrf_root,
        })
    }
}

/// How keystores and deposits name a post-quantum key.
pub fn pq_name(public_key: &[u8; PUBLIC]) -> Pubkey {
    let mut name = [0; 48];
    name[8..].copy_from_slice(public_key);
    name
}

/// Whether a keystore's public key is a post-quantum one.
pub fn is_pq(pubkey: &Pubkey) -> bool {
    pubkey[..8] == [0; 8]
}

impl Keystore {
    /// Puts a validator's secrets from Izar on under a password. This needs 256 MiB of
    /// memory with `USUAL_COST`.
    pub fn seal_pq(
        secrets: &PqSecrets,
        password: &str,
        cost: Cost,
        random: &Random,
    ) -> Result<Keystore, BadKeystore> {
        let derivation = Derivation::Scrypt {
            cost,
            salt: random.salt.to_vec(),
        };
        Keystore::seal_pq_with(secrets, password, derivation, random)
    }

    /// The same for any derivation, whose salt counts and not the one in `random`.
    pub fn seal_pq_with(
        secrets: &PqSecrets,
        password: &str,
        derivation: Derivation,
        random: &Random,
    ) -> Result<Keystore, BadKeystore> {
        let name = pq_name(&secrets.public_key);
        let bytes = secrets.to_bytes();
        let mut keystore = Keystore::seal_bytes(&bytes, &name, password, "", derivation, random)?;
        keystore.description = Some(String::from(DESCRIPTION));
        Ok(keystore)
    }

    /// The secrets of a keystore that `seal_pq` made, if the password is right. It has to name
    /// the public key that it holds.
    pub fn open_pq(&self, password: &str) -> Result<PqSecrets, BadKeystore> {
        let Some(name) = self.pubkey.filter(is_pq) else {
            return Err(BadKeystore::Key);
        };
        let bytes = self.open(password)?;
        let secrets = PqSecrets::from_bytes(&bytes).ok_or(BadKeystore::Key)?;
        if pq_name(&secrets.public_key) != name {
            return Err(BadKeystore::Key);
        }
        Ok(secrets)
    }
}
