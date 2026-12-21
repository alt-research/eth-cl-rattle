// A tree of keys from one seed (EIP-2333). Each child comes from its parent by
// way of two Lamport keys, whose hashes would still be safe if the curve weren't.

use crate::hmac::{hkdf_expand, hkdf_extract};
use crate::path::Path;
use bls::{Fr, Ring};
use hashes::{Hasher, sha256};

/// A secret key as a big-endian number, which isn't zero and is below the order
/// of the curve's groups.
pub type Secret = [u8; 32];

/// How many hashes a Lamport key has: as many as HKDF gives.
const PIECES: usize = 255;
/// How many bytes are taken modulo the order. That is 128 bits more than it
/// has, so no key is much more likely than another.
const WIDE: usize = 48;
/// How often to try for a key that isn't zero. Once is enough, but for one seed
/// in 2^255.
const TRIES: usize = 256;

/// The key at the root of the tree. The seed has at least 32 bytes.
pub fn master_key(seed: &[u8]) -> Option<Secret> {
    if seed.len() < 32 {
        return None;
    }
    key_from(seed)
}

/// Child `index` of a key.
pub fn child_key(parent: &Secret, index: u32) -> Option<Secret> {
    key_from(&lamport_root(parent, index))
}

/// The key at a path from the root.
pub fn key_at(seed: &[u8], path: &Path) -> Option<Secret> {
    let mut key = master_key(seed)?;
    for level in &path.levels {
        key = child_key(&key, *level)?;
    }
    Some(key)
}

/// `HKDF_mod_r`, which is also `KeyGen` of the BLS signature standard.
fn key_from(secret: &[u8]) -> Option<Secret> {
    let mut material = secret.to_vec();
    material.push(0);
    let info = [0, WIDE as u8];
    let mut salt = sha256(b"BLS-SIG-KEYGEN-SALT-");
    for _ in 0..TRIES {
        let key = reduce(&hkdf_expand(&hkdf_extract(&salt, &material), &info, WIDE));
        if key != [0; 32] {
            return Some(key);
        }
        salt = sha256(&salt);
    }
    None
}

/// A big-endian number of 48 bytes, modulo the order of the groups.
pub(crate) fn reduce(bytes: &[u8]) -> Secret {
    let mut high = [0; 32];
    let mut low = [0; 32];
    if let Some((first, last)) = bytes.split_at_checked(WIDE - 32) {
        for (to, from) in high[32 - (WIDE - 32)..].iter_mut().zip(first) {
            *to = *from;
        }
        for (to, from) in low.iter_mut().zip(last) {
            *to = *from;
        }
    }
    let half = Fr::from_number(&[0, 0, 1, 0]);
    let shift = half.square();
    let sum = Fr::from_hash(&high).mul(&shift).add(&Fr::from_hash(&low));
    sum.to_bytes()
}

/// The hash of the two Lamport public keys that belong to child `index`.
pub(crate) fn lamport_root(parent: &Secret, index: u32) -> [u8; 32] {
    let mut flipped = *parent;
    for byte in flipped.iter_mut() {
        *byte = !*byte;
    }
    let salt = index.to_be_bytes();
    let mut all = Hasher::new();
    add_lamport_key(&mut all, parent, &salt);
    add_lamport_key(&mut all, &flipped, &salt);
    all.finish()
}

fn add_lamport_key(all: &mut Hasher, secret: &Secret, salt: &[u8; 4]) {
    let pieces = hkdf_expand(&hkdf_extract(salt, secret), &[], 32 * PIECES);
    for piece in pieces.chunks(32) {
        all.update(&sha256(piece));
    }
}
