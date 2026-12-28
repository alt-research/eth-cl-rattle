// The keys, signatures and randomness from Izar on, which stay safe from quantum computers
// (EIP-8530).

use crate::constants::DOMAIN_RANDAO;
use hashes::{Hasher, keccak256, shake256};
use types::{PendingDeposit, PqPubkey, PqSignature, Pubkey, Root, VrfProof, key_in};
use xmss::Signed;

/// What tells apart the numbers that stand in for the keys of those who registered none.
const LEGACY_KEY: u8 = 0;
const LEGACY_VRF_ROOT: u8 = 1;
const LEGACY_DEPOSIT: u8 = 2;

/// How many levels the tree of a validator's secrets has, one leaf for each slot.
const VRF_DEPTH: usize = 32;

/// A signature that still has to be checked.
#[derive(Clone)]
pub struct PqCheck {
    key: PqPubkey,
    message: [u8; 40],
    signature: PqSignature,
}

impl PqCheck {
    pub fn new(key: &PqPubkey, message: &Root, signature: &PqSignature) -> PqCheck {
        PqCheck {
            key: *key,
            message: pad(message),
            signature: signature.clone(),
        }
    }

    pub fn is_right(&self) -> bool {
        xmss::verify(&self.key, &self.message, &self.signature)
    }

    /// Whether each of these is right. Checking a few together takes about a third of the time
    /// that they take one by one.
    pub fn which_are_right(checks: &[&PqCheck]) -> Vec<bool> {
        let mut all = Vec::with_capacity(checks.len());
        for check in checks {
            all.push(Signed {
                public_key: &check.key,
                message: &check.message,
                signature: &check.signature,
            });
        }
        xmss::which_are_right(&all)
    }

    /// Whether all of these are right.
    pub fn are_right(checks: &[PqCheck]) -> bool {
        let mut all = Vec::with_capacity(checks.len());
        for check in checks {
            all.push(check);
        }
        !PqCheck::which_are_right(&all).contains(&false)
    }
}

/// A hash in a place for 40 bytes.
fn pad(hash: &Root) -> [u8; 40] {
    let mut padded = [0; 40];
    padded[..32].copy_from_slice(hash);
    padded
}

/// The key of someone who only has a BLS key. Nobody can sign with it.
pub fn legacy_key(pubkey: &Pubkey) -> PqPubkey {
    let mut message = [LEGACY_KEY; 49];
    message[..48].copy_from_slice(pubkey);
    pad(&keccak256(&message))
}

/// The root of such a validator's secrets, which nobody knows.
pub fn legacy_vrf_root(pubkey: &Pubkey) -> [u8; 40] {
    let mut message = [LEGACY_VRF_ROOT; 49];
    message[..48].copy_from_slice(pubkey);
    pad(&keccak256(&message))
}

/// Whom a deposit is for. One with a BLS key is bound to its withdrawal credentials.
pub(crate) fn deposit_key(pubkey: &Pubkey, credentials: &Root) -> PqPubkey {
    if let Some(key) = key_in(pubkey) {
        return key;
    }
    let mut message = [LEGACY_DEPOSIT; 81];
    message[..48].copy_from_slice(pubkey);
    message[48..80].copy_from_slice(credentials);
    pad(&keccak256(&message))
}

/// The root of the secrets of the validator that a deposit makes.
pub(crate) fn deposit_vrf_root(deposit: &PendingDeposit) -> [u8; 40] {
    if key_in(&deposit.pubkey).is_none() {
        return legacy_vrf_root(&deposit.pubkey);
    }
    let mut root = [0; 40];
    root.copy_from_slice(&deposit.signature[..40]);
    root
}

/// The leaf that stands for the secret of a slot.
fn vrf_leaf(secret: &[u8; 40], slot: u64) -> [u8; 40] {
    let mut message = [0; 56];
    message[..8].copy_from_slice(b"VRF_LEAF");
    message[8..48].copy_from_slice(secret);
    message[48..].copy_from_slice(&slot.to_le_bytes());
    shake256(&message)
}

/// Whether a proof starts with the secret of a slot, of those that a root commits to. The
/// rest is the leaf's path to the root.
pub fn is_vrf_proof(root: &[u8; 40], slot: u64, proof: &VrfProof) -> bool {
    let Some((secret, path)) = proof.split_first() else {
        return false;
    };
    if path.len() != VRF_DEPTH {
        return false;
    }
    let mut node = vrf_leaf(secret, slot);
    let mut index = slot;
    for sibling in path {
        let mut both = [0; 80];
        let (left, right) = if index & 1 == 1 {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        both[..40].copy_from_slice(left);
        both[40..].copy_from_slice(right);
        node = shake256(&both);
        index >>= 1;
    }
    node == *root
}

/// The randomness after a proposer revealed its secret.
pub(crate) fn mix_in(mix: &Root, proof: &VrfProof) -> Root {
    let mut hasher = Hasher::new();
    hasher.update(mix);
    if let Some(secret) = proof.first() {
        hasher.update(secret);
    }
    hasher.update(&DOMAIN_RANDAO);
    hasher.finish()
}
