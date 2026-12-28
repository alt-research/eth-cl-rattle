// What signs from Izar on: a validator's post-quantum key and its tree of secrets (EIP-8530).
//
// Each message is signed at a leaf that `leaves` has on the disk, which only a `Leaf` shows,
// and a `Leaf` signs one message. What is signed comes from `signing`, as for the old keys. A
// block's RANDAO reveal is the proof of the secret of its slot, from the validator's tree.

use crate::leaves::Leaf;
use crate::signing::Seal;
use hashes::keccak::keccak256;
use types::{DepositData, PqPubkey, Pubkey, Reveal, Root, Seq, Spec, Ssz};

/// Why nothing was signed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unsigned {
    /// The leaf is of another key.
    OtherKey,
    /// The key has no such leaf.
    NoLeaf,
}

/// The bytes that a post-quantum key signs for a signing root: the root and eight zero
/// bytes, as `compute_signing_root` gives them from Izar on.
pub fn message(root: &Root) -> [u8; xmss::MESSAGE] {
    let mut message = [0; xmss::MESSAGE];
    message[..32].copy_from_slice(root);
    message
}

/// What a key signs so that it can be registered for a validator (EIP-8483), to show that who
/// registers it has it: `m0` of `VerifyProofOfPossession`, which binds it to the validator and
/// the chain.
pub fn registration_root(chain_id: u64, validator: &Pubkey, key: &PqPubkey) -> Root {
    let domain = keccak256(b"leanXMSS registration proof of possession v1");
    let mut chain = [0; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    let mut bytes = Vec::with_capacity(152);
    bytes.extend_from_slice(&domain);
    bytes.extend_from_slice(&chain);
    bytes.extend_from_slice(validator);
    bytes.extend_from_slice(key);
    keccak256(&bytes)
}

/// What the validator's withdrawal address sends to the contract of EIP-8483 to register a key
/// and the root of a tree of secrets: 2,394 bytes, with the signature of `registration_root`.
/// Above the threshold, in ETH, the balance is paid out (EIP-8148); zero is the usual one.
pub fn registration(
    validator: &Pubkey,
    key: &PqPubkey,
    vrf_root: &vrf::Node,
    sweep_threshold: u16,
    proof: &Seal,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2394);
    bytes.extend_from_slice(validator);
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(vrf_root);
    bytes.extend_from_slice(&sweep_threshold.to_le_bytes());
    bytes.extend_from_slice(proof.bytes());
    bytes
}

/// The first bytes of a call of `deposit(bytes,bytes,bytes,bytes32)`.
const DEPOSIT: [u8; 4] = [0x22, 0x89, 0x51, 0x18];

/// A number as the execution layer writes it.
fn word(number: u64) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&number.to_be_bytes());
    word
}

/// What goes to the deposit contract together with `gwei` for a validator that starts with a key
/// from Izar on: a call of 420 bytes. No signature is in it, but the root of the tree of secrets.
/// `address` gets what is paid out, as with the threshold in `registration`.
pub fn deposit(
    s: &Spec,
    key: &PqPubkey,
    vrf_root: &vrf::Node,
    address: &[u8; 20],
    sweep_threshold: u16,
    gwei: u64,
) -> Vec<u8> {
    let mut pubkey = [0; 48];
    pubkey[8..].copy_from_slice(key);
    let mut credentials = [0; 32];
    credentials[0] = 2;
    credentials[1..3].copy_from_slice(&sweep_threshold.to_le_bytes());
    credentials[12..].copy_from_slice(address);
    let mut signature = [0; 96];
    signature[..40].copy_from_slice(vrf_root);
    let data = DepositData {
        pubkey,
        withdrawal_credentials: credentials,
        amount: gwei,
        signature,
    };

    // Where the three lists of bytes are, the root, and then each list with its length.
    let mut call = Vec::with_capacity(420);
    call.extend_from_slice(&DEPOSIT);
    call.extend_from_slice(&word(0x80));
    call.extend_from_slice(&word(0xe0));
    call.extend_from_slice(&word(0x120));
    call.extend_from_slice(&data.root(s));
    call.extend_from_slice(&word(48));
    call.extend_from_slice(&pubkey);
    call.extend_from_slice(&[0; 16]);
    call.extend_from_slice(&word(32));
    call.extend_from_slice(&credentials);
    call.extend_from_slice(&word(96));
    call.extend_from_slice(&signature);
    call
}

/// The RANDAO reveal of a block at a slot: the secret of the slot, and its leaf's path to the
/// root of the tree. It needs the part of the tree under the slot again.
pub fn reveal(secrets: &vrf::Tree, slot: u64) -> Option<Reveal> {
    Some(Reveal::Secret(Seq::new(secrets.proof(slot)?)))
}

/// Why a validator's keys from Izar on weren't opened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unopened {
    /// The cache beside the keystore isn't of its key.
    KeyCache,
    /// The cache beside the keystore isn't of its tree of secrets.
    VrfCache,
}

/// What a keystore holds from Izar on: the seeds, and the public key and root that they make.
#[derive(Clone, Copy)]
pub struct Seeds<'a> {
    pub key_seed: &'a [u8; xmss::SEED],
    pub vrf_seed: &'a [u8; vrf::SEED],
    pub public_key: &'a PqPubkey,
    pub vrf_root: &'a vrf::Node,
}

/// The lowest level that a key keeps in memory, which then takes 2.6 MB. What it needs below
/// that is made again every 65,536 signatures.
const KEPT: u32 = 16;

/// A validator's key and tree of secrets, from its keystore, and the caches beside it, which
/// `xmss::Key::cache` and `vrf::Tree::cache` wrote. The caches have to lead to the keystore's
/// key and root: anybody may have written them. `next` is the leaf where the key signs next.
pub fn open_keys(
    seeds: Seeds,
    key_cache: &[u8],
    vrf_cache: &[u8],
    next: u64,
) -> Result<(Signer, vrf::Tree), Unopened> {
    let next = u32::try_from(next).unwrap_or(u32::MAX);
    let key = xmss::Key::from_cache(seeds.key_seed, seeds.public_key, key_cache, KEPT, next);
    let key = key.ok_or(Unopened::KeyCache)?;
    let tree = vrf::Tree::from_cache(seeds.vrf_seed, seeds.vrf_root, vrf_cache);
    let mut signer = Signer::new(key);
    signer.next = next;
    Ok((signer, tree.ok_or(Unopened::VrfCache)?))
}

/// A post-quantum key.
pub struct Signer {
    key: xmss::Key,
    /// The leaf after the last one that signed, for `prepare`.
    next: u32,
}

impl Signer {
    pub fn new(key: xmss::Key) -> Signer {
        Signer { key, next: 0 }
    }

    pub fn public_key(&self) -> PqPubkey {
        self.key.public_key()
    }

    /// How many leaves the key has, which `Leaves::add` needs.
    pub fn leaves(&self) -> u64 {
        self.key.leaves()
    }

    /// Makes the part of the tree that the next leaf needs, if it isn't there yet, so that the
    /// next signature doesn't have to wait for it: some 0.1 seconds after 1,024 signatures, and
    /// some seconds after 65,536. `false` if the key has no more leaves.
    pub fn prepare(&mut self) -> bool {
        self.key.prepare(self.next)
    }

    /// Signs a signing root at a leaf of this key, which the disk has as used.
    pub fn sign(&mut self, leaf: Leaf, root: &Root) -> Result<Seal, Unsigned> {
        if *leaf.key() != self.key.public_key() {
            return Err(Unsigned::OtherKey);
        }
        let index = u32::try_from(leaf.index()).map_err(|_| Unsigned::NoLeaf)?;
        let signature = self.key.sign(index, &message(root));
        let signature = signature.ok_or(Unsigned::NoLeaf)?;
        self.next = index.saturating_add(1);
        Ok(Seal::post_quantum(Seq::new(signature)))
    }
}
