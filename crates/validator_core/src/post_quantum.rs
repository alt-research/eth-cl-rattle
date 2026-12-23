// What a validator or a builder signs from Izar on, with its post-quantum key (EIP-8530).
//
// Each message is signed at a leaf that `leaves` has on the disk, which only a `Leaf` shows,
// and a `Leaf` signs one message. Blocks and votes are signed only with the root that
// slashing protection let through, as `Chain::block` and `Chain::vote` make it. A block's
// RANDAO reveal is the proof of the secret of its slot, from the validator's tree of secrets.
// The signed objects are those of the validator guide and the builder's of Izar.

use crate::leaves::Leaf;
use crate::signing::Chain;
use slashing_protection::Pubkey;
use transition::constants::DOMAIN_BEACON_BUILDER;
use types::network::{
    PayloadAttestationMessage, ProposerPreferences, SignedProposerPreferences, SingleAttestation,
};
use types::{
    AttestationData, BeaconBlock, ExecutionPayloadBid, ExecutionPayloadEnvelope,
    PayloadAttestationData, PqPubkey, PqSignature, Root, Seq, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, VrfProof,
};

/// Why nothing was signed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unsigned {
    /// The leaf is of another key.
    OtherKey,
    /// The key has no such leaf.
    NoLeaf,
    /// The root isn't the one that slashing protection let through.
    NotApproved,
    /// A block's RANDAO reveal isn't the proof of the secret of its slot.
    Reveal,
}

/// The bytes that a post-quantum key signs for a signing root: the root and eight zero
/// bytes, as `compute_signing_root` gives them from Izar on.
pub fn message(root: &Root) -> [u8; xmss::MESSAGE] {
    let mut message = [0; xmss::MESSAGE];
    message[..32].copy_from_slice(root);
    message
}

/// How slashing protection and the requests of deposits name a post-quantum key: eight zero
/// bytes, and then the key.
pub fn protected(key: &PqPubkey) -> Pubkey {
    let mut pubkey = [0; 48];
    pubkey[8..].copy_from_slice(key);
    pubkey
}

/// The RANDAO reveal of a block at a slot: the secret of the slot, and its leaf's path to the
/// root of the tree. It needs the part of the tree under the slot again.
pub fn reveal(secrets: &vrf::Tree, slot: u64) -> Option<VrfProof> {
    Some(Seq::new(secrets.proof(slot)?))
}

/// Why a validator's keys from Izar on weren't opened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unopened {
    /// The cache beside the keystore isn't of its key.
    KeyCache,
    /// The cache beside the keystore isn't of its tree of secrets.
    VrfCache,
}

/// A validator's key and tree of secrets, from the seeds and the public key and root that its
/// keystore holds, and the caches beside it, which `xmss::Key::cache` and `vrf::Tree::cache`
/// wrote. The caches have to lead to that key and that root: anybody may have written them.
pub fn open_keys(
    key_seed: &[u8; xmss::SEED],
    vrf_seed: &[u8; vrf::SEED],
    public_key: &PqPubkey,
    vrf_root: &vrf::Node,
    key_cache: &[u8],
    vrf_cache: &[u8],
) -> Result<(Signer, vrf::Tree), Unopened> {
    let key = xmss::Key::from_cache(key_seed, public_key, key_cache, xmss::PART);
    let key = key.ok_or(Unopened::KeyCache)?;
    let tree = vrf::Tree::from_cache(vrf_seed, vrf_root, vrf_cache).ok_or(Unopened::VrfCache)?;
    Ok((Signer::new(key), tree))
}

/// A post-quantum key, which signs only what the functions below make.
pub struct Signer {
    key: xmss::Key,
}

impl Signer {
    pub fn new(key: xmss::Key) -> Signer {
        Signer { key }
    }

    pub fn public_key(&self) -> PqPubkey {
        self.key.public_key()
    }

    /// How many leaves the key has, which `Leaves::add` needs.
    pub fn leaves(&self) -> u64 {
        self.key.leaves()
    }

    /// Makes the part of the tree that the leaf at `index` needs, which can take a second, ahead
    /// of time. `false` if there is no such leaf.
    pub fn prepare(&mut self, index: u64) -> bool {
        match u32::try_from(index) {
            Ok(index) => self.key.prepare(index),
            Err(_) => false,
        }
    }

    /// Signs a signing root at a leaf of this key, which the disk has as used.
    pub(crate) fn sign(&mut self, leaf: Leaf, root: &Root) -> Result<PqSignature, Unsigned> {
        if *leaf.key() != self.key.public_key() {
            return Err(Unsigned::OtherKey);
        }
        let index = u32::try_from(leaf.index()).map_err(|_| Unsigned::NoLeaf)?;
        let signature = self.key.sign(index, &message(root));
        Ok(Seq::new(signature.ok_or(Unsigned::NoLeaf)?))
    }
}

impl Chain {
    /// A block that slashing protection let through, whose RANDAO reveal is the proposer's.
    pub fn pq_block(
        &self,
        signer: &mut Signer,
        secrets: &vrf::Tree,
        leaf: Leaf,
        block: BeaconBlock,
        approved: &Root,
    ) -> Result<SignedBeaconBlock, Unsigned> {
        let promise = self.block(&protected(&signer.public_key()), &block);
        if promise.signing_root != *approved {
            return Err(Unsigned::NotApproved);
        }
        if reveal(secrets, block.slot).as_ref() != Some(&block.body.vrf_reveal) {
            return Err(Unsigned::Reveal);
        }
        let pq_signature = signer.sign(leaf, approved)?;
        Ok(SignedBeaconBlock {
            message: block,
            signature: [0; 96],
            pq_signature,
        })
    }

    /// A vote that slashing protection let through, as one validator sends it.
    pub fn pq_vote(
        &self,
        signer: &mut Signer,
        leaf: Leaf,
        committee_index: u64,
        attester_index: u64,
        data: AttestationData,
        approved: &Root,
    ) -> Result<SingleAttestation, Unsigned> {
        let promise = self.vote(&protected(&signer.public_key()), &data);
        if promise.signing_root != *approved {
            return Err(Unsigned::NotApproved);
        }
        let pq_signature = signer.sign(leaf, approved)?;
        Ok(SingleAttestation {
            committee_index,
            attester_index,
            data,
            signature: [0; 96],
            pq_signature,
        })
    }

    /// What a member of a payload committee has seen.
    pub fn pq_payload_vote(
        &self,
        signer: &mut Signer,
        leaf: Leaf,
        validator_index: u64,
        data: PayloadAttestationData,
    ) -> Result<PayloadAttestationMessage, Unsigned> {
        let root = *self.payload_vote(&data).signing_root();
        Ok(PayloadAttestationMessage {
            validator_index,
            data,
            signature: [0; 96],
            pq_signature: signer.sign(leaf, &root)?,
        })
    }

    /// What a proposer wants of builders' bids.
    pub fn pq_preferences(
        &self,
        signer: &mut Signer,
        leaf: Leaf,
        preferences: ProposerPreferences,
    ) -> Result<SignedProposerPreferences, Unsigned> {
        let root = *self.preferences(&preferences).signing_root();
        Ok(SignedProposerPreferences {
            message: preferences,
            signature: [0; 96],
            pq_signature: signer.sign(leaf, &root)?,
        })
    }

    /// A builder's bid, signed for the fork of its slot.
    pub fn pq_bid(
        &self,
        signer: &mut Signer,
        leaf: Leaf,
        bid: ExecutionPayloadBid,
    ) -> Result<SignedExecutionPayloadBid, Unsigned> {
        let root = self.root(&bid, DOMAIN_BEACON_BUILDER, bid.slot);
        Ok(SignedExecutionPayloadBid {
            message: bid,
            signature: [0; 96],
            pq_signature: signer.sign(leaf, &root)?,
        })
    }

    /// A builder's payload, or that of a proposer who builds its own.
    pub fn pq_envelope(
        &self,
        signer: &mut Signer,
        leaf: Leaf,
        envelope: ExecutionPayloadEnvelope,
    ) -> Result<SignedExecutionPayloadEnvelope, Unsigned> {
        let root = *self.payload(&envelope).signing_root();
        Ok(SignedExecutionPayloadEnvelope {
            message: envelope,
            signature: [0; 96],
            pq_signature: signer.sign(leaf, &root)?,
        })
    }
}

/// The bid of a proposer that builds its own payload, which nobody signs: its signature is
/// all zero bytes. It has to bid nothing.
pub fn own_bid(bid: ExecutionPayloadBid) -> Option<SignedExecutionPayloadBid> {
    if bid.value != 0 {
        return None;
    }
    Some(SignedExecutionPayloadBid {
        message: bid,
        signature: [0; 96],
        pq_signature: Seq::new(vec![0; xmss::SIGNATURE]),
    })
}
