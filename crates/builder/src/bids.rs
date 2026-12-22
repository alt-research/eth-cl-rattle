// Whether a builder's bid can go into a block, and whether it is better than the payload of
// the node's own execution client. Any doubt means the node's own payload.

use crate::wei::{Wei, prefers_local};
use transition::signing::{domain, signing_root};
use types::builder::{SignedBuilderBid, SignedValidatorRegistration, ValidatorRegistration};
use types::{Fork, Pubkey, Root, Spec, Ssz};

/// `DOMAIN_APPLICATION_BUILDER` of the builder specs. Registrations and bids are signed for
/// the network, but not for a fork.
pub const DOMAIN_APPLICATION_BUILDER: [u8; 4] = [0, 0, 0, 1];

/// The root of the transactions of a payload that has none. A builder would only take the
/// fees of the withdrawals.
const NO_TRANSACTIONS: Root = [
    0x7f, 0xfe, 0x24, 0x1e, 0xa6, 0x01, 0x87, 0xfd, 0xb0, 0x18, 0x7b, 0xfa, 0x22, 0xde, 0x35, 0xd1,
    0xf9, 0xbe, 0xd7, 0xab, 0x06, 0x1d, 0x94, 0x01, 0xfd, 0x47, 0xe3, 0x4a, 0x54, 0xfb, 0xed, 0xe1,
];

/// What a registration or a bid signs.
pub fn builder_root<T: Ssz>(s: &Spec, message: &T) -> Root {
    let version = s.version_of(Fork::Phase0);
    let domain = domain(s, DOMAIN_APPLICATION_BUILDER, version, [0; 32]);
    signing_root(s, message, &domain)
}

/// Whether a key signed a message for builders.
fn is_signed<T: Ssz>(s: &Spec, message: &T, pubkey: &Pubkey, signature: &[u8; 96]) -> bool {
    let Some(key) = bls::PublicKey::from_bytes(pubkey) else {
        return false;
    };
    bls::verify(&key, &builder_root(s, message), signature)
}

/// Whether the validator itself signed its registration.
pub fn is_registration_signed(s: &Spec, signed: &SignedValidatorRegistration) -> bool {
    let message = &signed.message;
    is_signed(s, message, &message.pubkey, &signed.signature)
}

/// How far a payload's gas limit may move from its parent's. The execution layer wants it
/// to change by less than a 1024th.
pub fn gas_limit_towards(parent: u64, target: u64) -> u64 {
    let step = (parent / 1024).saturating_sub(1);
    let least = parent.saturating_sub(step);
    let most = parent.saturating_add(step);
    target.max(least).min(most)
}

/// What a bid has to be, from the state that the block starts from.
#[derive(Clone, PartialEq)]
pub struct Expected {
    pub fork: Fork,
    pub parent_hash: Root,
    pub prev_randao: Root,
    /// In seconds since 1970.
    pub timestamp: u64,
    /// Zero if the chain of payloads hasn't started.
    pub block_number: u64,
    /// That of the withdrawals that the state wants, from Capella on.
    pub withdrawals_root: Root,
    pub parent_gas_limit: u64,
    pub max_blobs: u64,
    /// What the proposer told builders.
    pub registration: ValidatorRegistration,
    /// The key that has to sign, if the relay's address names one.
    pub relay_pubkey: Option<Pubkey>,
    /// Less than this, in wei, isn't worth the risk that a builder keeps the payload.
    pub min_value: Wei,
}

/// Why a bid can't be taken. A builder that sends any of these doesn't get the block.
pub fn check_bid(
    s: &Spec,
    signed: &SignedBuilderBid,
    expected: &Expected,
) -> Result<(), &'static str> {
    let bid = &signed.message;
    let header = &bid.header;
    if s.fork != expected.fork || !s.has(Fork::Bellatrix) || s.has(Fork::Gloas) {
        return Err("the bid is for another fork");
    }
    if let Some(pubkey) = &expected.relay_pubkey
        && bid.pubkey != *pubkey
    {
        return Err("the bid is signed by another key than the relay's");
    }
    if header.parent_hash != expected.parent_hash {
        return Err("the bid's payload builds on another one");
    }
    if header.block_hash == [0; 32] || header.block_hash == header.parent_hash {
        return Err("the bid's payload has no hash of its own");
    }
    if header.prev_randao != expected.prev_randao {
        return Err("the bid's payload has the wrong randomness");
    }
    if header.timestamp != expected.timestamp {
        return Err("the bid's payload has the wrong time");
    }
    if expected.block_number > 0 && header.block_number != expected.block_number {
        return Err("the bid's payload has the wrong number");
    }
    if s.has(Fork::Capella) && header.withdrawals_root != expected.withdrawals_root {
        return Err("the bid's payload has the wrong withdrawals");
    }
    let wanted = expected.registration.gas_limit;
    if header.gas_limit != gas_limit_towards(expected.parent_gas_limit, wanted) {
        return Err("the bid's payload has another gas limit than the proposer wants");
    }
    if bid.blob_kzg_commitments.len() as u64 > expected.max_blobs {
        return Err("the bid has too many blobs");
    }
    if header.transactions_root == NO_TRANSACTIONS {
        return Err("the bid's payload has no transactions");
    }
    let value = Wei::from_le(&bid.value);
    if value.is_zero() || value.is_less_than(&expected.min_value) {
        return Err("the bid is worth too little");
    }
    if !is_signed(s, bid, &bid.pubkey, &signed.signature) {
        return Err("the bid's signature is wrong");
    }
    Ok(())
}

/// What a node has to choose from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    Local,
    Builder,
}

/// Which payload a block gets, with the boost factor of the Beacon API: the node's own if
/// `local >= boost * (builder / 100)`. So 0 always means the node's own, and 100 the one
/// that pays more, but the node's own if both pay the same. `u64::MAX` means the builder's.
/// If the execution client advises against builders, its own is taken.
pub fn choose(local: &Wei, builder: &Wei, boost: u64, should_override: bool) -> Choice {
    if should_override || boost == 0 {
        return Choice::Local;
    }
    if boost == u64::MAX || !prefers_local(local, builder, boost) {
        return Choice::Builder;
    }
    Choice::Local
}
