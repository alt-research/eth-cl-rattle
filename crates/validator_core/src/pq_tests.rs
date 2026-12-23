// What validators and builders sign from Izar on: the same as the consensus specs' code.

use crate::leaves::{LEAVES, Leaf, Leaves, Origin};
use crate::post_quantum::{
    Signer, Unopened, Unsigned, message, open_keys, own_bid, protected, reveal,
};
use crate::signing::Chain;
use hashes::sha256;
use std::collections::HashMap;
use transition::constants::DOMAIN_BEACON_BUILDER;
use types::network::{ProposerPreferences, SingleAttestation};
use types::{
    AttestationData, BeaconBlock, ExecutionPayloadBid, ExecutionPayloadEnvelope, Fork,
    PayloadAttestationData, PqPubkey, Seq, SignedBeaconBlock, SignedExecutionPayloadBid, Spec, Ssz,
};

/// The minimal network, with Izar from the start, as the specs' code signed for.
fn chain() -> Chain {
    let mut spec = Spec::minimal(Fork::Izar);
    spec.epochs = [0; 10];
    let mut genesis_validators_root = [0; 32];
    for (i, byte) in genesis_validators_root.iter_mut().enumerate() {
        *byte = i as u8;
    }
    Chain {
        spec,
        genesis_validators_root,
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The key of a test of the specs, whose seed is a number, with 1024 leaves.
fn test_key(number: u64) -> xmss::Key {
    let mut seed = [0; 32];
    seed[24..].copy_from_slice(&number.to_be_bytes());
    xmss::Key::generate(&seed, 10).unwrap()
}

/// The leaf at `index` of a key, from a counter of its own.
fn leaf(key: &PqPubkey, index: u64) -> Leaf {
    let (mut leaves, _) = Leaves::open(None, &[0; 32], &[], 0).unwrap();
    let write = leaves.add(key, LEAVES, Origin::From(index)).unwrap();
    leaves.written(write);
    let write = leaves.take(&[*key]);
    leaves.written(write).pop().unwrap().unwrap()
}

#[test]
fn signatures_are_the_specs() {
    let chain = chain();
    let s = chain.spec.clone();
    let mut signers: HashMap<u64, Signer> = HashMap::new();
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let text = include_str!("signatures.txt");
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let words: Vec<&str> = line.split(' ').collect();
        let number: u64 = words[1].parse().unwrap();
        let index: u64 = words[2].parse().unwrap();
        let ssz = bytes(words[3]);
        let signer = signers
            .entry(number)
            .or_insert_with(|| Signer::new(test_key(number)));
        let key = signer.public_key();
        let at = leaf(&key, index);
        let (root, signature) = match words[0] {
            "block" => {
                let block = BeaconBlock::read(&s, &ssz).unwrap();
                let root = chain.block(&protected(&key), &block).signing_root;
                (root, signer.sign(at, &root).unwrap())
            }
            "vote" => {
                let data = AttestationData::read(&s, &ssz).unwrap();
                let root = chain.vote(&protected(&key), &data).signing_root;
                let vote = chain.pq_vote(signer, at, 2, 9, data, &root).unwrap();
                (root, vote.pq_signature)
            }
            "payload_vote" => {
                let data = PayloadAttestationData::read(&s, &ssz).unwrap();
                let root = *chain.payload_vote(&data).signing_root();
                let vote = chain.pq_payload_vote(signer, at, 9, data).unwrap();
                (root, vote.pq_signature)
            }
            "preferences" => {
                let preferences = ProposerPreferences::read(&s, &ssz).unwrap();
                let root = *chain.preferences(&preferences).signing_root();
                let signed = chain.pq_preferences(signer, at, preferences).unwrap();
                (root, signed.pq_signature)
            }
            "bid" => {
                let bid = ExecutionPayloadBid::read(&s, &ssz).unwrap();
                let root = chain.root(&bid, DOMAIN_BEACON_BUILDER, bid.slot);
                (root, chain.pq_bid(signer, at, bid).unwrap().pq_signature)
            }
            "envelope" => {
                let envelope = ExecutionPayloadEnvelope::read(&s, &ssz).unwrap();
                let root = *chain.payload(&envelope).signing_root();
                let signed = chain.pq_envelope(signer, at, envelope).unwrap();
                (root, signed.pq_signature)
            }
            kind => panic!("{kind}"),
        };
        assert_eq!(message(&root).to_vec(), bytes(words[4]), "{line:.60}");
        assert_eq!(sha256(&signature).to_vec(), bytes(words[5]), "{line:.60}");
        assert!(xmss::verify(&key, &message(&root), &signature));
        assert!(transition::PqCheck::new(&key, &root, &signature).is_right());
        let mut changed = signature.to_vec();
        let at = index as usize % changed.len();
        changed[at] ^= 1;
        assert!(!xmss::verify(&key, &message(&root), &changed));
        *kinds.entry(words[0].to_string()).or_default() += 1;
    }
    assert_eq!(kinds.len(), 6);
    assert!(kinds.values().all(|count| *count == 6));
}

/// A tree of secrets whose first 65,536 slots are of a seed, and whose other parts are made up,
/// as in the specs' tests: a whole one takes some 10^10 hashes.
fn test_secrets() -> vrf::Tree {
    let seed = [4; 32];
    let mut parts = vec![[7; 40]; vrf::parts(vrf::DEPTH) as usize];
    parts[0] = vrf::part(&seed, vrf::DEPTH, 0).unwrap();
    vrf::Tree::from_parts(&seed, vrf::DEPTH, &parts).unwrap()
}

#[test]
fn a_block_has_the_proposers_reveal() {
    let chain = chain();
    let s = chain.spec.clone();
    let secrets = test_secrets();
    let mut signer = Signer::new(test_key(3));
    let key = signer.public_key();
    let mut block = BeaconBlock::zero(&s);
    block.slot = 77;
    block.proposer_index = 4;
    block.body.vrf_reveal = reveal(&secrets, 77).unwrap();
    assert!(transition::is_vrf_proof(
        &secrets.root(),
        77,
        &block.body.vrf_reveal
    ));
    let approved = chain.block(&protected(&key), &block).signing_root;
    let signed = chain
        .pq_block(
            &mut signer,
            &secrets,
            leaf(&key, 12),
            block.clone(),
            &approved,
        )
        .unwrap();
    assert!(transition::PqCheck::new(&key, &approved, &signed.pq_signature).is_right());
    // It is the same block after it's sent.
    let mut out = Vec::new();
    signed.write(&s, &mut out);
    let read = SignedBeaconBlock::read(&s, &out).unwrap();
    assert!(read == signed);
    assert_eq!(read.pq_signature.len(), xmss::SIGNATURE);
    // Another root, another slot's reveal, or another key's leaf, and nothing is signed.
    let refused = chain.pq_block(
        &mut signer,
        &secrets,
        leaf(&key, 13),
        block.clone(),
        &[9; 32],
    );
    assert_eq!(refused.err(), Some(Unsigned::NotApproved));
    let mut wrong = block.clone();
    wrong.body.vrf_reveal = reveal(&secrets, 78).unwrap();
    let root = chain.block(&protected(&key), &wrong).signing_root;
    let refused = chain.pq_block(&mut signer, &secrets, leaf(&key, 14), wrong, &root);
    assert_eq!(refused.err(), Some(Unsigned::Reveal));
    let refused = chain.pq_block(&mut signer, &secrets, leaf(&[1; 40], 15), block, &approved);
    assert_eq!(refused.err(), Some(Unsigned::OtherKey));
}

#[test]
fn votes_need_their_approved_roots() {
    let chain = chain();
    let s = chain.spec.clone();
    let mut signer = Signer::new(test_key(5));
    let key = signer.public_key();
    let mut data = AttestationData::zero(&s);
    data.slot = 9;
    data.target.epoch = 1;
    let named = protected(&key);
    assert!(named[..8] == [0; 8] && named[8..] == key);
    let approved = chain.vote(&named, &data).signing_root;
    let vote = chain
        .pq_vote(&mut signer, leaf(&key, 0), 1, 30, data, &approved)
        .unwrap();
    let mut out = Vec::new();
    vote.write(&s, &mut out);
    assert!(SingleAttestation::read(&s, &out).unwrap() == vote);
    assert!(xmss::verify(&key, &message(&approved), &vote.pq_signature));
    let mut later = data;
    later.target.epoch = 2;
    let refused = chain.pq_vote(&mut signer, leaf(&key, 1), 1, 30, later, &approved);
    assert_eq!(refused.err(), Some(Unsigned::NotApproved));
    // A key of a test has no leaf 1024.
    let refused = chain.pq_vote(&mut signer, leaf(&key, 1024), 1, 30, data, &approved);
    assert_eq!(refused.err(), Some(Unsigned::NoLeaf));
}

#[test]
fn an_own_bid_is_signed_by_nobody() {
    let s = chain().spec;
    let mut bid = ExecutionPayloadBid::zero(&s);
    bid.slot = 3;
    let signed = own_bid(bid.clone()).unwrap();
    assert!(signed.pq_signature == Seq::new(vec![0; xmss::SIGNATURE]));
    let mut out = Vec::new();
    signed.write(&s, &mut out);
    assert!(SignedExecutionPayloadBid::read(&s, &out).unwrap() == signed);
    bid.value = 1;
    assert!(own_bid(bid).is_none());
}

#[test]
fn keys_open_from_their_caches() {
    let chain = chain();
    let s = chain.spec.clone();
    let mut seed = [0; 32];
    seed[24..].copy_from_slice(&6u64.to_be_bytes());
    let made = test_key(6);
    let public_key = made.public_key();
    let tree = vrf::Tree::generate(&[5; 32], vrf::PART + 1).unwrap();
    let root = tree.root();
    let (key_cache, vrf_cache) = (made.cache(), tree.cache());
    let (mut signer, secrets) =
        open_keys(&seed, &[5; 32], &public_key, &root, &key_cache, &vrf_cache).unwrap();
    assert_eq!((signer.public_key(), signer.leaves()), (public_key, 1024));
    assert_eq!(secrets.root(), root);
    assert!(signer.prepare(1023) && !signer.prepare(1024));
    // It signs as the key that was made whole.
    let data = PayloadAttestationData::zero(&s);
    let ours = chain.pq_payload_vote(&mut signer, leaf(&public_key, 700), 1, data);
    let mut whole = Signer::new(made);
    let theirs = chain.pq_payload_vote(&mut whole, leaf(&public_key, 700), 1, data);
    assert!(ours.unwrap() == theirs.unwrap());
    // Caches that lead elsewhere, or seeds of other keys, are refused.
    let opened = open_keys(&seed, &[5; 32], &[1; 40], &root, &key_cache, &vrf_cache);
    assert_eq!(opened.err(), Some(Unopened::KeyCache));
    let opened = open_keys(
        &[1; 32],
        &[5; 32],
        &public_key,
        &root,
        &key_cache,
        &vrf_cache,
    );
    assert_eq!(opened.err(), Some(Unopened::KeyCache));
    let opened = open_keys(
        &seed,
        &[5; 32],
        &public_key,
        &[1; 40],
        &key_cache,
        &vrf_cache,
    );
    assert_eq!(opened.err(), Some(Unopened::VrfCache));
    let mut changed = vrf_cache.clone();
    changed[20] ^= 1;
    let opened = open_keys(&seed, &[5; 32], &public_key, &root, &key_cache, &changed);
    assert_eq!(opened.err(), Some(Unopened::VrfCache));
}

#[test]
fn a_bid_is_signed_for_the_fork_of_its_slot() {
    let from_start = chain();
    let s = from_start.spec.clone();
    // Heze before epoch 1, and Izar from then on.
    let mut later = chain();
    later.spec.epochs[Fork::Izar as usize] = 1;
    let mut signer = Signer::new(test_key(7));
    let key = signer.public_key();
    let mut bid = ExecutionPayloadBid::zero(&s);
    bid.slot = 8;
    let signed = later
        .pq_bid(&mut signer, leaf(&key, 3), bid.clone())
        .unwrap();
    let root = from_start.root(&bid, DOMAIN_BEACON_BUILDER, 0);
    assert!(xmss::verify(&key, &message(&root), &signed.pq_signature));
    let heze = later.root(&bid, DOMAIN_BEACON_BUILDER, 0);
    assert!(heze != root);
}
