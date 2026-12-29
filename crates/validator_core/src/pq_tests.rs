// What validators and builders sign from Izar on: the same as the consensus specs' code.

use crate::answers::BlockDuty;
use crate::checks::{Contents, check_block};
use crate::leaves::{LEAVES, Leaf, Leaves, Origin};
use crate::post_quantum::{
    Seeds, Signer, Unopened, Unsigned, deposit, message, open_keys, registration,
    registration_root, reveal,
};
use crate::signing::{Chain, Message, Seal};
use hashes::sha256;
use std::collections::HashMap;
use types::network::{ProposerPreferences, SingleAttestation};
use types::{
    AttestationData, BeaconBlock, ExecutionPayloadEnvelope, Fork, PayloadAttestationData, PqPubkey,
    Reveal, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz, as_pubkey, encode,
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
        let named = as_pubkey(&key);
        let root = match words[0] {
            "block" => {
                let block = BeaconBlock::read(&s, &ssz).unwrap();
                chain.block(&named, &block).signing_root
            }
            "vote" => {
                let data = AttestationData::read(&s, &ssz).unwrap();
                chain.vote(&named, &data).signing_root
            }
            "payload_vote" => {
                let data = PayloadAttestationData::read(&s, &ssz).unwrap();
                *chain.payload_vote(&data).signing_root()
            }
            "preferences" => {
                let preferences = ProposerPreferences::read(&s, &ssz).unwrap();
                *chain.preferences(&preferences).signing_root()
            }
            "envelope" => {
                let envelope = ExecutionPayloadEnvelope::read(&s, &ssz).unwrap();
                *chain.payload(&envelope).signing_root()
            }
            // Only builders sign these.
            "bid" => continue,
            kind => panic!("{kind}"),
        };
        let seal = signer.sign(leaf(&key, index), &root).unwrap();
        let signature = seal.pq_signature;
        assert!(seal.signature == [0; 96]);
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
    assert_eq!(kinds.len(), 5);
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

/// Parts in SSZ, each of which has its place in front.
fn join(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut place = 4 * parts.len();
    for part in parts {
        out.extend_from_slice(&(place as u32).to_le_bytes());
        place += part.len();
    }
    out.extend(parts.concat());
    out
}

#[test]
fn a_block_has_the_proposers_reveal() {
    let chain = chain();
    let s = chain.spec.clone();
    let secrets = test_secrets();
    let mut signer = Signer::new(test_key(3));
    let key = signer.public_key();
    let wanted = reveal(&secrets, 77).unwrap();
    let Reveal::Secret(proof) = &wanted else {
        panic!("it's a signature");
    };
    assert!(transition::is_vrf_proof(&secrets.root(), 77, proof));
    let mut envelope = ExecutionPayloadEnvelope::zero(&s);
    envelope.payload.slot_number = 77;
    envelope.builder_index = u64::MAX;
    let mut block = BeaconBlock::zero(&s);
    block.slot = 77;
    block.proposer_index = 4;
    block.body.vrf_reveal = proof.clone();
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.builder_index = u64::MAX;
    bid.execution_requests_root = envelope.execution_requests.root(&s);
    envelope.beacon_block_root = block.root(&s);

    // As a node gives it, with a proof and a blob.
    let sent = join(&[
        &encode(&s, &block),
        &encode(&s, &envelope),
        &[1; 48],
        &[2; 99],
    ]);
    let contents = Contents::read(&s, &sent).unwrap();
    let duty = BlockDuty {
        pubkey: as_pubkey(&key),
        validator_index: 4,
        slot: 77,
    };
    let check = |reveal: &Reveal| check_block(&s, &contents, &duty, reveal, &[0; 20]);
    assert_eq!(check(&wanted), Ok(()));
    // Another slot's secret, or a signature, isn't what was asked for.
    assert!(check(&reveal(&secrets, 78).unwrap()).is_err());
    let mut changed = proof.clone();
    changed[32][39] ^= 1;
    assert!(check(&Reveal::Secret(changed)).is_err());

    let root = chain.block(&as_pubkey(&key), &contents.block).signing_root;
    let seal = signer.sign(leaf(&key, 12), &root).unwrap();
    let signed = SignedBeaconBlock::read(&s, &contents.signed(&seal)).unwrap();
    assert!(signed.message == block && signed.pq_signature == seal.pq_signature);
    assert!(transition::PqCheck::new(&key, &root, &signed.pq_signature).is_right());

    let root = *chain.payload(&envelope).signing_root();
    let seal = signer.sign(leaf(&key, 13), &root).unwrap();
    let sent = contents.signed_payload(&seal);
    let place = |i: usize| u32::from_le_bytes(sent[4 * i..4 * i + 4].try_into().unwrap()) as usize;
    let signed = SignedExecutionPayloadEnvelope::read(&s, &sent[place(0)..place(1)]).unwrap();
    assert!(signed.message == envelope && signed.pq_signature == seal.pq_signature);
    assert_eq!(sent[place(1)..place(2)], [1; 48]);
    assert_eq!(sent[place(2)..], [2; 99]);
}

#[test]
fn a_key_signs_only_at_its_own_leaves() {
    let chain = chain();
    let s = chain.spec.clone();
    let mut signer = Signer::new(test_key(5));
    let key = signer.public_key();
    let mut data = AttestationData::zero(&s);
    data.slot = 9;
    data.target.epoch = 1;
    let named = as_pubkey(&key);
    assert!(named[..8] == [0; 8] && named[8..] == key);
    let root = chain.vote(&named, &data).signing_root;
    let Seal {
        signature,
        pq_signature,
    } = signer.sign(leaf(&key, 0), &root).unwrap();
    let vote = SingleAttestation {
        committee_index: 1,
        attester_index: 30,
        data,
        signature,
        pq_signature,
    };
    assert!(SingleAttestation::read(&s, &encode(&s, &vote)).unwrap() == vote);
    assert!(xmss::verify(&key, &message(&root), &vote.pq_signature));
    let refused = signer.sign(leaf(&[1; 40], 1), &root);
    assert_eq!(refused.err(), Some(Unsigned::OtherKey));
    // A key of a test has no leaf 1024.
    assert!(signer.prepare());
    signer.sign(leaf(&key, 1023), &root).unwrap();
    assert!(!signer.prepare());
    let refused = signer.sign(leaf(&key, 1024), &root);
    assert_eq!(refused.err(), Some(Unsigned::NoLeaf));
}

#[test]
fn keys_open_from_their_caches() {
    let mut seed = [0; 32];
    seed[24..].copy_from_slice(&6u64.to_be_bytes());
    let mut made = test_key(6);
    let public_key = made.public_key();
    let tree = vrf::Tree::generate(&[5; 32], vrf::PART + 1).unwrap();
    let vrf_root = tree.root();
    let (key_cache, vrf_cache) = (made.cache(), tree.cache());
    let seeds = Seeds {
        key_seed: &seed,
        vrf_seed: &[5; 32],
        public_key: &public_key,
        vrf_root: &vrf_root,
    };
    let (mut signer, secrets) = open_keys(seeds, &key_cache, &vrf_cache, 700).unwrap();
    assert_eq!((signer.public_key(), signer.leaves()), (public_key, 1024));
    assert_eq!(secrets.root(), vrf_root);
    // It signs as the key that was made whole.
    let ours = signer.sign(leaf(&public_key, 700), &[8; 32]).unwrap();
    let theirs = made.sign(700, &message(&[8; 32])).unwrap();
    assert!(ours.pq_signature.to_vec() == theirs);
    let (mut spent, _) = open_keys(seeds, &key_cache, &vrf_cache, 1024).unwrap();
    assert!(!spent.prepare());
    // Caches that lead elsewhere, or seeds of other keys, are refused.
    let refused = |seeds, vrf_cache: &[u8]| open_keys(seeds, &key_cache, vrf_cache, 0).err();
    let other = Seeds {
        public_key: &[1; 40],
        ..seeds
    };
    assert_eq!(refused(other, &vrf_cache), Some(Unopened::KeyCache));
    let other = Seeds {
        key_seed: &[1; 32],
        ..seeds
    };
    assert_eq!(refused(other, &vrf_cache), Some(Unopened::KeyCache));
    let other = Seeds {
        vrf_root: &[1; 40],
        ..seeds
    };
    assert_eq!(refused(other, &vrf_cache), Some(Unopened::VrfCache));
    let mut changed = vrf_cache.clone();
    changed[20] ^= 1;
    assert_eq!(refused(seeds, &changed), Some(Unopened::VrfCache));
}

#[test]
fn each_fork_has_its_own_keys() {
    // Heze before epoch 1, and Izar from then on.
    let mut chain = chain();
    chain.spec.epochs[Fork::Izar as usize] = 1;
    let mut data = AttestationData::zero(&chain.spec);
    let mut asked = types::builder::BuilderRequestAuth::zero(&chain.spec);
    for (slot, is_izar) in [(7, false), (8, true)] {
        data.slot = slot;
        data.target.epoch = slot / 8;
        asked.slot = slot;
        let vote = Message::Vote(data);
        assert_eq!(chain.is_for(true, &vote), is_izar);
        assert_eq!(chain.is_for(false, &vote), !is_izar);
        // What Izar doesn't have any more is signed by nobody.
        for gone in [
            chain.sync_message(slot, &[1; 32]),
            chain.randao(slot),
            chain.selection(slot),
        ] {
            assert!(!chain.is_for(true, gone.message()));
            assert_eq!(chain.is_for(false, gone.message()), !is_izar);
        }
        let asked = chain.request_auth(&asked);
        assert!(!chain.is_for(true, asked.message()));
        assert!(chain.is_for(false, asked.message()));
    }
}

/// The request in the contract's own test: its signature is of what we sign, and ours looks the
/// same.
#[test]
fn registrations_are_the_contracts() {
    let text = include_str!("registration.txt");
    let parts: Vec<Vec<u8>> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(bytes)
        .collect();
    let [validator, key, vrf_root, threshold, signature] = parts.as_slice() else {
        panic!("other parts");
    };
    let (validator, key) = (
        validator.as_slice().try_into().unwrap(),
        key.as_slice().try_into().unwrap(),
    );
    let vrf_root = vrf_root.as_slice().try_into().unwrap();
    let signed = |chain| message(&registration_root(chain, &validator, &key));
    assert!(xmss::verify(&key, &signed(31337), signature));
    assert!(!xmss::verify(&key, &signed(1), signature));
    let threshold = u16::from_le_bytes(threshold.as_slice().try_into().unwrap());
    let seal = Seal::post_quantum(types::Seq::new(signature.clone()));
    let request = registration(&validator, &key, &vrf_root, threshold, &seal);
    assert_eq!(request.len(), 2394);
    assert_eq!(request, parts.concat());
}

#[test]
fn deposits_are_the_contracts() {
    let known: Vec<u8> = include_str!("deposit.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .flat_map(bytes)
        .collect();
    let from = |first: u8| -> [u8; 40] { std::array::from_fn(|i| first + i as u8) };
    let address: [u8; 20] = std::array::from_fn(|i| 201 + i as u8);
    for fork in [Fork::Heze, Fork::Izar] {
        let make = |gwei| {
            let s = Spec::minimal(fork);
            deposit(&s, &from(1), &from(101), &address, 0x1234, gwei)
        };
        assert_eq!(make(33_000_000_000), known);
        // Of the amount, only the root knows.
        let other = make(32_000_000_000);
        assert_eq!(
            (&other[..100], &other[132..]),
            (&known[..100], &known[132..])
        );
        assert_ne!(other[100..132], known[100..132]);
    }
}
