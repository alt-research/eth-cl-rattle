// What a block may have, where the official tests don't reach.

use super::rewards::{spec, state};
use crate::{Rooted, Shared, Step};
use types::{
    Attestation, BeaconBlockBody, BeaconBlockHeader, Bits, FORKS, Fork, PendingAttestation,
    PqSignature, Root, SignedBeaconBlock, Ssz, Tracked,
};

/// Before Electra, a vote for fewer deposits than the state has seen makes the count of those
/// that a block has to have negative. Then no block is valid.
#[test]
fn a_vote_for_fewer_deposits_leaves_no_block_valid() {
    for fork in [Fork::Phase0, Fork::Deneb, Fork::Electra] {
        let s = spec(fork);
        let mut state = state(&s);
        state.eth1_deposit_index = 5;
        state.eth1_data.deposit_count = 4;
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        let body = BeaconBlockBody::zero(&s);
        let outcome = step.process_operations(&body, 0);
        // From Electra on, it only means that none are left.
        assert_eq!(outcome.is_ok(), fork == Fork::Electra, "{fork:?}");
    }
}

/// Before Altair, a state holds at most `MAX_ATTESTATIONS` for each slot of an epoch. Copies
/// count too, so a block that adds one more is invalid.
#[test]
fn a_full_list_of_attestations_takes_no_more() {
    let s = spec(Fork::Phase0);
    let most = (s.max_attestations * s.slots_per_epoch) as usize;
    for (count, is_valid) in [(most - 1, true), (most, false)] {
        for is_current in [false, true] {
            let mut state = state(&s);
            let pending = vec![PendingAttestation::zero(&s); count];
            if is_current {
                state.current_epoch_attestations = Tracked::new(pending);
            } else {
                state.previous_epoch_attestations = Tracked::new(pending);
            }
            let mut shared = Shared::new();
            let mut step = Step::new(&s, &mut state, &mut shared);
            let slot = if is_current {
                step.state.slot - 1
            } else {
                step.state.slot - s.slots_per_epoch
            };
            let members = step.committee(slot, 0).unwrap();
            let mut attestation = Attestation::zero(&s);
            attestation.aggregation_bits = Bits::zeros(members.len());
            attestation.aggregation_bits.set(0, true);
            attestation.data.slot = slot;
            attestation.data.target.epoch = slot / s.slots_per_epoch;
            let outcome = step.process_attestation(&attestation, 0);
            assert_eq!(outcome.is_ok(), is_valid, "{count} {is_current}");
            let length = if is_current {
                step.state.current_epoch_attestations.len()
            } else {
                step.state.previous_epoch_attestations.len()
            };
            assert!(length <= most);
        }
    }
}

#[test]
fn a_block_has_the_root_of_its_header() {
    for fork in FORKS {
        let s = spec(fork);
        let mut signed = SignedBeaconBlock::zero(&s);
        let block = &mut signed.message;
        block.slot = 1;
        block.proposer_index = 2;
        block.parent_root = [3; 32];
        block.state_root = [4; 32];
        block.body.graffiti = [5; 32];
        let mut attestation = Attestation::zero(&s);
        for i in 0..20u8 {
            let signature = PqSignature::new(vec![i; 2264]);
            attestation.pq_signatures.push(signature);
        }
        block.body.attestations.push(attestation);
        let rooted = Rooted::new(&s, &signed);
        assert_eq!(rooted.root(), signed.message.root(&s), "{fork:?}");
        assert_eq!(rooted.root(), rooted.header().root(&s));
        assert_eq!(rooted.header().body_root, signed.message.body.root(&s));
        assert_eq!(rooted.fork(), fork);
        assert!(*rooted.signed() == signed);
    }
}

/// Whoever has the root of a block hands it in. One by another fork's rules is no use.
#[test]
fn a_known_root_changes_nothing() {
    let mut s = spec(Fork::Phase0);
    s.checks_signatures = false;
    let mut start = state(&s);
    start.latest_block_header = BeaconBlockHeader::zero(&s);
    let mut signed = SignedBeaconBlock::zero(&s);
    let slot = start.slot + 1;
    {
        let mut state = start.clone();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        step.process_slots(slot).unwrap();
        signed.message.slot = slot;
        signed.message.proposer_index = step.proposer().unwrap();
        signed.message.parent_root = step.state.latest_block_header.root(&s);
        signed.message.body.randao_reveal = [1; 96];
    }
    let apply = |known: Option<&Rooted>| -> Root {
        let mut state = start.clone();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        let outcome = match known {
            Some(rooted) => step.apply_rooted(rooted),
            None => step.apply_unchecked(&signed),
        };
        assert!(outcome.is_ok());
        let body_root = signed.message.body.root(&s);
        assert_eq!(step.state.latest_block_header.body_root, body_root);
        step.state_root()
    };
    let expected = apply(None);
    let rooted = Rooted::new(&s, &signed);
    assert_eq!(apply(Some(&rooted)), expected);
    let other = Rooted::new(&spec(Fork::Altair), &signed);
    assert_ne!(other.root(), rooted.root());
    assert_eq!(apply(Some(&other)), expected);
}
