// The voters' keys are added up apart from the rest of a block. These are about real votes of
// real committees, so that a sum that is left out, or stands in the wrong place, is noticed.

use crate::Shared;
use crate::step::{Step, Unchecked, WRONG_SIGNATURE};
use bls::{SecretKey, Signature};
use types::{Attestation, BeaconState, Bits, Fork, Root, SignedBeaconBlock, Spec, Ssz, Validator};

const COUNT: u64 = 1024;

fn secret(index: u64) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&(index + 1).to_be_bytes());
    SecretKey::from_bytes(&bytes).unwrap()
}

fn state(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    let mut validators = Vec::new();
    for index in 0..COUNT {
        let mut validator = Validator::zero(s);
        validator.pubkey = secret(index).public_key().to_bytes();
        validator.effective_balance = 32_000_000_000;
        validator.exit_epoch = u64::MAX;
        validators.push(validator);
    }
    state.validators.replace(validators);
    state.slot = 5;
    state
}

/// The vote of those members of a slot's only committee whose place `signs`.
fn vote(step: &mut Step, slot: u64, signs: impl Fn(usize) -> bool) -> (Attestation, Vec<u64>) {
    let committee = step.committee(slot, 0).unwrap().to_vec();
    assert_eq!(committee.len(), 32);
    let mut attestation = Attestation::zero(&step.s);
    attestation.data.slot = slot;
    attestation.committee_bits.set(0, true);
    attestation.aggregation_bits = Bits::zeros(committee.len());
    let message = step.message(
        &attestation.data,
        crate::constants::DOMAIN_BEACON_ATTESTER,
        0,
    );
    let mut signatures = Vec::new();
    let mut attesters = Vec::new();
    for (place, member) in committee.iter().enumerate() {
        if signs(place) {
            attestation.aggregation_bits.set(place, true);
            signatures.push(secret(*member).sign(&message));
            attesters.push(*member);
        }
    }
    attestation.signature = Signature::aggregate(&signatures).to_bytes();
    attesters.sort();
    (attestation, attesters)
}

/// What is left to check of some votes, as `apply_unchecked` leaves it, and for how many of
/// them the sum of the whole committee is known.
fn left(step: &mut Step, votes: &[(Attestation, Vec<u64>)]) -> (Unchecked, usize) {
    step.leaves_votes = true;
    for (attestation, attesters) in votes {
        step.expect_attestation(attestation, attesters).unwrap();
    }
    let votes = std::mem::take(&mut step.votes);
    let parts = votes.iter().flat_map(|vote| &vote.parts);
    let known = parts.filter(|part| part.whole.is_some()).count();
    let unchecked = Unchecked::new(step.take_signatures(), votes, Vec::new(), Root::default());
    (unchecked, known)
}

#[test]
fn votes_are_checked_with_the_right_keys() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut state = state(&s);
    let mut shared = Shared::new();
    let validators = state.validators.clone();
    let mut step = Step::new(&s, &mut state, &mut shared);
    // Few of the first committee sign, and most of the others.
    let first = [
        vote(&mut step, 1, |place| place < 5),
        vote(&mut step, 2, |place| place != 7),
        vote(&mut step, 3, |place| place > 3),
    ];
    // The sums of the last two committees are kept from the first time.
    let second = [
        vote(&mut step, 3, |place| place % 4 != 1),
        vote(&mut step, 2, |_| true),
        vote(&mut step, 1, |place| place != 30),
    ];
    for (votes, whole) in [(&first, 0), (&second, 2), (&first, 2)] {
        let (mut unchecked, known) = left(&mut step, votes);
        assert_eq!(known, whole);
        assert_eq!(unchecked.signature_count(), 3);
        let outcome = unchecked.check_signatures(&s, step.shared, &validators);
        assert!(outcome.is_ok());
        // All sums are there, and the same votes are still right with them.
        let (mut unchecked, _) = left(&mut step, votes);
        let sums = step.shared.sums_of(&validators, &unchecked.groups());
        assert!(sums.iter().all(|sum| sum.is_some()));
        let sets = unchecked.take_sets(&s, step.shared, &validators, &sums);
        let sets = sets.ok().unwrap();
        assert_eq!(sets.len(), 3);
        assert!(bls::verify_batch(&sets));
    }
    // One who didn't sign has a bit, or one who signed has none, in any of the votes.
    for wrong in 0..3 {
        for place in [2, 7, 30] {
            let mut votes = second.clone();
            let (attestation, attesters) = &mut votes[wrong];
            let bit = attestation.aggregation_bits.get(place);
            attestation.aggregation_bits.set(place, !bit);
            let member = step.committee(attestation.data.slot, 0).unwrap()[place];
            attesters.retain(|attester| *attester != member);
            if !bit {
                attesters.push(member);
                attesters.sort();
            }
            let (mut unchecked, _) = left(&mut step, &votes);
            let outcome = unchecked.check_signatures(&s, step.shared, &validators);
            assert!(outcome.is_err_and(|invalid| invalid.0 == WRONG_SIGNATURE));
        }
    }
}

/// A step can apply several blocks, and one may have failed halfway.
#[test]
fn voters_are_those_of_one_block() {
    let mut s = Spec::minimal(Fork::Phase0);
    s.checks_signatures = false;
    let mut state = state(&s);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.process_slots(6).unwrap();
    let mut signed = SignedBeaconBlock::zero(&s);
    signed.message.slot = 6;
    signed.message.proposer_index = step.proposer().unwrap();
    signed.message.parent_root = step.state.latest_block_header.root(&s);
    step.voters.push(vec![1, 2]);
    let unchecked = step.apply_unchecked(&signed).map_err(|invalid| invalid.0);
    assert_eq!(unchecked.unwrap().voters, Vec::<Vec<u64>>::new());
}
