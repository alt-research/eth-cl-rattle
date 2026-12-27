// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to. `produce` tests whole chains of blocks
// from these pools.

use crate::votes::decoded;
use crate::*;
use bls::{SecretKey, Signature};
use transition::constants::*;
use transition::{Shared, Step};
use types::network::{
    PayloadAttestationMessage, SingleAttestation, SyncCommitteeContribution, SyncCommitteeMessage,
};
use types::*;

const ETH: u64 = 1_000_000_000;

fn key(number: u64) -> SecretKey {
    let mut secret = [0; 32];
    secret[24..].copy_from_slice(&(number + 1).to_be_bytes());
    SecretKey::from_bytes(&secret).unwrap()
}

/// Some signature, which only has to be a point here.
fn signature(number: u64) -> Signature {
    key(number).sign(b"any")
}

/// A network of 64 validators that has the rules of `fork` from its start, in slot 11.
/// Each slot has two committees of four.
fn network(fork: Fork) -> (Spec, BeaconState, Shared) {
    let mut s = Spec::minimal(fork);
    for other in FORKS {
        if other <= fork {
            s.epochs[other.index()] = 0;
        }
    }
    let mut state = BeaconState::zero(&s);
    state.fork.current_version = s.version_of(fork);
    state.fork.previous_version = s.version_of(fork);
    for i in 0..64 {
        state.validators.push(Validator {
            pubkey: key(i).public_key().to_bytes(),
            withdrawal_credentials: [0; 32],
            effective_balance: 32 * ETH,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32 * ETH);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    state.deposit_requests_start_index = UNSET_DEPOSIT_REQUESTS_START;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let committee = step.next_sync_committee().unwrap();
    step.state.current_sync_committee = Memo::new(committee.clone());
    step.state.next_sync_committee = Memo::new(committee);
    step.process_slots(11).unwrap();
    (s, state, shared)
}

/// A network of 64 validators that all vote in each epoch, 8 of them as the orbit, after Izar
/// started with epoch 1. It is in slot 19, the fourth of epoch 2. Each slot has two committees
/// of four.
fn izar_network() -> (Spec, BeaconState, Shared) {
    let mut s = Spec::minimal(Fork::Heze);
    s.epochs = [0; 10];
    s.epochs[Fork::Izar.index()] = 1;
    s.core_size = 56;
    s.orbit_size = 8;
    s.checks_signatures = false;
    let (_, mut state, _) = network(Fork::Heze);
    state.slot = 0;
    state.latest_block_header = BeaconBlockHeader::zero(&s);
    for i in 0..64 {
        state.validators.get_mut(i).unwrap().withdrawal_credentials = [1; 32];
        state
            .validator_pq_registrations
            .push(ValidatorPqRegistration {
                validator_index: i as u64,
                pq_data: [i as u8 + 1; 80],
                target_index: i as u64,
                sweep_threshold: 0,
                slot: 0,
            });
    }
    let mut shared = Shared::new();
    let heze = s.at(Fork::Heze);
    let mut step = Step::new(&heze, &mut state, &mut shared);
    step.process_slots(19).unwrap();
    assert_eq!(step.s.fork, Fork::Izar);
    (s.at(Fork::Izar), state, shared)
}

/// A signature that can be told from others.
fn pq_signature(number: u64) -> PqSignature {
    Seq::new(vec![number as u8 + 1; 2264])
}

/// The vote of a member of a committee, from Izar on.
fn pq_single(step: &mut Step, slot: u64, index: u64, place: usize) -> SingleAttestation {
    let mut vote = single(step, slot, index, place);
    vote.signature = [0; 96];
    vote.pq_signature = pq_signature(vote.attester_index);
    vote
}

/// The vote for the chain of the state in a slot.
fn data(step: &Step, slot: u64) -> AttestationData {
    let epoch = step.epoch_of(slot);
    let start = step.start_of(epoch).unwrap();
    AttestationData {
        slot,
        index: 0,
        beacon_block_root: step.block_root_at(slot).unwrap(),
        source: Checkpoint::zero(&step.s),
        target: Checkpoint {
            epoch,
            root: step.block_root_at(start).unwrap(),
        },
    }
}

fn single(step: &mut Step, slot: u64, index: u64, place: usize) -> SingleAttestation {
    SingleAttestation {
        committee_index: index,
        attester_index: step.committee(slot, index).unwrap()[place],
        data: data(step, slot),
        signature: signature(place as u64).to_bytes(),
        pq_signature: types::Seq::new(Vec::new()),
    }
}

fn bits<C>(text: &str) -> Bits<C> {
    let mut bits = Bits::zeros(text.len());
    for (i, bit) in text.bytes().enumerate() {
        bits.set(i, bit == b'1');
    }
    bits
}

fn text<C>(bits: &Bits<C>) -> String {
    let mut text = String::new();
    for i in 0..bits.len() {
        text.push(if bits.get(i) { '1' } else { '0' });
    }
    text
}

#[test]
fn groups_join_what_does_not_overlap() {
    let mut group: Group<shape::AggregationBits> = Group::new(8);
    assert!(group.most().is_none());
    assert!(group.add_aggregate(&bits("11110000"), signature(1)));
    // The same or a part of it brings nothing.
    assert!(!group.add_aggregate(&bits("11110000"), signature(2)));
    assert!(!group.add_aggregate(&bits("01100000"), signature(3)));
    // Wrong lengths and nobody at all.
    assert!(!group.add_aggregate(&bits("1111"), signature(3)));
    assert!(!group.add_aggregate(&bits("00000000"), signature(3)));
    assert!(!group.add_single(8, signature(3)));
    // Overlapping ones are kept apart, and those apart are joined.
    assert!(group.add_aggregate(&bits("00011100"), signature(4)));
    assert!(!group.add_aggregate(&bits("00001100"), signature(5)));
    assert!(group.add_single(6, signature(6)));
    assert!(!group.add_single(6, signature(7)));
    assert!(group.add_single(0, signature(8)));
    let choice = group.most().unwrap();
    assert_eq!(text(&choice.bits), "11110010");
    assert_eq!(choice.worth, 5);
    let sum = Signature::aggregate(&[signature(1), signature(6)]);
    assert_eq!(choice.signature(), sum.to_bytes());
    // What counts is what the votes are worth.
    let choice = group.choose(&[0, 0, 0, 0, 5, 5, 0, 0]).unwrap();
    assert_eq!(text(&choice.bits), "00011100");
    assert_eq!(choice.signature(), signature(4).to_bytes());
    assert!(group.choose(&[0, 0, 0, 0, 0, 0, 0, 9]).is_none());
    // A list that is too short is worth nothing at its end.
    assert_eq!(group.choose(&[1]).unwrap().worth, 1);
    // One that has more takes the place of those that it contains.
    assert!(group.add_aggregate(&bits("11111100"), signature(9)));
    assert_eq!(text(&group.most().unwrap().bits), "11111110");
}

#[test]
fn groups_are_limited() {
    let mut group: Group<shape::AggregationBits> = Group::new(40);
    let pair = |i: usize| {
        let mut bits = Bits::zeros(40);
        bits.set(0, true);
        bits.set(i, true);
        bits
    };
    for i in 1..=16 {
        assert!(group.add_aggregate(&pair(i), signature(1)));
    }
    // Another one with as few votes has no place, but one with more does.
    assert!(!group.add_aggregate(&pair(17), signature(1)));
    let mut more = pair(17);
    more.set(18, true);
    assert!(group.add_aggregate(&more, signature(2)));
    assert_eq!(group.most().unwrap().worth, 3);
}

#[test]
fn a_decoded_signature_only_counts_for_its_own_bytes() {
    let own = signature(1);
    let bytes = own.to_bytes();
    for known in [None, Some(own), Some(signature(2))] {
        assert_eq!(decoded(&bytes, known), Ok(own));
        assert!(decoded(&[1; 96], known).is_err());
    }

    // The same for a vote that comes into a pool.
    let (s, mut state, mut shared) = network(Fork::Electra);
    let mut step = Step::new(&s, &mut state, &mut shared);
    let vote = single(&mut step, 9, 1, 0);
    let root = data(&step, 9).root(&s);
    let right = Signature::from_bytes(&vote.signature).unwrap();
    for known in [right, Signature::aggregate(&[right, right])] {
        let mut pool = Attestations::new();
        let added = pool.add_single(&mut step, &vote, Some(known));
        assert_eq!(added, Ok(true));
        let made = pool.aggregate(&step, &root, 1).unwrap();
        assert_eq!(made.signature, vote.signature);
    }
}

#[test]
fn votes_of_all_committees_go_together() {
    let (s, mut state, mut shared) = network(Fork::Electra);
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut pool = Attestations::new();
    for (index, place) in [(1, 0), (1, 3), (0, 2)] {
        let vote = single(&mut step, 9, index, place);
        assert_eq!(pool.add_single(&mut step, &vote, None), Ok(true));
        assert_eq!(pool.add_single(&mut step, &vote, None), Ok(false));
    }
    // Votes of others don't come in.
    let mut wrong = single(&mut step, 9, 1, 1);
    wrong.attester_index = step.committee(9, 0).unwrap()[0];
    assert!(pool.add_single(&mut step, &wrong, None).is_err());
    wrong = single(&mut step, 9, 1, 1);
    wrong.committee_index = 2;
    assert!(pool.add_single(&mut step, &wrong, None).is_err());
    wrong = single(&mut step, 9, 1, 1);
    wrong.signature = [1; 96];
    assert!(pool.add_single(&mut step, &wrong, None).is_err());

    // An aggregator puts the votes of its committee together.
    let root = data(&step, 9).root(&s);
    let aggregate = pool.aggregate(&step, &root, 1).unwrap();
    assert_eq!(text(&aggregate.aggregation_bits), "1001");
    assert_eq!(text(&aggregate.committee_bits)[..4], *"0100");
    assert!(pool.aggregate(&step, &root, 2).is_none());
    assert!(pool.aggregate(&step, &[7; 32], 1).is_none());
    // Someone who wants to see them all gets one for each committee.
    assert!(pool.list(&s, Some(9), Some(1)) == [aggregate.clone()]);
    let all = pool.list(&s, None, None);
    assert!(all.len() == 2 && all.contains(&aggregate));
    assert_eq!(pool.list(&s, None, Some(0)).len(), 1);
    assert!(pool.list(&s, Some(8), None).is_empty());
    assert!(pool.list(&s, None, Some(2)).is_empty());
    // What it makes can be added too, but says nothing new to a pool that has it all.
    let mut other = Attestations::new();
    assert_eq!(other.add(&mut step, &aggregate, None), Ok(true));
    assert_eq!(other.add(&mut step, &aggregate, None), Ok(false));

    let chosen = pool.choose(&mut step).unwrap();
    assert_eq!(chosen.len(), 1);
    assert_eq!(text(&chosen[0].aggregation_bits), "00101001");
    assert_eq!(text(&chosen[0].committee_bits)[..4], *"1100");
    let sum = Signature::aggregate(&[signature(2), signature(0), signature(3)]);
    assert_eq!(chosen[0].signature, sum.to_bytes());
    let mut free = s.clone();
    free.checks_signatures = false;
    let mut after = step.state.clone();
    let mut shared = Shared::new();
    let mut later = Step::new(&free, &mut after, &mut shared);
    later.process_attestation(&chosen[0], 10).unwrap();
    // Then the chain has the votes, and they are worth nothing.
    assert!(pool.choose(&mut later).unwrap().is_empty());
}

#[test]
fn the_best_votes_come_first() {
    let (s, mut state, mut shared) = network(Fork::Electra);
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut pool = Attestations::new();
    // Nine votes for the wrong head differ from each other, and only eight fit. The
    // one from a slot with more votes is worth more.
    for other in 0..9u8 {
        let mut vote = single(&mut step, 9, (other / 4 % 2) as u64, (other % 4) as usize);
        if other == 8 {
            vote = single(&mut step, 8, 0, 0);
        }
        vote.data.beacon_block_root = [other; 32];
        assert_eq!(pool.add_single(&mut step, &vote, None), Ok(true));
        if other == 8 {
            let mut second = single(&mut step, 8, 0, 1);
            second.data = vote.data;
            assert_eq!(pool.add_single(&mut step, &second, None), Ok(true));
        }
    }
    assert_eq!(pool.len(), 9);
    let chosen = pool.choose(&mut step).unwrap();
    assert_eq!(chosen.len() as u64, s.max_attestations_electra);
    assert_eq!(chosen[0].data.beacon_block_root, [8; 32]);
    assert_eq!(chosen[0].aggregation_bits.count(), 2);

    // One committee's member can't gain twice.
    let mut pool = Attestations::new();
    let mut vote = single(&mut step, 9, 0, 0);
    pool.add_single(&mut step, &vote, None).unwrap();
    vote.data.beacon_block_root = [9; 32];
    pool.add_single(&mut step, &vote, None).unwrap();
    assert_eq!(pool.choose(&mut step).unwrap().len(), 1);
}

#[test]
fn votes_that_a_block_cannot_have() {
    let (s, mut state, mut shared) = network(Fork::Electra);
    let mut step = Step::new(&s, &mut state, &mut shared);
    let good = single(&mut step, 9, 0, 0);
    let mut chosen = |change: fn(&mut AttestationData)| {
        let mut vote = good.clone();
        change(&mut vote.data);
        let mut pool = Attestations::new();
        match pool.add_single(&mut step, &vote, None) {
            Ok(_) => pool.choose(&mut step).unwrap().len(),
            Err(_) => 99,
        }
    };
    assert_eq!(chosen(|_| {}), 1);
    // Another target or source, or the format of another fork.
    assert_eq!(chosen(|data| data.source.root = [1; 32]), 0);
    assert_eq!(chosen(|data| data.index = 1), 0);
    assert_eq!(chosen(|data| data.target.epoch = 0), 0);
    // Too early. Its committee is another one, but may have the same member.
    let mut pool = Attestations::new();
    let mut vote = good.clone();
    vote.data.slot = 11;
    vote.attester_index = step.committee(11, 0).unwrap()[0];
    pool.add_single(&mut step, &vote, None).unwrap();
    assert!(pool.choose(&mut step).unwrap().is_empty());

    // On a chain with other committees, the bits would stand for others.
    step.process_slots(19).unwrap();
    let good = single(&mut step, 17, 0, 0);
    let mut pool = Attestations::new();
    pool.add_single(&mut step, &good, None).unwrap();
    assert_eq!(pool.choose(&mut step).unwrap().len(), 1);
    let mut fork = step.state.clone();
    let count = fork.block_roots.len();
    fork.block_roots.replace(vec![[3; 32]; count]);
    let mut shared = Shared::new();
    let mut other = Step::new(&s, &mut fork, &mut shared);
    assert!(pool.choose(&mut other).unwrap().is_empty());
}

#[test]
fn before_electra_each_committee_is_alone() {
    for fork in [Fork::Phase0, Fork::Altair, Fork::Deneb] {
        let (s, mut state, mut shared) = network(fork);
        let mut step = Step::new(&s, &mut state, &mut shared);
        let mut pool = Attestations::new();
        for (index, set) in [(0, "1100"), (0, "0111"), (0, "0010"), (1, "0001")] {
            let mut attestation = Attestation::zero(&s);
            attestation.data = data(&step, 9);
            attestation.data.index = index;
            attestation.aggregation_bits = bits(set);
            attestation.signature = signature(index).to_bytes();
            assert_eq!(
                pool.add(&mut step, &attestation, None),
                Ok(true),
                "{fork:?} {set}"
            );
        }
        let chosen = pool.choose(&mut step).unwrap();
        // The second one brings only one vote that the first doesn't have.
        let found: Vec<_> = chosen
            .iter()
            .map(|a| (a.data.index, text(&a.aggregation_bits)))
            .collect();
        let expected = [(0, "0111"), (0, "1100"), (1, "0001")];
        assert_eq!(found.len(), 3, "{fork:?}");
        for (index, set) in expected {
            assert!(found.contains(&(index, set.to_string())), "{found:?}");
        }
        let mut free = s.clone();
        free.checks_signatures = false;
        let mut after = step.state.clone();
        let mut shared = Shared::new();
        let mut later = Step::new(&free, &mut after, &mut shared);
        for attestation in &chosen {
            later.process_attestation(attestation, 10).unwrap();
        }
        assert!(pool.choose(&mut later).unwrap().is_empty(), "{fork:?}");
    }
}

#[test]
fn old_votes_go() {
    let (s, mut state, mut shared) = network(Fork::Electra);
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut pool = Attestations::new();
    for slot in [0, 7, 8, 10] {
        let vote = single(&mut step, slot, 0, 0);
        pool.add_single(&mut step, &vote, None).unwrap();
    }
    for (slot, left) in [(15, 4), (16, 2), (23, 2), (24, 0)] {
        pool.prune(slot, s.slots_per_epoch);
        assert_eq!(pool.len(), left);
    }
    // No more than so many different votes are kept for a slot.
    for i in 0..300u64 {
        let mut vote = single(&mut step, 9, 0, 0);
        vote.data.beacon_block_root[..8].copy_from_slice(&i.to_le_bytes());
        assert_eq!(pool.add_single(&mut step, &vote, None), Ok(i < 256));
    }
}

#[test]
fn sync_signatures() {
    let (s, mut state, mut shared) = network(Fork::Altair);
    let step = Step::new(&s, &mut state, &mut shared);
    let root = [5; 32];
    let size = (s.sync_committee_size / 4) as usize;
    let mut pool = SyncSignatures::new();
    let empty = pool.choose(&s, 10, &root);
    assert_eq!(empty.sync_committee_bits.count(), 0);
    assert_eq!(empty.sync_committee_signature, INFINITY_SIGNATURE);

    // The first member of the second part signs once for each of its places there.
    let pubkeys = step.state.current_sync_committee.pubkeys.to_vec();
    let member = pubkeys[size];
    let places = pubkeys[size..2 * size].iter().filter(|k| **k == member);
    let count = places.count();
    let mut message = SyncCommitteeMessage::zero(&s);
    message.slot = 10;
    message.beacon_block_root = root;
    message.validator_index = (0..64)
        .find(|i| step.state.validators.get(*i).unwrap().pubkey == member)
        .unwrap() as u64;
    message.signature = signature(1).to_bytes();
    assert_eq!(pool.add_message(&step, &message, 1, None), Ok(true));
    assert_eq!(pool.add_message(&step, &message, 1, None), Ok(false));
    assert!(pool.add_message(&step, &message, 4, None).is_err());
    let made = pool.contribution(10, &root, 1).unwrap();
    assert_eq!(made.aggregation_bits.count(), count);
    assert_eq!(
        made.signature,
        Signature::aggregate(&vec![signature(1); count]).to_bytes()
    );
    assert!(pool.contribution(10, &root, 0).is_none());

    // Of two that overlap, the better one is taken.
    let mut contribution = SyncCommitteeContribution::zero(&s);
    contribution.slot = 10;
    contribution.beacon_block_root = root;
    contribution.subcommittee_index = 3;
    for (set, number) in [("11000000", 2), ("01110000", 3)] {
        contribution.aggregation_bits = bits(set);
        contribution.signature = signature(number).to_bytes();
        assert_eq!(pool.add_contribution(&s, &contribution, None), Ok(true));
    }
    contribution.subcommittee_index = 4;
    assert!(pool.add_contribution(&s, &contribution, None).is_err());
    let aggregate = pool.choose(&s, 10, &root);
    let set = text(&aggregate.sync_committee_bits);
    assert_eq!(set[..size], *"00000000");
    assert_eq!(set[3 * size..], *"01110000");
    assert_eq!(aggregate.sync_committee_bits.count(), count + 3);
    // Not for another block or slot.
    assert_eq!(pool.choose(&s, 10, &[6; 32]).sync_committee_bits.count(), 0);
    assert_eq!(pool.choose(&s, 9, &root).sync_committee_bits.count(), 0);
    pool.prune(13);
    assert!(pool.contribution(10, &root, 1).is_some());
    pool.prune(14);
    assert!(pool.contribution(10, &root, 1).is_none());

    // Signatures that cancel out are no aggregate that others would take.
    let point = signature(1).point().neg().to_bytes();
    contribution.subcommittee_index = 0;
    for (set, signature) in [("10000000", signature(1).to_bytes()), ("01000000", point)] {
        contribution.aggregation_bits = bits(set);
        contribution.signature = signature;
        pool.add_contribution(&s, &contribution, None).unwrap();
    }
    assert!(pool.choose(&s, 10, &root) == empty);
}

fn header_slashing(index: u64) -> ProposerSlashing {
    let s = Spec::minimal(Fork::Electra);
    let mut slashing = ProposerSlashing::zero(&s);
    slashing.signed_header_1.message.proposer_index = index;
    slashing.signed_header_2.message.proposer_index = index;
    slashing.signed_header_2.message.body_root = [1; 32];
    slashing
}

fn vote_slashing(first: &[u64], second: &[u64]) -> AttesterSlashing {
    let s = Spec::minimal(Fork::Electra);
    let mut slashing = AttesterSlashing::zero(&s);
    slashing.attestation_1.attesting_indices = Seq::new(first.to_vec());
    slashing.attestation_2.attesting_indices = Seq::new(second.to_vec());
    slashing.attestation_2.data.beacon_block_root = [1; 32];
    slashing
}

fn exit(index: u64) -> SignedVoluntaryExit {
    let mut signed = SignedVoluntaryExit::zero(&Spec::minimal(Fork::Electra));
    signed.message.validator_index = index;
    signed
}

/// A change to an address, by a validator that made its credentials from its own key.
fn change(state: &mut BeaconState, index: u64) -> SignedBlsToExecutionChange {
    let mut signed = SignedBlsToExecutionChange::zero(&Spec::minimal(Fork::Electra));
    signed.message.validator_index = index;
    signed.message.from_bls_pubkey = key(index).public_key().to_bytes();
    let mut credentials = hashes::sha256(&signed.message.from_bls_pubkey);
    credentials[0] = BLS_WITHDRAWAL;
    let mut validators = state.validators.to_vec();
    validators[index as usize].withdrawal_credentials = credentials;
    state.validators.replace(validators);
    signed
}

#[test]
fn operations() {
    let (mut s, mut state, mut shared) = network(Fork::Electra);
    s.shard_committee_period = 0;
    let mut pools = Pools::new();
    let pool = &mut pools.operations;
    assert!(pool.add_proposer_slashing(&header_slashing(1)));
    assert!(!pool.add_proposer_slashing(&header_slashing(1)));
    // The second slashes more validators, and only one has a place in a block. The third
    // is no slashing, since nobody is in both.
    assert!(pool.add_attester_slashing(&vote_slashing(&[1, 2], &[1, 2])));
    assert!(pool.add_attester_slashing(&vote_slashing(&[2, 3, 4], &[3, 4, 5])));
    assert!(pool.add_attester_slashing(&vote_slashing(&[6], &[7])));
    assert!(!pool.add_attester_slashing(&vote_slashing(&[6], &[7])));
    for index in 0..30 {
        assert!(pool.add_exit(&exit(index)));
        assert!(pool.add_credentials_change(&change(&mut state, index)));
    }
    assert!(!pool.add_exit(&exit(3)));
    let again = change(&mut state, 3);
    assert!(!pool.add_credentials_change(&again));
    let wrong = change(&mut state, 31);
    pool.add_credentials_change(&wrong);

    let mut step = Step::new(&s, &mut state, &mut shared);
    let contents = pools.choose(&mut step).unwrap();
    assert_eq!(contents.proposer_slashings.len(), 1);
    let slashings = &contents.attester_slashings;
    assert_eq!(slashings.len(), 1);
    assert_eq!(
        slashings[0].attestation_1.attesting_indices.to_vec(),
        [2, 3, 4]
    );
    // Those who are slashed can't leave as well.
    let exits: Vec<u64> = contents
        .voluntary_exits
        .iter()
        .map(|exit| exit.message.validator_index)
        .collect();
    assert_eq!(exits.len() as u64, s.max_voluntary_exits);
    for slashed in [1, 3, 4] {
        assert!(!exits.contains(&slashed));
    }
    let changes = contents.bls_to_execution_changes.len();
    assert_eq!(changes as u64, s.max_bls_to_execution_changes);

    // With their made-up signatures, none of these is left.
    let mut signed = contents.clone();
    signed.keep_signed(&mut step);
    assert!(signed == Contents::empty(&s));

    // After a block with them, others have their turn. A state that is final makes the
    // pool forget them.
    s.checks_signatures = false;
    let mut step = Step::new(&s, &mut state, &mut shared);
    for slashing in &contents.proposer_slashings {
        step.process_proposer_slashing(slashing).unwrap();
    }
    for slashing in &contents.attester_slashings {
        step.process_attester_slashing(slashing).unwrap();
    }
    for exit in &contents.voluntary_exits {
        step.process_voluntary_exit(exit).unwrap();
    }
    for change in &contents.bls_to_execution_changes {
        step.process_bls_to_execution_change(change).unwrap();
    }
    let next = pools.choose(&mut step).unwrap();
    assert!(next.proposer_slashings.is_empty());
    // This one still slashes the second validator.
    assert_eq!(next.attester_slashings.len(), 1);
    assert_eq!(next.voluntary_exits.len(), 30 - 16 - 3);
    assert_eq!(next.bls_to_execution_changes.len(), 31 - 16);
    pools.on_finalized(&step);
    let pool = &pools.operations;
    assert_eq!(pool.proposer_slashings().len(), 0);
    assert_eq!(pool.exits().len(), 30 - 16 - 3);
    assert_eq!(pool.credentials_changes().len(), 31 - 16);
    // One slashes the second validator, and one can't be judged by who is in both.
    assert_eq!(pool.attester_slashings().len(), 1);
}

#[test]
fn operations_are_limited() {
    let mut pool = Operations::new();
    for index in 0..1025 {
        assert_eq!(
            pool.add_proposer_slashing(&header_slashing(index)),
            index < 1024
        );
    }
    for index in 0..65 {
        let slashing = vote_slashing(&[index], &[index]);
        assert_eq!(pool.add_attester_slashing(&slashing), index < 64);
    }
    for index in 0..16_385 {
        assert_eq!(pool.add_exit(&exit(index)), index < 16_384);
    }
}

#[test]
fn payload_attestations() {
    let (s, mut state, mut shared) = network(Fork::Gloas);
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut ptc = step.ptc(10).unwrap().clone();
    let size = ptc.len();
    assert_eq!(size as u64, s.ptc_size);
    // Member 7 has two places.
    for place in 0..size {
        let member = if place == 3 { 7 } else { 7 + place as u64 };
        ptc[place] = member;
    }
    let place = (s.slots_per_epoch + 10 % s.slots_per_epoch) as usize;
    *step.state.ptc_window.get_mut(place).unwrap() = ptc;
    let root = step.state.latest_block_header.root(&s);
    let message =
        |validator_index: u64, is_present: bool, is_available: bool| PayloadAttestationMessage {
            validator_index,
            data: PayloadAttestationData {
                beacon_block_root: root,
                slot: 10,
                payload_present: is_present,
                blob_data_available: is_available,
            },
            signature: signature(validator_index).to_bytes(),
            pq_signature: types::Seq::new(Vec::new()),
        };
    let mut pools = Pools::new();
    let pool = &mut pools.payloads;
    assert_eq!(pool.add(&step, &message(8, false, false), None), Ok(true));
    assert_eq!(pool.add(&step, &message(7, true, true), None), Ok(true));
    assert_eq!(pool.add(&step, &message(7, true, true), None), Ok(false));
    assert_eq!(pool.add(&step, &message(9, true, true), None), Ok(true));
    // Not in the committee, or in one that isn't known.
    assert!(pool.add(&step, &message(6, true, true), None).is_err());
    let mut late = message(7, true, true);
    late.data.slot = 40;
    assert!(pool.add(&step, &late, None).is_err());
    let mut other = message(9, true, true);
    other.data.beacon_block_root = [9; 32];
    assert_eq!(pool.add(&step, &other, None), Ok(true));

    let chosen = pool.choose(&s, 10, &root);
    assert_eq!(chosen.len(), 2);
    assert_eq!(text(&chosen[0].aggregation_bits), "1011000000000000");
    let signers = [signature(7), signature(9), signature(7)];
    assert_eq!(
        chosen[0].signature,
        Signature::aggregate(&signers).to_bytes()
    );
    assert!(chosen[0].data.payload_present);
    assert_eq!(text(&chosen[1].aggregation_bits), "0100000000000000");
    assert!(pool.choose(&s, 9, &root).is_empty());
    assert_eq!(pool.list(&s, None).len(), 3);
    assert_eq!(pool.list(&s, Some(9)).len(), 0);

    // They only go into the block of the next slot, and only if the head has the slot.
    let mut count = |header_slot: u64, root: Root| {
        step.state.latest_block_header.slot = header_slot;
        *step.state.block_roots.get_mut(10).unwrap() = root;
        let contents = pools.choose(&mut step).unwrap();
        contents.payload_attestations.len()
    };
    assert_eq!(count(10, root), 2);
    assert_eq!(count(9, root), 0);
    assert_eq!(count(10, [8; 32]), 0);

    pools.on_slot(&s, 12);
    assert_eq!(pools.payloads.list(&s, None).len(), 3);
    pools.on_slot(&s, 13);
    assert!(pools.payloads.list(&s, None).is_empty());
}

/// Of the bids for a slot and parent only the highest is kept, and none once the slot is past.
#[test]
fn bids_keep_the_highest() {
    let s = Spec::minimal(Fork::Gloas);
    let mut bids = crate::Bids::new();
    let bid = |slot: u64, parent: u8, value: u64| {
        let mut signed = types::SignedExecutionPayloadBid::zero(&s);
        signed.message.slot = slot;
        signed.message.parent_block_hash = [parent; 32];
        signed.message.parent_block_root = [parent; 32];
        signed.message.value = value;
        signed
    };
    assert!(bids.add(&bid(5, 1, 10)));
    assert!(!bids.add(&bid(5, 1, 10)));
    assert!(!bids.add(&bid(5, 1, 9)));
    assert!(bids.add(&bid(5, 1, 11)));
    assert!(bids.add(&bid(5, 2, 3)));
    assert!(bids.add(&bid(6, 1, 1)));
    assert_eq!(bids.len(), 3);
    let best = bids.best(5, &[1; 32], &[1; 32]).unwrap();
    assert_eq!(best.message.value, 11);
    assert!(bids.best(5, &[1; 32], &[2; 32]).is_none());
    bids.prune(6);
    assert_eq!(bids.len(), 1);
    assert!(bids.best(5, &[2; 32], &[2; 32]).is_none());
    // There is room only for so many.
    for slot in 7..400 {
        bids.add(&bid(slot, 1, 1));
    }
    assert_eq!(bids.len(), 256);
}

/// From the epoch that the network names, a block has no slashings of attesters, even if some
/// came before.
#[test]
fn attesters_are_not_slashed_from_an_epoch_on() {
    // The block is for epoch 1.
    for (fork, end, count) in [
        (Fork::Fulu, 2, 1),
        (Fork::Fulu, 1, 0),
        (Fork::Gloas, FAR_FUTURE, 1),
        (Fork::Gloas, 0, 0),
        (Fork::Heze, 1, 0),
    ] {
        let (mut s, mut state, mut shared) = network(fork);
        s.attester_slashings_disabled_epoch = end;
        let mut pools = Pools::new();
        let pool = &mut pools.operations;
        assert!(pool.add_proposer_slashing(&header_slashing(1)));
        assert!(pool.add_attester_slashing(&vote_slashing(&[2, 3], &[2, 3])));
        let mut step = Step::new(&s, &mut state, &mut shared);
        let contents = pools.choose(&mut step).unwrap();
        assert_eq!(contents.attester_slashings.len(), count, "{fork:?}");
        assert_eq!(contents.proposer_slashings.len(), 1, "{fork:?}");
    }
}

/// A vote that came by gossip may still be one that a block can't have: the gate looks at
/// neither its source nor how old it is.
#[test]
fn from_izar_on_votes_have_to_fit_the_block() {
    let (s, mut state, mut shared) = izar_network();
    let mut step = Step::new(&s, &mut state, &mut shared);
    // A block came in slot 17, and none in the slots around it.
    for slot in [17, 18] {
        *step.state.block_roots.get_mut(slot).unwrap() = [7; 32];
    }
    let mut chosen = |slot: u64, change: fn(&mut AttestationData)| {
        // Nobody knows the root of the block's own slot yet.
        let mut vote = pq_single(&mut step, slot.min(18), 0, 0);
        vote.data.slot = slot;
        vote.attester_index = step.committee(slot, 0).unwrap()[0];
        vote.pq_signature = pq_signature(vote.attester_index);
        change(&mut vote.data);
        let mut votes = SignedVotes::new();
        assert!(votes.add(&mut step, &vote).unwrap());
        let chosen = votes.choose(&mut step, 128).unwrap();
        // What isn't taken would make the block invalid.
        let mut attestation = votes.list(&s, None, None).remove(0);
        attestation.data = vote.data;
        let mut after = step.state.clone();
        let mut shared = Shared::new();
        let mut later = Step::new(&s, &mut after, &mut shared);
        let parent_slot = later.state.latest_block_header.slot;
        let is_valid = later.process_attestation(&attestation, parent_slot).is_ok();
        assert_eq!(is_valid, !chosen.is_empty());
        is_valid
    };
    for slot in [16, 17, 18] {
        assert!(chosen(slot, |_| {}), "{slot}");
        assert!(!chosen(slot, |data| data.index = 2), "{slot}");
        assert!(!chosen(slot, |data| data.source.root = [1; 32]), "{slot}");
        assert!(!chosen(slot, |data| data.source.epoch = 1), "{slot}");
        assert!(!chosen(slot, |data| data.target.epoch = 1), "{slot}");
    }
    // Who votes in the slot of a block can't know its payload yet.
    assert!(chosen(16, |data| data.index = 1));
    assert!(!chosen(17, |data| data.index = 1));
    assert!(chosen(18, |data| data.index = 1));
    // One for the block's own slot is too early.
    assert!(!chosen(19, |_| {}));
}

/// Who voted, by the signatures of an attestation, and by its bits.
fn voters(step: &mut Step, attestation: &Attestation) -> Vec<u64> {
    let voters = step.attesters(attestation).unwrap();
    let signatures: Vec<PqSignature> = voters.iter().map(|index| pq_signature(*index)).collect();
    assert!(attestation.pq_signatures == Seq::new(signatures));
    assert_eq!(attestation.signature, [0; 96]);
    voters
}

#[test]
fn from_izar_on_votes_go_in_one_by_one() {
    let (s, mut state, mut shared) = izar_network();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut votes = SignedVotes::new();
    assert!(votes.is_empty());
    // They come in any order, of all committees.
    for (index, place) in [(1, 2), (0, 3), (1, 0), (0, 0), (0, 1)] {
        let vote = pq_single(&mut step, 18, index, place);
        assert!(votes.add(&mut step, &vote).unwrap());
        assert!(!votes.add(&mut step, &vote).unwrap());
    }
    let mut stranger = pq_single(&mut step, 18, 0, 2);
    stranger.committee_index = 1;
    assert!(votes.add(&mut step, &stranger).is_err());
    assert_eq!(votes.len(), 1);

    let chosen = votes.choose(&mut step, 128).unwrap();
    assert_eq!(chosen.len(), 1);
    assert_eq!(text(&chosen[0].aggregation_bits), "11011010");
    assert!(chosen[0].committee_bits.get(0) && chosen[0].committee_bits.get(1));
    let mut expected = Vec::new();
    for (index, place) in [(0, 0), (0, 1), (0, 3), (1, 0), (1, 2)] {
        expected.push(step.committee(18, index).unwrap()[place]);
    }
    expected.sort();
    assert_eq!(voters(&mut step, &chosen[0]), expected);
    // Those of one committee, and of a slot without any.
    let some = votes.list(&s, Some(18), Some(1));
    assert_eq!(some.len(), 1);
    assert_eq!(text(&some[0].aggregation_bits), "1010");
    assert!(!some[0].committee_bits.get(0) && some[0].committee_bits.get(1));
    voters(&mut step, &some[0]);
    assert!(votes.list(&s, Some(17), None).is_empty());
    assert!(votes.list(&s, None, Some(2)).is_empty());

    // What is in the chain isn't taken again.
    let parent_slot = step.state.latest_block_header.slot;
    step.process_attestation(&chosen[0], parent_slot).unwrap();
    assert!(votes.choose(&mut step, 128).unwrap().is_empty());
    let late = pq_single(&mut step, 18, 1, 3);
    votes.add(&mut step, &late).unwrap();
    let chosen = votes.choose(&mut step, 128).unwrap();
    assert_eq!(voters(&mut step, &chosen[0]), [late.attester_index]);

    // A validator with another key now has to sign again.
    let place = late.attester_index as usize;
    step.state.validators.get_mut(place).unwrap().aside = Aside::new(&Extra {
        pq_pubkey: [9; 40],
        ..Aside::default().get()
    });
    assert!(votes.choose(&mut step, 128).unwrap().is_empty());
    // Votes stay for this epoch and the last one.
    votes.prune(31, s.slots_per_epoch);
    assert!(!votes.is_empty());
    votes.prune(32, s.slots_per_epoch);
    assert!(votes.is_empty());
}

#[test]
fn from_izar_on_a_block_has_room_for_so_many_signatures() {
    let (mut s, mut state, mut shared) = izar_network();
    s.max_orbit_attestation_signatures_per_block = 64;
    let mut votes = SignedVotes::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    // All of the last epoch and this one, but in the slot before only one committee.
    let mut other = Vec::new();
    for slot in 8..19 {
        for index in 0..2 {
            for place in 0..4 {
                let mut vote = pq_single(&mut step, slot, index, place);
                if slot == 18 && index == 1 {
                    continue;
                }
                if slot == 17 && index == 1 {
                    // They think that another block is the head.
                    vote.data.beacon_block_root = [1; 32];
                    if place == 3 {
                        continue;
                    }
                    other.push(vote.attester_index);
                }
                assert!(votes.add(&mut step, &vote).unwrap());
            }
        }
    }
    other.sort();
    // The slot before comes first, then those in time for the source, then the last epoch. The
    // square root of 8 slots is 2, and slot 16 is too old for that.
    let chosen = votes.choose(&mut step, 1000).unwrap();
    let slots: Vec<u64> = chosen.iter().map(|it| it.data.slot).collect();
    assert_eq!(slots, [18, 17, 17, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    // More voted for the first of slot 17.
    assert_eq!(voters(&mut step, &chosen[1]).len(), 4);
    assert_eq!(voters(&mut step, &chosen[2]), other);
    // Only so many signatures, attestations, and votes of the orbit.
    let chosen = votes.choose(&mut step, 9).unwrap();
    let counts: Vec<usize> = chosen.iter().map(|it| it.pq_signatures.len()).collect();
    assert_eq!(counts, [4, 4, 1]);
    let few = Spec {
        max_attestations_izar: 2,
        ..s.clone()
    };
    let mut step = Step::new(&few, &mut state, &mut shared);
    assert_eq!(votes.choose(&mut step, 1000).unwrap().len(), 2);
    let few = Spec {
        max_orbit_attestation_signatures_per_block: 3,
        ..s.clone()
    };
    let mut step = Step::new(&few, &mut state, &mut shared);
    let chosen = votes.choose(&mut step, 1000).unwrap();
    let (mut orbit, mut all) = (0, 0);
    for attestation in &chosen {
        let epoch = attestation.data.target.epoch;
        for voter in voters(&mut step, attestation) {
            all += 1;
            if step.attesting_set(epoch).unwrap().orbit.contains(&voter) {
                orbit += 1;
            }
        }
    }
    // Everyone else is still there: 64 and 19 votes, without the orbit's.
    assert_eq!(orbit, 3);
    assert!(all > 60, "{all}");
    let mut step = Step::new(&few, &mut state, &mut shared);
    for attestation in &chosen {
        step.process_attestation(attestation, 0).unwrap();
    }
}

/// What a slashing has for some validators, each with its own signature.
fn pq_vote_slashing(first: &[u64], second: &[u64]) -> AttesterSlashing {
    let mut slashing = vote_slashing(first, second);
    let signed = |indices: &[u64]| -> Vec<PqSignature> {
        indices.iter().map(|index| pq_signature(*index)).collect()
    };
    slashing.attestation_1.signature = [0; 96];
    slashing.attestation_2.signature = [0; 96];
    slashing.attestation_1.pq_signatures = Seq::new(signed(first));
    slashing.attestation_2.pq_signatures = Seq::new(signed(second));
    slashing
}

#[test]
fn from_izar_on_slashings_are_only_of_those_who_broke_the_rules() {
    let (s, mut state, mut shared) = izar_network();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let everyone: Vec<u64> = (0..64).collect();
    // One of them has 32 names in both, the most that a block of this network has room for.
    let large = pq_vote_slashing(&everyone[..40], &everyone[4..]);
    let parts = parts_of(&s, &large);
    assert!(
        parts
            == [
                pq_vote_slashing(&everyone[4..36], &everyone[4..36]),
                pq_vote_slashing(&everyone[36..40], &everyone[36..40]),
            ]
    );
    let before = s.at(Fork::Heze);
    assert!(parts_of(&before, &large) == [large.clone()]);
    assert!(parts_of(&s, &pq_vote_slashing(&[1, 2], &[3, 4])).is_empty());

    let mut pools = Pools::new();
    for (first, second) in [
        (&everyone[..3], &everyone[1..4]),
        (&everyone[2..40], &everyone[..]),
    ] {
        let slashing = pq_vote_slashing(first, second);
        assert!(pools.operations.add_attester_slashing(&slashing));
    }
    assert!(pools.operations.add_exit(&exit(50)));
    for place in 0..4 {
        for index in 0..2 {
            let vote = pq_single(&mut step, 18, index, place);
            assert!(pools.add_vote(&mut step, &vote, None).unwrap());
        }
    }
    // The larger one fills the block, so nobody can be slashed by the other one.
    let contents = pools.choose(&mut step).unwrap();
    let names = &everyone[2..34];
    assert!(contents.attester_slashings == [pq_vote_slashing(names, names)]);
    // Slashings and votes share the room.
    assert_eq!(contents.attestations[0].pq_signatures.len(), 8);
    assert!(contents.voluntary_exits.is_empty());
    assert!(contents.payload_attestations.is_empty());
    assert!(pools.list_votes(&s, None, None) == contents.attestations);
    let tight = Spec {
        max_attestation_signatures_per_block: 69,
        ..s.clone()
    };
    let mut step = Step::new(&tight, &mut state, &mut shared);
    let contents = pools.choose(&mut step).unwrap();
    assert_eq!(contents.attestations[0].pq_signatures.len(), 5);
    // With room for one more, the other one comes in too, for whom the first one didn't name.
    let wide = Spec {
        max_attester_slashing_signatures_per_block: 80,
        ..s.clone()
    };
    let mut step = Step::new(&wide, &mut state, &mut shared);
    let contents = pools.choose(&mut step).unwrap();
    assert!(
        contents.attester_slashings
            == [
                pq_vote_slashing(&everyone[2..40], &everyone[2..40]),
                pq_vote_slashing(&[1], &[1]),
            ]
    );

    // These signatures are made up.
    let strict = Spec {
        checks_signatures: true,
        ..s.clone()
    };
    let mut step = Step::new(&strict, &mut state, &mut shared);
    let mut contents = contents;
    assert!(!contents.attestations.is_empty());
    contents.keep_signed(&mut step);
    assert!(contents == Contents::empty(&strict));
}
