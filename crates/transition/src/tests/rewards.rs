// The rewards that the Beacon API shows, against what the same steps of the transition pay.

use crate::constants::GENESIS_EPOCH;
use crate::edit::Edit;
use crate::{Shared, Step};
use types::{
    Aside, Attestation, AttestationData, AttesterSlashing, AttestingSet, BeaconBlock, BeaconState,
    Bits, Extra, FAR_FUTURE, FORKS, Fork, IndexedAttestation, Memo, PendingAttestation,
    PqSignature, ProposerSlashing, Seq, Spec, Ssz, SyncCommittee, Validator,
};

const COUNT: usize = 64;
const BALANCE: u64 = 32_000_000_000;
/// The first validator that is in the orbit, from Izar on.
const ORBIT_START: u64 = 56;

/// All forks up to one have started.
pub(super) fn spec(fork: Fork) -> Spec {
    let mut spec = Spec::minimal(fork);
    for i in 0..=fork.index() {
        spec.epochs[i] = 0;
    }
    spec.checks_signatures = false;
    spec
}

/// The end of the third epoch. Of the previous one, some validators missed some duties, one
/// is slashed and one has left. All block roots are zero.
pub(super) fn state(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.slot = 3 * s.slots_per_epoch - 1;
    for index in 0..COUNT {
        state.validators.push(Validator {
            pubkey: [index as u8 + 1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: BALANCE - (index as u64 % 3) * s.effective_balance_increment,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: if index == 21 { 1 } else { FAR_FUTURE },
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::new(&Extra {
                slashed: index == 20,
                ..Aside::default().get()
            }),
        });
        state.balances.push(BALANCE);
        if s.has(Fork::Altair) {
            let flags = match index {
                0..5 => 0,
                5..9 => 0b001,
                9..12 => 0b011,
                _ => 0b111,
            };
            state.previous_epoch_participation.push(flags);
            state.current_epoch_participation.push(0);
            state.inactivity_scores.push(index as u64 % 2);
        }
    }
    if s.has(Fork::Izar) {
        state.attesting_sets = Memo::new(Seq::new(attesting_sets()));
    }
    state
}

/// From Izar on, the first ones are the core of each epoch and the last ones its orbit. Who
/// has left is in neither.
fn attesting_sets() -> Vec<AttestingSet> {
    let mut core = Vec::new();
    for index in 0..ORBIT_START {
        if index != 21 {
            core.push(index);
        }
    }
    let orbit: Vec<u64> = (ORBIT_START..COUNT as u64).collect();
    // The epochs 3, 1 and 2, each in its place.
    let mut sets = Vec::new();
    for epoch in [3, 1, 2] {
        sets.push(AttestingSet {
            epoch,
            core: Seq::new(core.clone()),
            orbit: Seq::new(orbit.clone()),
            orbit_candidate_count: 2 * orbit.len() as u64,
        });
    }
    sets
}

/// The signed part of the difference between two balances.
fn gained(before: &BeaconState, after: &BeaconState) -> Vec<i64> {
    let mut list = Vec::new();
    for i in 0..COUNT {
        list.push(*after.balances.get(i).unwrap() as i64 - *before.balances.get(i).unwrap() as i64);
    }
    list
}

/// Votes in the previous epoch of Phase 0. A committee's first member stays away.
fn add_pending(step: &mut Step) -> Vec<u64> {
    let mut away = Vec::new();
    let slots = step.s.slots_per_epoch;
    for slot in slots..2 * slots {
        let members = step.committee(slot, 0).unwrap();
        away.push(members[0]);
        let mut bits = Bits::zeros(members.len());
        for i in 1..members.len() {
            bits.set(i, true);
        }
        let mut data = AttestationData::zero(&step.s);
        data.slot = slot;
        data.target.epoch = 1;
        step.state
            .previous_epoch_attestations
            .push(PendingAttestation {
                aggregation_bits: bits,
                data,
                inclusion_delay: 1 + slot % 3,
                proposer_index: 40,
            });
    }
    away
}

#[test]
fn attestations_bring_what_the_epoch_pays() {
    for fork in FORKS {
        // With the finality of long ago, nobody can win anything.
        for is_leaking in [false, true] {
            let mut s = spec(fork);
            if is_leaking {
                s.min_epochs_to_inactivity_penalty = 0;
            }
            let mut before = state(&s);
            let mut shared = Shared::new();
            if fork == Fork::Phase0 {
                add_pending(&mut Step::new(&s, &mut before, &mut shared));
            }
            let mut copy = before.clone();
            let shown = Step::new(&s, &mut copy, &mut shared)
                .attestation_rewards()
                .unwrap();
            let mut paid = before.clone();
            let mut step = Step::new(&s, &mut paid, &mut shared);
            step.process_justification_and_finalization().unwrap();
            if s.has(Fork::Altair) {
                step.process_inactivity_updates().unwrap();
            }
            let parts = step.reward_parts().unwrap();
            step.process_rewards_and_penalties().unwrap();
            let gained = gained(&before, &paid);
            let mut is_there = [false; 2];
            for i in 0..COUNT {
                let mut sum = 0;
                for part in &shown.parts {
                    sum += part.rewards[i] as i64 - part.penalties[i] as i64;
                }
                is_there[(sum > 0) as usize] |= sum != 0;
                if fork == Fork::Phase0 && i == 40 {
                    // It gets something for the votes that it included, too.
                    assert!(parts[3].rewards[i] > shown.parts[3].rewards[i]);
                    sum += (parts[3].rewards[i] - shown.parts[3].rewards[i]) as i64;
                }
                assert_eq!(sum, gained[i], "{fork:?} {i}");
                assert_eq!(shown.is_eligible[i], i != 21);
                if i == 21 {
                    assert_eq!(sum, 0);
                }
            }
            assert_eq!(is_there, [true, !is_leaking], "{fork:?}");
        }
    }
}

/// Balances stop at zero after each penalty, or before Altair after all of them together.
#[test]
fn small_balances_stop_at_zero_in_the_right_order() {
    for fork in FORKS {
        for is_leaking in [false, true] {
            let mut s = spec(fork);
            if is_leaking {
                s.min_epochs_to_inactivity_penalty = 0;
            }
            let mut state = state(&s);
            let mut shared = Shared::new();
            if fork == Fork::Phase0 {
                add_pending(&mut Step::new(&s, &mut state, &mut shared));
            }
            let mut step = Step::new(&s, &mut state, &mut shared);
            let parts = step.reward_parts().unwrap();
            let mut expected = Vec::new();
            for i in 0..COUNT {
                // From nothing up to a bit more than all penalties together.
                let mut most = 1;
                for part in &parts {
                    most += part.penalties[i];
                }
                let old = most * (i as u64 % 7) / 5;
                step.state.balances.set(i, old).unwrap();
                let (mut balance, mut penalties) = (old, 0);
                for part in &parts {
                    balance += part.rewards[i];
                    if fork == Fork::Phase0 {
                        penalties += part.penalties[i];
                    } else {
                        balance = balance.saturating_sub(part.penalties[i]);
                    }
                }
                expected.push(balance.saturating_sub(penalties));
            }
            step.process_rewards_and_penalties().unwrap();
            assert_eq!(state.balances.to_vec(), expected, "{fork:?} {is_leaking}");
            assert!(expected.contains(&0) && expected.iter().any(|balance| *balance > 0));
        }
    }
}

#[test]
fn the_ideal_is_what_the_best_ones_get() {
    for fork in FORKS {
        let s = spec(fork);
        let mut state = state(&s);
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        let away = if fork == Fork::Phase0 {
            add_pending(&mut step)
        } else {
            Vec::new()
        };
        let shown = step.attestation_rewards().unwrap();
        let most = match fork {
            Fork::Izar => 8192,
            _ if fork >= Fork::Electra => 2048,
            _ => 32,
        };
        assert_eq!(shown.ideal.len(), most);
        let mut count = 0;
        for i in 12..COUNT {
            if i == 20 || i == 21 || away.contains(&(i as u64)) {
                continue;
            }
            if fork >= Fork::Izar && i as u64 >= ORBIT_START {
                // Who is only sometimes drawn gets more for it.
                let core = shown.parts[1].rewards[i - 9];
                assert!(shown.parts[1].rewards[i] > core, "{i}");
                continue;
            }
            count += 1;
            let ideal = shown.ideal[31 - i % 3];
            let balance = BALANCE - (i as u64 % 3) * s.effective_balance_increment;
            assert_eq!(ideal.effective_balance, balance);
            assert_eq!(ideal.source, shown.parts[0].rewards[i]);
            assert_eq!(ideal.target, shown.parts[1].rewards[i]);
            assert_eq!(ideal.head, shown.parts[2].rewards[i]);
            assert!(ideal.source > 0 && ideal.target > 0 && ideal.head > 0);
            assert_eq!(ideal.inclusion.is_some(), fork == Fork::Phase0);
            if let Some(inclusion) = ideal.inclusion {
                assert!(shown.parts[3].rewards[i] <= inclusion);
            }
        }
        assert!(count > 40);
    }
}

#[test]
fn the_first_epoch_has_no_rewards() {
    let s = spec(Fork::Fulu);
    let mut state = state(&s);
    state.slot = s.slots_per_epoch - 1;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    assert_eq!(step.current_epoch(), GENESIS_EPOCH);
    assert!(step.attestation_rewards().is_err());
}

fn proposer_slashing(s: &Spec, index: u64) -> ProposerSlashing {
    let mut slashing = ProposerSlashing::zero(s);
    slashing.signed_header_1.message.proposer_index = index;
    slashing.signed_header_2.message.proposer_index = index;
    slashing.signed_header_2.message.body_root = [1; 32];
    slashing
}

/// One for each attester, from Izar on. Nobody looks at what is in them.
fn pq_signatures(s: &Spec, count: usize) -> Vec<PqSignature> {
    let count = if s.has(Fork::Izar) { count } else { 0 };
    vec![PqSignature::zero(s); count]
}

fn attester_slashing(s: &Spec, indices: &[u64]) -> AttesterSlashing {
    let mut slashing = AttesterSlashing::zero(s);
    for attestation in [&mut slashing.attestation_1, &mut slashing.attestation_2] {
        let mut data = AttestationData::zero(s);
        data.target.epoch = 1;
        *attestation = IndexedAttestation {
            attesting_indices: Seq::new(indices.to_vec()),
            data,
            signature: [0; 96],
            pq_signatures: Seq::new(pq_signatures(s, indices.len())),
        };
    }
    slashing.attestation_2.data.beacon_block_root = [1; 32];
    slashing
}

/// A block with some of everything that brings rewards.
fn block(step: &mut Step) -> BeaconBlock {
    let s = step.s.clone();
    let mut block = BeaconBlock::zero(&s);
    block.slot = step.state.slot;
    block.proposer_index = step.proposer().unwrap();
    let slot = block.slot - 1;
    let members = step.committee(slot, 0).unwrap();
    let mut attestation = Attestation::zero(&s);
    attestation.aggregation_bits = Bits::zeros(members.len());
    for i in 0..members.len() {
        attestation.aggregation_bits.set(i, true);
    }
    if s.has(Fork::Electra) {
        attestation.committee_bits.set(0, true);
    }
    attestation.data.slot = slot;
    attestation.data.target.epoch = slot / s.slots_per_epoch;
    attestation.pq_signatures = Seq::new(pq_signatures(&s, members.len()));
    // The second one brings nothing new.
    block.body.attestations = Seq::new(vec![attestation.clone(), attestation]);
    // The parent's payload didn't come.
    block
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash = [8; 32];
    for i in 0..5 {
        block.body.sync_aggregate.sync_committee_bits.set(i, true);
    }
    block
}

fn with_committee(s: &Spec, state: &mut BeaconState) {
    let mut keys = Vec::new();
    for i in 0..s.sync_committee_size {
        // Some are in it more than once.
        keys.push([i as u8 % 24 + 1; 48]);
    }
    state.current_sync_committee = Memo::new(SyncCommittee {
        pubkeys: Seq::new(keys),
        aggregate_pubkey: [0; 48],
    });
}

#[test]
fn a_block_brings_its_proposer_what_its_parts_pay() {
    for fork in FORKS {
        let s = spec(fork);
        let mut before = state(&s);
        if fork >= Fork::Fulu {
            before.proposer_lookahead = Seq::new(vec![30; 2 * s.slots_per_epoch as usize]);
        }
        with_committee(&s, &mut before);
        let mut shared = Shared::new();
        let mut copy = before.clone();
        let mut step = Step::new(&s, &mut copy, &mut shared);
        let mut block = block(&mut step);
        let proposer = block.proposer_index as usize;
        // Three validators that don't propose this block. Two proofs name the second one.
        let mut others = Vec::new();
        for i in 24..COUNT as u64 {
            if i as usize != proposer && others.len() < 3 {
                others.push(i);
            }
        }
        block.body.proposer_slashings = Seq::new(vec![proposer_slashing(&s, others[0])]);
        block.body.attester_slashings = Seq::new(vec![
            attester_slashing(&s, &others[..2]),
            attester_slashing(&s, &others[1..]),
        ]);
        let shown = step.block_rewards(&block);
        if fork == Fork::Phase0 {
            assert!(shown.is_err());
            continue;
        }
        let shown = shown.unwrap();
        let mut paid = before.clone();
        let mut step = Step::new(&s, &mut paid, &mut shared);
        let parent_slot = step.state.latest_block_header.slot;
        step.process_operations(&block.body, parent_slot).unwrap();
        let mut sums = [0u64; 3];
        for (sum, index) in sums.iter_mut().zip(&others) {
            let balance = BALANCE - (*index % 3) * s.effective_balance_increment;
            *sum = balance / if fork >= Fork::Electra { 4096 } else { 512 };
        }
        assert_eq!(shown.proposer_slashings, sums[0], "{fork:?}");
        // The first one was slashed already.
        assert_eq!(shown.attester_slashings, sums[1] + sums[2]);
        assert!(shown.attestations > 0);
        let gain = paid.balances.get(proposer).unwrap() - before.balances.get(proposer).unwrap();
        let without_sync = shown.total().unwrap() - shown.sync_aggregate;
        assert_eq!(gain, without_sync);

        let mut step = Step::new(&s, &mut paid, &mut shared);
        let list = step.sync_committee_rewards(&block.body.sync_aggregate);
        if fork >= Fork::Izar {
            assert!(list.is_err() && shown.sync_aggregate == 0);
            continue;
        }
        let list = list.unwrap();
        assert_eq!(list.len() as u64, s.sync_committee_size);
        let middle = paid.clone();
        let mut step = Step::new(&s, &mut paid, &mut shared);
        step.process_sync_aggregate(&block.body.sync_aggregate)
            .unwrap();
        let mut expected = vec![0i64; COUNT];
        for (index, amount, has_signed) in list {
            assert!(amount > 0);
            let amount = amount as i64;
            expected[index as usize] += if has_signed { amount } else { -amount };
        }
        assert!(expected[0] == 0 && expected[5] < 0);
        assert!(shown.sync_aggregate > 0);
        expected[proposer] += shown.sync_aggregate as i64;
        assert_eq!(gained(&middle, &paid), expected);
    }
}

/// A proposer can include the proof against itself. It loses more than it gains, so its
/// balance doesn't show the reward.
#[test]
fn a_proposer_can_slash_itself() {
    let s = spec(Fork::Electra);
    let mut state = state(&s);
    with_committee(&s, &mut state);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut block = block(&mut step);
    let index = block.proposer_index;
    let balance = step.validator(index).unwrap().effective_balance;
    block.body.proposer_slashings = Seq::new(vec![proposer_slashing(&s, index)]);
    let shown = step.block_rewards(&block).unwrap();
    assert_eq!(shown.proposer_slashings, balance / 4096);
    assert!(shown.attestations > 0);
}

/// The payload that a block of Gloas says was there decides whether votes for it were right.
#[test]
fn a_parent_payload_makes_votes_right() {
    let s = spec(Fork::Gloas);
    let mut before = state(&s);
    with_committee(&s, &mut before);
    before.proposer_lookahead = Seq::new(vec![30; 2 * s.slots_per_epoch as usize]);
    // The parent is two slots back, and the votes for the slot between say that its payload
    // was there.
    before.latest_block_header.slot = before.slot - 2;
    before.latest_execution_payload_bid.block_hash = [7; 32];
    let requests = types::ExecutionRequests::zero(&s);
    before.latest_execution_payload_bid.execution_requests_root = requests.root(&s);
    let mut shared = Shared::new();
    let mut rewards = Vec::new();
    for parent_hash in [[7; 32], [8; 32]] {
        let mut state = before.clone();
        let mut step = Step::new(&s, &mut state, &mut shared);
        let mut block = block(&mut step);
        let mut attestations = block.body.attestations.to_vec();
        for attestation in &mut attestations {
            attestation.data.index = 1;
        }
        block.body.attestations = Seq::new(attestations);
        block
            .body
            .signed_execution_payload_bid
            .message
            .parent_block_hash = parent_hash;
        rewards.push(step.block_rewards(&block).unwrap().attestations);
    }
    assert!(rewards[0] > rewards[1], "{rewards:?}");
}
