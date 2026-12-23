// The diffs of the archive: each comes back as the state it was made of, whatever changed.
// A diff that was damaged gives no state, the same one, or one with another root, which the
// root in the block tells apart, and never a panic.

use super::explorer::{genesis, spec};
use crate::state_diff::{apply, diff};
use types::{BeaconState, Eth1Data, Fork, PendingDeposit, Spec, Ssz, Validator, encode};

fn deposit(seed: u8) -> PendingDeposit {
    PendingDeposit {
        pubkey: [seed; 48],
        withdrawal_credentials: [seed; 32],
        amount: 32_000_000_000 + seed as u64,
        signature: [seed; 96],
        slot: seed as u64,
    }
}

/// A state of Electra, and a later one with changes of every kind.
fn two_states(s: &Spec) -> (BeaconState, BeaconState) {
    let mut old = genesis(s, 2);
    for seed in 0..40 {
        old.pending_deposits.push(deposit(seed));
    }
    let mut new = old.clone();
    new.slot = 1234;
    // Balances go up and down, and one by more than half of what a number can be.
    for (i, change) in [(0usize, 5u64), (3, 0), (9, u64::MAX - 7)] {
        let balance = new.balances.get_mut(i).unwrap();
        *balance = balance.wrapping_add(change);
    }
    *new.balances.get_mut(5).unwrap() -= 1_000_000;
    *new.inactivity_scores.get_mut(7).unwrap() = 12;
    *new.previous_epoch_participation.get_mut(2).unwrap() = 7;
    new.validators.get_mut(4).unwrap().exit_epoch = 99;
    // New validators come at the end.
    for seed in 200..203u8 {
        new.validators.push(Validator {
            pubkey: [seed; 48],
            withdrawal_credentials: [seed; 32],
            effective_balance: 32_000_000_000,
            slashed: false,
            activation_eligibility_epoch: 3,
            activation_epoch: 5,
            exit_epoch: u64::MAX,
            withdrawable_epoch: u64::MAX,
            version: 0,
            pq_pubkey: [0; 40],
            vrf_root: [0; 40],
            execution_address: [0; 20],
            max_effective_balance: 0,
        });
        new.balances.push(32_000_000_000);
        new.inactivity_scores.push(0);
        new.previous_epoch_participation.push(0);
        new.current_epoch_participation.push(1);
    }
    // A list before the deposits grows, so that they move, and the first of them go.
    new.eth1_data_votes.push(Eth1Data {
        deposit_root: [1; 32],
        deposit_count: 9,
        block_hash: [2; 32],
    });
    let rest: Vec<PendingDeposit> = new.pending_deposits.to_vec().split_off(3);
    new.pending_deposits.replace(rest);
    new.pending_deposits.push(deposit(77));
    *new.randao_mixes.get_mut(3).unwrap() = [8; 32];
    (old, new)
}

#[test]
fn a_diff_leads_back_to_its_state() {
    let s = spec(Fork::Electra).at(Fork::Electra);
    let (old, new) = two_states(&s);
    for (from, to) in [(&old, &new), (&new, &old), (&old, &old)] {
        let made = diff(&s, from, &s, to).unwrap();
        let (s2, back) = apply(&s, &s, from, &made).unwrap();
        assert_eq!(s2.fork, s.fork);
        assert!(encode(&s2, &back) == encode(&s, to));
    }
    // A diff of no change is small, though the state isn't.
    let same = diff(&s, &old, &s, &old).unwrap();
    assert!(same.len() * 20 < encode(&s, &old).len(), "{}", same.len());
}

#[test]
fn a_damaged_diff_is_told_apart() {
    let s = spec(Fork::Electra).at(Fork::Electra);
    let (old, new) = two_states(&s);
    let made = diff(&s, &old, &s, &new).unwrap();
    let right = encode(&s, &new);
    let root = new.root(&s);
    let (mut none, mut same, mut other) = (0, 0, 0);
    for bit in 0..made.len() * 8 {
        let mut changed = made.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        match apply(&s, &s, &old, &changed) {
            None => none += 1,
            Some((s2, state)) if encode(&s2, &state) == right => same += 1,
            Some((s2, state)) => {
                assert!(state.root(&s2) != root, "bit {bit}");
                other += 1;
            }
        }
    }
    for size in 0..made.len() {
        let state = apply(&s, &s, &old, &made[..size]);
        assert!(state.is_none_or(|(s2, state)| state.root(&s2) != root));
    }
    println!("{none} without a state, {same} with the same, {other} with another");
    assert!(none > same + other);
}
