// Two chains that part, with one `Shared` for both, against the same chains made without anything
// that is kept from one step to the next. A kept value that is used for the wrong chain, or that
// is out of date, makes their states differ.

use super::rewards::{spec, state};
use crate::edit::Edit;
use crate::{Shared, Step};
use types::{Attestation, BeaconState, Bits, FAR_FUTURE, Fork, Root, Spec, Ssz, Validator};

/// Numbers that look random, and are the same in each run.
struct Draws(u64);

impl Draws {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n.max(1)
    }
}

/// What a block of a chain does here: a header and randomness of its own, votes, and now and
/// then a slashing, an exit, a change of a balance or a new validator.
fn block(step: &mut Step, draws: &mut Draws, chain: u8) {
    let s = step.s.clone();
    let slot = step.state.slot;
    let mut body_root = [chain; 32];
    body_root[..8].copy_from_slice(&draws.below(u64::MAX).to_le_bytes());
    let header = &mut step.state.latest_block_header;
    header.slot = slot;
    header.body_root = body_root;
    header.state_root = [0; 32];
    let epoch = step.current_epoch();
    let place = (epoch % s.epochs_per_historical_vector) as usize;
    let mut mix = *step.state.randao_mixes.at(place).unwrap();
    mix[draws.below(32) as usize] ^= 1 + draws.below(255) as u8;
    step.state.randao_mixes.set(place, mix).unwrap();

    for _ in 0..draws.below(4) {
        let back = 1 + draws.below(s.slots_per_epoch);
        let Some(vote_slot) = slot.checked_sub(back) else {
            continue;
        };
        let per_slot = step
            .committees(vote_slot / s.slots_per_epoch)
            .unwrap()
            .per_slot;
        let index = draws.below(per_slot);
        let members = step.committee(vote_slot, index).unwrap();
        let mut attestation = Attestation::zero(&s);
        attestation.aggregation_bits = Bits::zeros(members.len());
        for i in 0..members.len() {
            attestation.aggregation_bits.set(i, draws.below(3) > 0);
        }
        attestation.aggregation_bits.set(0, true);
        if s.has(Fork::Electra) {
            attestation.committee_bits.set(index as usize, true);
        } else {
            attestation.data.index = index;
        }
        let data = &mut attestation.data;
        data.slot = vote_slot;
        data.target.epoch = vote_slot / s.slots_per_epoch;
        data.source = if data.target.epoch == epoch {
            step.state.current_justified_checkpoint
        } else {
            step.state.previous_justified_checkpoint
        };
        let parent_slot = step.state.latest_block_header.slot;
        // Some votes are too old, which changes nothing.
        let _ = step.process_attestation(&attestation, parent_slot);
    }
    let count = step.state.validators.len() as u64;
    let place = draws.below(count) as usize;
    match draws.below(8) {
        0 if !step.state.validators.at(place).unwrap().slashed() => step.slash(place).unwrap(),
        1 => step.initiate_exit(place).unwrap(),
        2 => {
            let balance = draws.below(40) * 1_000_000_000;
            step.state.balances.set(place, balance).unwrap();
        }
        3 => add_validator(step, draws),
        _ => {}
    }
}

/// A validator that comes with a deposit, and can be active from a later epoch on.
fn add_validator(step: &mut Step, draws: &mut Draws) {
    let s = step.s.clone();
    let epoch = step.current_epoch();
    let mut pubkey = [0xa0; 48];
    pubkey[..8].copy_from_slice(&draws.below(u64::MAX).to_le_bytes());
    step.state.validators.push(Validator {
        pubkey,
        withdrawal_credentials: [1; 32],
        effective_balance: 32_000_000_000,
        activation_eligibility_epoch: epoch,
        activation_epoch: epoch + 1 + s.max_seed_lookahead,
        exit_epoch: FAR_FUTURE,
        withdrawable_epoch: FAR_FUTURE,
        aside: Default::default(),
    });
    step.state.balances.push(32_000_000_000);
    if s.has(Fork::Altair) {
        step.state.previous_epoch_participation.push(0);
        step.state.current_epoch_participation.push(0);
        step.state.inactivity_scores.push(0);
    }
}

/// The roots of the states of both chains after each of their blocks, which come in turns. With
/// `keeps`, both chains share what is kept, and each step checks its sums against a new count.
fn roots(s: &Spec, seed: u64, keeps: bool) -> Vec<Root> {
    let start = state(s);
    let mut chains: [BeaconState; 2] = [start.clone(), start];
    let mut forks = [s.fork; 2];
    let mut draws = [Draws(seed), Draws(seed.wrapping_add(1))];
    let mut shared = Shared::new();
    let mut roots = Vec::new();
    let mut turn = Draws(seed.wrapping_add(2));
    // Up to four epochs, so that the first sync committee period doesn't end.
    let end = 7 * s.slots_per_epoch - 1;
    while chains[0].slot < end || chains[1].slot < end {
        let chain = turn.below(2) as usize;
        if chains[chain].slot >= end {
            continue;
        }
        let mut new = Shared::new();
        let kept = if keeps { &mut shared } else { &mut new };
        let at = s.at(forks[chain]);
        let mut step = Step::new(&at, &mut chains[chain], kept);
        let slot = (step.state.slot + 1 + draws[chain].below(3)).min(end);
        step.process_slots(slot).unwrap();
        block(&mut step, &mut draws[chain], chain as u8);
        if keeps {
            assert_eq!(step.has_right_totals(), Ok(true));
        }
        forks[chain] = step.s.fork;
        roots.push(step.state_root());
    }
    roots
}

#[test]
fn kept_values_follow_each_chain() {
    let mut specs = Vec::new();
    for fork in [
        Fork::Phase0,
        Fork::Altair,
        Fork::Deneb,
        Fork::Electra,
        Fork::Gloas,
    ] {
        specs.push(spec(fork));
    }
    // A fork starts in the middle.
    for (fork, next) in [(Fork::Deneb, Fork::Electra), (Fork::Fulu, Fork::Gloas)] {
        let mut s = spec(fork);
        s.epochs[next.index()] = 4;
        specs.push(s);
    }
    for s in &specs {
        for seed in 0..4 {
            let kept = roots(s, seed, true);
            assert!(kept.len() > 20);
            assert!(kept == roots(s, seed, false), "{:?} {seed}", s.fork);
        }
    }
}
