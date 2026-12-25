// Finding validators by their public keys, one by one and many at once.

use super::rewards::{spec, state};
use crate::{Shared, Step};
use types::{BeaconState, Fork, PendingDeposit, Pubkey, Validator};

/// Keys that share two bytes with others, and that aren't in order.
fn pubkey(number: u64) -> Pubkey {
    let mut pubkey = [0xa0; 48];
    let mixed = number.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    pubkey[1] = mixed as u8 % 8;
    pubkey[2] = (mixed >> 8) as u8 % 4;
    pubkey[40..].copy_from_slice(&number.to_be_bytes());
    pubkey
}

fn add(state: &mut BeaconState, numbers: std::ops::Range<u64>) {
    for number in numbers {
        let first: Validator = state.validators.get(0).unwrap().clone();
        state.validators.push(Validator {
            pubkey: pubkey(number),
            ..first
        });
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
}

fn plainly(state: &BeaconState, pubkey: &Pubkey) -> Option<usize> {
    let validators = state.validators.to_vec();
    validators.iter().position(|one| one.pubkey == *pubkey)
}

#[test]
fn validators_are_found_by_their_keys() {
    let s = spec(Fork::Electra);
    let mut state = state(&s);
    let start = state.validators.len();
    add(&mut state, 0..3000);
    let mut other = state.clone();
    let mut shared = Shared::default();
    let mut step = Step::new(&s, &mut state, &mut shared);
    // Some that are there, one of them twice, and some that come later or never.
    let wanted: Vec<Pubkey> = [5, 2999, 0, 3000, 5, 1500, 3009, 3010, 9999]
        .map(pubkey)
        .to_vec();
    step.look_for(&wanted[..6]);
    assert_eq!(step.absent.entries(), [(pubkey(3000), start + 3000)]);
    for pubkey in &wanted {
        assert_eq!(step.find(pubkey), plainly(step.state, pubkey));
    }
    assert_eq!(step.find(&pubkey(3009)), None);
    // What wasn't there is found once it is.
    add(step.state, 3000..3010);
    assert_eq!(step.find(&pubkey(3000)), Some(start + 3000));
    step.look_for(&wanted);
    for pubkey in &wanted {
        assert_eq!(step.find(pubkey), plainly(step.state, pubkey));
    }
    assert_eq!(step.find(&pubkey(3009)), Some(start + 3009));
    assert_eq!(step.find(&pubkey(3010)), None);

    // Another state has other validators there. What is known from the first one isn't taken over.
    add(&mut other, 5000..5005);
    let mut step = Step::new(&s, &mut other, &mut shared);
    assert_eq!(step.find(&pubkey(3000)), None);
    assert_eq!(step.find(&pubkey(5000)), Some(start + 3000));
    step.look_for(&[pubkey(3001), pubkey(5001), pubkey(7)]);
    assert_eq!(step.find(&pubkey(3001)), None);
    assert_eq!(step.find(&pubkey(5001)), Some(start + 3001));
    assert_eq!(step.find(&pubkey(7)), Some(start + 7));

    // All of a list, or nothing.
    let some = [pubkey(5004), pubkey(1), pubkey(5004)];
    let places = shared.places(&other.validators, &some);
    assert_eq!(
        places.unwrap(),
        [start + 3004, start + 1, start + 3004].to_vec()
    );
    assert!(shared.places(&other.validators, &[pubkey(3002)]).is_err());
}

/// Two deposits for a new validator make one, however they are looked for.
#[test]
fn deposits_in_one_epoch_for_the_same_new_validator() {
    let mut s = spec(Fork::Electra);
    s.checks_signatures = false;
    let mut state = state(&s);
    let start = state.validators.len();
    add(&mut state, 0..100);
    let first = state.validators.get(0).unwrap().pubkey;
    state.deposit_requests_start_index = 0;
    for pubkey in [pubkey(500), first, pubkey(500), pubkey(99)] {
        state.pending_deposits.push(PendingDeposit {
            pubkey,
            withdrawal_credentials: [1; 32],
            amount: 1_000_000_000,
            signature: [0; 96],
            slot: 0,
        });
    }
    let mut shared = Shared::default();
    let before = *state.balances.get(0).unwrap();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.process_pending_deposits().unwrap();
    assert_eq!(state.pending_deposits.len(), 0);
    assert_eq!(state.validators.len(), start + 101);
    let balances = state.balances.to_vec();
    assert_eq!(balances[start + 100], 2_000_000_000);
    assert_eq!(balances[0], before + 1_000_000_000);
    assert_eq!(balances[start + 99], 33_000_000_000);
}

/// How long it takes with as many validators as a large network has. It is only run by hand.
#[test]
#[ignore = "makes 1.7 million validators"]
fn times_with_many_validators() {
    let s = spec(Fork::Electra);
    let mut state = state(&s);
    add(&mut state, 0..1_740_000);
    // Two bytes of these are as good as random, like those of real keys.
    let pubkey = |number: u64| {
        let mut pubkey = pubkey(number);
        let mixed = number.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        pubkey[1..3].copy_from_slice(&(mixed as u16).to_le_bytes());
        pubkey
    };
    for index in state.validators.len() - 1_740_000..state.validators.len() {
        let validator = state.validators.get_mut(index).unwrap();
        let mut number = [0; 8];
        number.copy_from_slice(&validator.pubkey[40..]);
        validator.pubkey = pubkey(u64::from_be_bytes(number));
    }
    let time = |name: &str, act: &mut dyn FnMut(&mut Step)| {
        let mut times = Vec::new();
        for _ in 0..7 {
            let mut state = state.clone();
            let mut shared = Shared::default();
            let mut step = Step::new(&s, &mut state, &mut shared);
            let start = std::time::Instant::now();
            act(&mut step);
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!("{name}: {:.1} ms", times[3]);
    };
    let unknown: Vec<Pubkey> = (2_000_000..2_000_016).map(pubkey).collect();
    let known: Vec<Pubkey> = (0..1000).map(|i| pubkey(i * 1700)).collect();
    time("one unknown key", &mut |step| {
        step.find(&unknown[0]);
    });
    time("16 unknown keys, one by one", &mut |step| {
        for pubkey in &unknown {
            step.find(pubkey);
        }
    });
    time("16 unknown keys at once", &mut |step| {
        step.look_for(&unknown);
        for pubkey in &unknown {
            assert!(step.find(pubkey).is_none());
        }
    });
    time("1000 known keys at once", &mut |step| {
        step.look_for(&known);
        for pubkey in &known {
            assert!(step.find(pubkey).is_some());
        }
    });
    time("1000 known keys, one by one", &mut |step| {
        for pubkey in &known {
            step.find(pubkey);
        }
    });
}
