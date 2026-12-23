// What becomes of registered keys when their owners leave in Heze. The official tests of
// v1.7.1 only cover networks without Izar.

use super::rewards::{spec, state};
use crate::{Shared, Step};
use types::{BeaconState, FAR_FUTURE, Fork, Spec, ValidatorPqRegistrationRequest};

const ADDRESS: [u8; 20] = [7; 20];

/// Heze, and Izar from some epoch on.
fn heze(izar: u64) -> Spec {
    let mut s = spec(Fork::Heze);
    s.epochs[Fork::Izar.index()] = izar;
    s
}

fn pubkey(index: u8) -> [u8; 48] {
    [index + 1; 48]
}

/// A validator registers a key of its own.
fn own(index: u8) -> ValidatorPqRegistrationRequest {
    ValidatorPqRegistrationRequest {
        source_address: ADDRESS,
        validator_pubkey: pubkey(index),
        pq_data: [index + 100; 80],
        sweep_threshold: 0,
    }
}

/// A validator names the one that shall have its balance.
fn give(index: u8, taker: u8) -> ValidatorPqRegistrationRequest {
    let mut request = own(index);
    request.pq_data = [0; 80];
    request.pq_data[32..].copy_from_slice(&pubkey(taker));
    request
}

/// Whose registrations there are.
fn registered(state: &BeaconState) -> Vec<u64> {
    let list = state.validator_pq_registrations.to_vec();
    list.iter().map(|one| one.validator_index).collect()
}

#[test]
fn registrations_of_those_who_leave() {
    for (izar, left) in [(FAR_FUTURE, vec![0, 3, 2]), (100, vec![0, 1, 2, 3])] {
        let s = heze(izar);
        assert_eq!(s.keeps_registrations(), izar != FAR_FUTURE);
        let mut state = state(&s);
        for index in 0..8 {
            let validator = state.validators.get_mut(index).unwrap();
            validator.withdrawal_credentials[0] = 1;
            validator.withdrawal_credentials[12..].copy_from_slice(&ADDRESS);
        }
        let mut shared = Shared::default();
        let mut step = Step::new(&s, &mut state, &mut shared);
        for index in 0..4 {
            step.process_validator_pq_registration(&own(index)).unwrap();
        }
        assert_eq!(registered(step.state), [0, 1, 2, 3]);
        step.initiate_exit(1).unwrap();
        assert_eq!(registered(step.state), left);
        // Nobody can give its balance to one that leaves, but to others.
        step.process_validator_pq_registration(&give(5, 1)).unwrap();
        assert_eq!(registered(step.state), left);
        step.process_validator_pq_registration(&give(5, 2)).unwrap();
        assert_eq!(registered(step.state).last(), Some(&5));
        // A key can't be taken as long as its registration is there.
        let mut thief = own(6);
        thief.pq_data = own(1).pq_data;
        step.process_validator_pq_registration(&thief).unwrap();
        let is_free = registered(step.state).last() == Some(&6);
        assert_eq!(is_free, izar == FAR_FUTURE);
    }
}
