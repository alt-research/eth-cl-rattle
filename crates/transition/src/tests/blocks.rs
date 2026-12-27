// What a block may have, where the official tests don't reach.

use super::rewards::{spec, state};
use crate::{Shared, Step};
use types::{Attestation, BeaconBlockBody, Bits, Fork, PendingAttestation, Ssz, Tracked};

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
