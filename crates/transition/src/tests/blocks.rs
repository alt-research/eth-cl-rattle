// What a block may have, where the official tests don't reach.

use super::rewards::{spec, state};
use crate::{Shared, Step};
use types::{BeaconBlockBody, Fork, Ssz};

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
