// What `Step::apply_unchecked` leaves to be checked of a block: its signatures, for which the
// keys of tens of thousands of voters have to be added up, and the root of the state. The first
// is shared out among some threads. The root is worked out on others at the same time. Most of it
// is one thread's work after an ordinary block, except for the list of who voted in the epoch.
//
// Each thread checks a batch of signatures of its own, which costs one more pairing and one more
// final exponentiation than a single batch for all. So the work is a bit more in all, and done
// much sooner.

use crate::threads::both;
use crate::trees::refresh_state;
use bls::{KeySum, SignatureSet, verify_batch};
use std::sync::Arc;
use transition::{Outcome, PqCheck, Shared, Unchecked, WRONG_SIGNATURE, ensure};
use types::{BeaconState, Spec, Ssz, Validator, Validators};

/// A thread gets at least so many signatures, those from Izar on, or keys to add up.
pub const FEWEST_SETS: usize = 3;
pub const FEWEST_PQ_CHECKS: usize = 8;
pub const FEWEST_KEYS: usize = 1500;

/// Checks a block's signatures and its state's root on up to `threads` threads. `s` has the
/// rules of the state's fork.
pub fn check_block(
    s: &Spec,
    state: &mut BeaconState,
    shared: &mut Shared,
    unchecked: &mut Unchecked,
    threads: usize,
) -> Outcome {
    if threads < 2 {
        unchecked.check_signatures(s, shared, &state.validators)?;
        return unchecked.check_root(s, state);
    }
    // The items are shared, so this copies next to nothing.
    let validators = state.validators.only_items();
    let root = unchecked.state_root;
    let (signed, has_root) = both(
        || check_signatures(s, shared, &validators, unchecked, threads.saturating_sub(1)),
        || {
            refresh_state(s, state, threads / 2);
            state.root(s) == root
        },
    );
    signed?;
    ensure(has_root, "a block has the wrong state root")
}

fn check_signatures(
    s: &Spec,
    shared: &mut Shared,
    validators: &Validators,
    unchecked: &mut Unchecked,
    threads: usize,
) -> Outcome {
    let sums = sums_of(shared, validators, &unchecked.groups(), threads);
    let sets = unchecked.take_sets(s, shared, validators, &sums)?;
    let is_right = are_signed(&sets, threads) && are_pq_signed(&unchecked.pq_checks, threads);
    ensure(is_right, WRONG_SIGNATURE)
}

/// The same as `Shared::sums_of`, on up to `threads` threads.
pub fn sums_of(
    shared: &Shared,
    validators: &Validators,
    groups: &[&[u64]],
    threads: usize,
) -> Vec<Option<KeySum>> {
    let mut count = 0usize;
    for group in groups {
        count = count.saturating_add(group.len());
    }
    if threads >= 2 && groups.len() >= 2 && count / 2 >= FEWEST_KEYS {
        let middle = middle_of(groups, count / 2);
        if let (Some(left), Some(right)) = (groups.get(..middle), groups.get(middle..)) {
            let share = threads / 2;
            let (mut sums, rest) = both(
                || sums_of(shared, validators, left, share),
                || sums_of(shared, validators, right, threads.saturating_sub(share)),
            );
            sums.extend_from_slice(&rest);
            return sums;
        }
    }
    shared.sums_of(validators, groups)
}

/// Up to which group they have about `half` of the members, so that both sides have a group.
fn middle_of(groups: &[&[u64]], half: usize) -> usize {
    let mut place = 0usize;
    let mut before = 0usize;
    for group in groups {
        if before >= half {
            break;
        }
        before = before.saturating_add(group.len());
        place = place.saturating_add(1);
    }
    place.min(groups.len().saturating_sub(1)).max(1)
}

/// The same as `Shared::find_places`, on up to `threads` threads.
pub fn find_places(shared: &Shared, pages: &[Arc<Vec<Validator>>], threads: usize) -> Vec<u32> {
    let half = pages.len() / 2;
    if threads >= 2
        && half >= 1
        && let (Some(left), Some(right)) = (pages.get(..half), pages.get(half..))
    {
        let share = threads / 2;
        let (mut places, rest) = both(
            || find_places(shared, left, share),
            || find_places(shared, right, threads.saturating_sub(share)),
        );
        places.extend_from_slice(&rest);
        return places;
    }
    shared.find_places(pages)
}

/// Whether all signatures are right, checked on up to `threads` threads.
pub fn are_signed(sets: &[SignatureSet], threads: usize) -> bool {
    let half = sets.len() / 2;
    if threads >= 2
        && half >= FEWEST_SETS
        && let (Some(left), Some(right)) = (sets.get(..half), sets.get(half..))
    {
        let share = threads / 2;
        let (a, b) = both(
            || are_signed(left, share),
            || are_signed(right, threads.saturating_sub(share)),
        );
        return a && b;
    }
    sets.is_empty() || verify_batch(sets)
}

/// The same for those from Izar on, a few of which are checked side by side.
pub(crate) fn are_pq_signed(checks: &[PqCheck], threads: usize) -> bool {
    // Whole fours to the left, so that only the last few are fewer.
    let half = (checks.len() / 2).div_ceil(4).saturating_mul(4);
    if threads >= 2
        && checks.len() / 2 >= FEWEST_PQ_CHECKS
        && let (Some(left), Some(right)) = (checks.get(..half), checks.get(half..))
    {
        let share = threads / 2;
        let (a, b) = both(
            || are_pq_signed(left, threads.saturating_sub(share)),
            || are_pq_signed(right, share),
        );
        return a && b;
    }
    PqCheck::are_right(checks)
}
