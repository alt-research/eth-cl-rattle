// What `Step::apply_unchecked` leaves to be checked of a block: its signatures, which are shared
// out among some threads, and the root of the state, on one more.
//
// Each thread checks a batch of its own, which costs one more pairing and one more final
// exponentiation than a single batch for all. So the work is a bit more in all, and done much
// sooner.

use crate::threads::both;
use bls::{SignatureSet, verify_batch};
use transition::{Outcome, PqCheck, Unchecked, WRONG_SIGNATURE, ensure};
use types::{BeaconState, Spec};

/// A thread gets at least so many signatures.
pub const FEWEST_SETS: usize = 3;

/// Checks a block's signatures and its state's root on up to `threads` threads. `s` has the
/// rules of the state's fork.
pub fn check_block(
    s: &Spec,
    state: &mut BeaconState,
    unchecked: &Unchecked,
    threads: usize,
) -> Outcome {
    if threads < 2 {
        unchecked.check_signatures()?;
        return unchecked.check_root(s, state);
    }
    let (are_right, has_root) = both(
        || {
            let others = threads.saturating_sub(1);
            are_signed(&unchecked.signatures, others) && are_pq_signed(&unchecked.pq_checks, others)
        },
        || unchecked.check_root(s, state),
    );
    ensure(are_right, WRONG_SIGNATURE)?;
    has_root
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

/// The same for those from Izar on, each of which is checked by itself.
fn are_pq_signed(checks: &[PqCheck], threads: usize) -> bool {
    let half = checks.len() / 2;
    if threads >= 2
        && half >= 1
        && let (Some(left), Some(right)) = (checks.get(..half), checks.get(half..))
    {
        let share = threads / 2;
        let (a, b) = both(
            || are_pq_signed(left, share),
            || are_pq_signed(right, threads.saturating_sub(share)),
        );
        return a && b;
    }
    for check in checks {
        if !check.is_right() {
            return false;
        }
    }
    true
}
