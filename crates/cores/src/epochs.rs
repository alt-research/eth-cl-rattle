// The end of an epoch, which is much more work than a block.
//
// The committees that it decides only depend on what was known before: the randomness of the last
// block, and who is active. So one thread shuffles all validators for them, while another counts
// the epoch's votes and pays for them. Then some threads draw the duties of a few slots each.

use crate::threads::both;
use transition::{Draw, Duties, Outcome, Shared, Step, Totals};
use types::{BeaconState, Fork, Spec};

/// Moves a state on to the start of the next epoch, as `Step::process_slots` does, on up to
/// `threads` threads, but on at least two. `s` has the rules of the state's fork, and `totals` is what is known about the
/// state. Gives the state's fork afterwards.
pub fn start_epoch(
    s: &Spec,
    state: &mut BeaconState,
    shared: &mut Shared,
    totals: &Totals,
    threads: usize,
) -> Outcome<Fork> {
    let per_epoch = s.slots_per_epoch;
    let into = state.slot.checked_rem(per_epoch).unwrap_or(0);
    let left = per_epoch.saturating_sub(into).saturating_sub(1);
    let last = state.slot.saturating_add(left);
    let mut step = Step::new(s, state, shared);
    step.recall(totals);
    if left > 0 {
        step.process_slots(last)?;
    }
    // The lists' items are shared, so this copies next to nothing.
    let mut before = step.state.clone();
    let (committees, closed) = both(
        || Step::new(s, &mut before, &mut Shared::new()).next_committees(),
        || step.close_epoch(),
    );
    closed?;
    if let Some(committees) = committees? {
        step.keep_next_committees(committees);
    }
    if let Some(next) = step.next_draw() {
        let duties = draw(&step, &next, 0, per_epoch, threads)?;
        step.keep_duties(next, duties);
    }
    step.open_epoch()?;
    Ok(step.s.fork)
}

/// Draws the duties of an epoch's slots from `first` up to before `end`.
fn draw(step: &Step, next: &Draw, first: u64, end: u64, threads: usize) -> Outcome<Duties> {
    let middle = first.saturating_add(end.saturating_sub(first) / 2);
    if threads < 2 || middle <= first {
        return step.draw_duties(next, first, end);
    }
    let share = threads / 2;
    let (duties, later) = both(
        || draw(step, next, first, middle, share),
        || draw(step, next, middle, end, threads.saturating_sub(share)),
    );
    let mut duties = duties?;
    duties.append(later?);
    Ok(duties)
}
