// The hash trees of a state's long lists, made on several threads where they are new, as
// after the state was read, or where a large part changed. The threads are started once for all
// lists. Each hashes the chunks of a span and the levels above them, takes the next span, and so
// on, and the few levels above the spans are hashed after. Lists that only changed in places are
// left to `refresh`, which hashes the paths to the changes on one thread.

use crate::locks::Mutex;
use crate::threads::both;
use ssz::tree::{Part, Span};
use types::{BeaconState, Spec, Ssz};

/// About how many hashes take as long as it holds up the others to start one more thread and to
/// end it. Threads are started and ended one after another, as far as the system goes.
pub const HASHES_TO_START: usize = 700;

/// The spans for each thread. They are cut finer than the threads so that the last ones to
/// finish don't hold up the rest for long.
const SPANS_PER_THREAD: usize = 8;

/// Makes the trees of a state's lists anew on up to `threads` threads where they have to be
/// made anew or much of them changed, and brings the rest up to date as `refresh` does. The root
/// is the same as without threads. With one, this is `refresh`.
pub fn refresh_state(s: &Spec, state: &mut BeaconState, threads: usize) {
    refresh_with(s, state, threads, HASHES_TO_START);
}

/// How many threads to use for so many hashes, if starting each costs as much as `to_start` of
/// them. With `n`, the hashes take `hashes / n` and the starts `n * to_start`. The sum is the
/// least where both are the same.
pub(crate) fn best_count(hashes: usize, threads: usize, to_start: usize) -> usize {
    let mut using = 1usize;
    while using < threads {
        let more = using.saturating_add(1);
        if more.saturating_mul(more).saturating_mul(to_start) > hashes {
            break;
        }
        using = more;
    }
    using
}

/// The same, where starting a thread costs as much as `to_start` hashes.
pub(crate) fn refresh_with(s: &Spec, state: &mut BeaconState, threads: usize, to_start: usize) {
    make_trees(s, state, threads, to_start);
    state.refresh(s);
}

/// Makes the trees that have to be made anew, if that is worth more than one thread. A tree whose
/// parts don't fit stays as it was, for `refresh`.
pub(crate) fn make_trees(s: &Spec, state: &mut BeaconState, threads: usize, to_start: usize) {
    let hashes = count_hashes(s, state);
    let using = best_count(hashes, threads, to_start);
    if using >= 2 {
        let each = hashes / using.saturating_mul(SPANS_PER_THREAD).max(1);
        let tasks = tasks_of(s, state, each.max(1));
        let parts = work(s, state, &Queue::new(&tasks), using);
        take_parts(s, state, group(&tasks, parts));
    }
}

/// A span of one of the lists, of which each has a number.
struct Task {
    list: usize,
    span: Span,
}

/// Where the threads take the next task from. So a thread that starts late, or shares its core
/// with another, takes fewer of them.
struct Queue<'a> {
    tasks: &'a [Task],
    next: Mutex<usize>,
}

impl<'a> Queue<'a> {
    fn new(tasks: &'a [Task]) -> Queue<'a> {
        Queue {
            tasks,
            next: Mutex::new(0),
        }
    }

    /// The next task and its place, until all are taken.
    fn take(&self) -> Option<(usize, &'a Task)> {
        let mut next = self.next.lock();
        let place = *next;
        let task = self.tasks.get(place)?;
        *next = place.saturating_add(1);
        Some((place, task))
    }
}

/// Works out the parts of the trees above the spans in a queue on so many threads, each with the
/// place of its task.
fn work(s: &Spec, state: &BeaconState, queue: &Queue, threads: usize) -> Vec<(usize, Part)> {
    if threads >= 2 {
        let share = threads / 2;
        let (mut parts, more) = both(
            || work(s, state, queue, share),
            || work(s, state, queue, threads.saturating_sub(share)),
        );
        parts.extend(more);
        return parts;
    }
    let mut parts = Vec::new();
    while let Some((place, task)) = queue.take() {
        if let Some(part) = part_of(s, state, task) {
            parts.push((place, part));
        }
    }
    parts
}

/// The parts of each list in the order of their spans.
fn group(tasks: &[Task], mut parts: Vec<(usize, Part)>) -> Vec<Vec<Part>> {
    parts.sort_by_key(|(place, _)| *place);
    let mut groups = Vec::new();
    for _ in 0..LISTS {
        groups.push(Vec::new());
    }
    for (place, part) in parts {
        if let Some(task) = tasks.get(place)
            && let Some(group) = groups.get_mut(task.list)
        {
            group.push(part);
        }
    }
    groups
}

/// What the threads need of each list. They have different types, so a macro goes through them.
macro_rules! lists {
    ($count:literal: $($number:literal $list:ident,)*) => {
        const LISTS: usize = $count;

        /// About how many hashes the trees take that have to be made anew.
        pub(crate) fn count_hashes(s: &Spec, state: &BeaconState) -> usize {
            let mut hashes = 0usize;
            $(
                let chunks = state.$list.chunks_to_hash(s);
                hashes = hashes.saturating_add(chunks.saturating_mul(state.$list.hashes_per_chunk(s)));
            )*
            hashes
        }

        /// The spans of those trees, with about `each` hashes to a span.
        fn tasks_of(s: &Spec, state: &BeaconState, each: usize) -> Vec<Task> {
            let mut tasks = Vec::new();
            $(
                let chunks = state.$list.chunks_to_hash(s);
                let hashes = chunks.saturating_mul(state.$list.hashes_per_chunk(s));
                for span in state.$list.spans_to_hash(s, hashes.div_ceil(each.max(1))) {
                    tasks.push(Task { list: $number, span });
                }
            )*
            tasks
        }

        fn part_of(s: &Spec, state: &BeaconState, task: &Task) -> Option<Part> {
            match task.list {
                $($number => Some(state.$list.part(s, &task.span)),)*
                _ => None,
            }
        }

        /// Makes the trees from their parts.
        fn take_parts(s: &Spec, state: &mut BeaconState, groups: Vec<Vec<Part>>) {
            let mut list = 0usize;
            for parts in groups {
                if !parts.is_empty() {
                    match list {
                        $($number => state.$list.take_parts(s, parts),)*
                        _ => {}
                    }
                }
                list = list.saturating_add(1);
            }
        }
    };
}

lists! { 23:
    0 validators,
    1 balances,
    2 randao_mixes,
    3 block_roots,
    4 state_roots,
    5 historical_roots,
    6 historical_summaries,
    7 slashings,
    8 previous_epoch_participation,
    9 current_epoch_participation,
    10 inactivity_scores,
    11 previous_epoch_attestations,
    12 current_epoch_attestations,
    13 eth1_data_votes,
    14 pending_deposits,
    15 pending_partial_withdrawals,
    16 pending_consolidations,
    17 builders,
    18 builder_pending_payments,
    19 builder_pending_withdrawals,
    20 ptc_window,
    21 validator_pq_registrations,
    22 builder_pq_registrations,
}
