// The hash trees of a state's long lists, made on several threads where they are new, as
// after the state was read, or where a large part changed. Each thread hashes the chunks of a
// span and the levels above them, and the few levels above the spans are hashed after. Lists
// that only changed in places are left to `refresh`, which hashes the paths to the changes on
// one thread.
//
// Each type of list has functions of its own, which a macro writes. A generic function
// couldn't show that it never panics: the half of its work on a new thread runs in a call
// with other limits, and a method of its bounds might panic there and not here.

use crate::locks::Mutex;
use crate::threads::both;
use ssz::merkle::Root;
use ssz::tree::{Part, Span};
use types::shape::{
    BuilderPayments, Eth1DataVotes, HistoricalRootCount, HistoricalRoots, PendingAttestations,
    PendingConsolidations, PendingDeposits, PendingPartialWithdrawals, PtcWindow, RandaoMixes,
    Registry, Slashings, Unlimited,
};
use types::{
    BeaconState, Builder, BuilderPendingPayment, BuilderPendingWithdrawal, BuilderPqRegistration,
    Eth1Data, HistoricalSummary, PendingAttestation, PendingConsolidation, PendingDeposit,
    PendingPartialWithdrawal, Ptc, Spec, Ssz, Tracked, Validator, ValidatorPqRegistration,
};

/// A thread gets at least this many chunks. With fewer, starting it takes about as long as
/// hashing them.
pub const FEWEST_CHUNKS: usize = 1024;

/// The spans for each thread. They are cut finer than the threads so that the last ones to
/// finish don't hold up the rest for long.
const SPANS_PER_THREAD: usize = 8;

/// Makes the trees of a state's lists anew on up to `threads` threads where they have to be
/// made anew or much of them changed, and brings the rest up to date as `refresh` does. Each list in turn has all
/// threads. The root is the same as without threads. With one, this is `refresh`.
pub fn refresh_state(s: &Spec, state: &mut BeaconState, threads: usize) {
    let fewest = FEWEST_CHUNKS;
    validators(s, &mut state.validators, threads, fewest);
    numbers(s, &mut state.balances, threads, fewest);
    roots(s, &mut state.randao_mixes, threads, fewest);
    roots_by_slot(s, &mut state.block_roots, threads, fewest);
    roots_by_slot(s, &mut state.state_roots, threads, fewest);
    old_roots(s, &mut state.historical_roots, threads, fewest);
    summaries(s, &mut state.historical_summaries, threads, fewest);
    slashings(s, &mut state.slashings, threads, fewest);
    flags(s, &mut state.previous_epoch_participation, threads, fewest);
    flags(s, &mut state.current_epoch_participation, threads, fewest);
    numbers(s, &mut state.inactivity_scores, threads, fewest);
    attestations(s, &mut state.previous_epoch_attestations, threads, fewest);
    attestations(s, &mut state.current_epoch_attestations, threads, fewest);
    votes(s, &mut state.eth1_data_votes, threads, fewest);
    deposits(s, &mut state.pending_deposits, threads, fewest);
    withdrawals(s, &mut state.pending_partial_withdrawals, threads, fewest);
    consolidations(s, &mut state.pending_consolidations, threads, fewest);
    builders(s, &mut state.builders, threads, fewest);
    payments(s, &mut state.builder_pending_payments, threads, fewest);
    builder_withdrawals(s, &mut state.builder_pending_withdrawals, threads, fewest);
    committees(s, &mut state.ptc_window, threads, fewest);
    registrations(s, &mut state.validator_pq_registrations, threads, fewest);
    builder_registrations(s, &mut state.builder_pq_registrations, threads, fewest);
    state.refresh(s);
}

/// Where the threads that work on the same spans take the next one from. So a thread that
/// starts late, or shares its core with another, takes fewer of them.
struct Queue<'a> {
    spans: &'a [Span],
    next: Mutex<usize>,
}

impl<'a> Queue<'a> {
    fn new(spans: &'a [Span]) -> Queue<'a> {
        Queue {
            spans,
            next: Mutex::new(0),
        }
    }

    /// The next span and its place, until all are taken.
    fn take(&self) -> Option<(usize, &'a Span)> {
        let mut next = self.next.lock();
        let place = *next;
        let span = self.spans.get(place)?;
        *next = place.saturating_add(1);
        Some((place, span))
    }
}

/// The parts in the order of their spans.
fn in_order(mut parts: Vec<(usize, Part)>) -> Vec<Part> {
    parts.sort_by_key(|(place, _)| *place);
    let mut ordered = Vec::with_capacity(parts.len());
    for (_, part) in parts {
        ordered.push(part);
    }
    ordered
}

/// For each type of list, a function that makes its tree anew on up to `threads` threads,
/// with at least `fewest` chunks for each, if it has to be made anew and has enough chunks
/// for more than one thread. Otherwise it brings the tree up to date on this thread. Beside
/// it is the function that works out the parts of the tree above the spans of a queue on so
/// many threads, each with the place of its span.
macro_rules! on_threads {
    ($($name:ident, $parts:ident: $item:ty, $capacity:ty;)*) => { $(
        pub fn $name(s: &Spec, list: &mut Tracked<$item, $capacity>, threads: usize, fewest: usize) {
            let using = match list.chunks_to_hash(s).checked_div(fewest) {
                Some(most) => threads.min(most),
                None => threads,
            };
            // One span leaves it all to `refresh`.
            let wanted = if using >= 2 {
                using.saturating_mul(SPANS_PER_THREAD)
            } else {
                1
            };
            list.refresh_in_parts(s, wanted, |list, spans| {
                in_order($parts(s, list, &Queue::new(spans), using))
            });
        }

        fn $parts(
            s: &Spec,
            list: &Tracked<$item, $capacity>,
            queue: &Queue,
            threads: usize,
        ) -> Vec<(usize, Part)> {
            if threads >= 2 {
                let share = threads / 2;
                let (mut parts, more) = both(
                    || $parts(s, list, queue, share),
                    || $parts(s, list, queue, threads.saturating_sub(share)),
                );
                parts.extend(more);
                return parts;
            }
            let mut parts = Vec::new();
            while let Some((place, span)) = queue.take() {
                parts.push((place, list.part(s, span)));
            }
            parts
        }
    )* };
}

on_threads! {
    validators, validators_parts: Validator, Registry;
    numbers, numbers_parts: u64, Registry;
    flags, flags_parts: u8, Registry;
    roots, roots_parts: Root, RandaoMixes;
    roots_by_slot, roots_by_slot_parts: Root, HistoricalRootCount;
    old_roots, old_roots_parts: Root, HistoricalRoots;
    summaries, summaries_parts: HistoricalSummary, HistoricalRoots;
    slashings, slashings_parts: u64, Slashings;
    attestations, attestations_parts: PendingAttestation, PendingAttestations;
    votes, votes_parts: Eth1Data, Eth1DataVotes;
    deposits, deposits_parts: PendingDeposit, PendingDeposits;
    withdrawals, withdrawals_parts: PendingPartialWithdrawal, PendingPartialWithdrawals;
    consolidations, consolidations_parts: PendingConsolidation, PendingConsolidations;
    builders, builders_parts: Builder, Unlimited;
    payments, payments_parts: BuilderPendingPayment, BuilderPayments;
    builder_withdrawals, builder_withdrawals_parts: BuilderPendingWithdrawal, Unlimited;
    committees, committees_parts: Ptc, PtcWindow;
    registrations, registrations_parts: ValidatorPqRegistration, Unlimited;
    builder_registrations, builder_registrations_parts: BuilderPqRegistration, Unlimited;
}
