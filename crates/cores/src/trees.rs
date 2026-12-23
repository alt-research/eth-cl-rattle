// The hash trees of a state's long lists, made on several threads where they are new, as
// after the state was read. Each thread hashes the chunks of a span and the levels above
// them, and the few levels above the spans are hashed after. Lists that only changed in
// places are left to `refresh`, which hashes the paths to the changes on one thread.
//
// Each type of list has functions of its own, which a macro writes. A generic function
// couldn't show that it never panics: the half of its work on a new thread runs in a call
// with other limits, and a method of its bounds might panic there and not here.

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

/// The spans for each thread. A thread with one span more than another works that much
/// longer, so more of them keep the threads closer to even.
const SPANS_PER_THREAD: usize = 8;

/// Makes the trees of a state's lists anew on up to `threads` threads where they have to be
/// made anew, and brings the rest up to date as `refresh` does. Each list in turn has all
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

/// Where to cut spans in two for two groups of threads, and how many threads the first
/// group gets: half of them, with the first spans that hold at least as large a share of
/// the chunks. Each group gets at least one span.
fn halves(spans: &[Span], threads: usize) -> (usize, usize) {
    let share = threads / 2;
    let mut total = 0usize;
    for span in spans {
        total = total.saturating_add(span.count);
    }
    let mut cut = 0usize;
    let mut first = 0usize;
    while cut.saturating_add(1) < spans.len()
        && first.saturating_mul(threads) < total.saturating_mul(share)
    {
        if let Some(span) = spans.get(cut) {
            first = first.saturating_add(span.count);
        }
        cut = cut.saturating_add(1);
    }
    (cut.max(1), share)
}

/// For each type of list, a function that makes its tree anew on up to `threads` threads,
/// with at least `fewest` chunks for each, if it has to be made anew and has enough chunks
/// for more than one thread. Otherwise it brings the tree up to date on this thread. Beside
/// it is the function that works out the parts of the tree above some spans, in their
/// order, with the spans and threads cut in two by `halves` as long as there are both.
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
            list.refresh_in_parts(s, wanted, |list, spans| $parts(s, list, spans, using));
        }

        fn $parts(
            s: &Spec,
            list: &Tracked<$item, $capacity>,
            spans: &[Span],
            threads: usize,
        ) -> Vec<Part> {
            let (cut, share) = halves(spans, threads);
            if threads >= 2
                && spans.len() >= 2
                && let (Some(left), Some(right)) = (spans.get(..cut), spans.get(cut..))
            {
                let (mut parts, more) = both(
                    || $parts(s, list, left, share),
                    || $parts(s, list, right, threads.saturating_sub(share)),
                );
                parts.extend(more);
                return parts;
            }
            let mut parts = Vec::with_capacity(spans.len());
            for span in spans {
                parts.push(list.part(s, span));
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
