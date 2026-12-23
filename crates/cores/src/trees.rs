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

/// For each type of list, a function that makes its tree anew on up to `threads` threads,
/// with at least `fewest` chunks for each, if it has to be made anew and has enough chunks
/// for more than one thread. Otherwise it brings the tree up to date on this thread. Beside
/// it is the function that works out the parts of the tree above some spans, in their
/// order, where each half of the spans gets half of the threads.
macro_rules! on_threads {
    ($($name:ident, $parts:ident: $item:ty, $capacity:ty;)*) => { $(
        pub fn $name(s: &Spec, list: &mut Tracked<$item, $capacity>, threads: usize, fewest: usize) {
            let wanted = match list.chunks_to_hash(s).checked_div(fewest) {
                Some(most) => threads.min(most),
                None => threads,
            };
            list.refresh_in_parts(s, wanted, |list, spans| $parts(s, list, spans, threads));
        }

        fn $parts(
            s: &Spec,
            list: &Tracked<$item, $capacity>,
            spans: &[Span],
            threads: usize,
        ) -> Vec<Part> {
            let half = spans.len() / 2;
            if threads >= 2
                && half > 0
                && let (Some(left), Some(right)) = (spans.get(..half), spans.get(half..))
            {
                let share = threads / 2;
                let (mut parts, more) = both(
                    || $parts(s, list, left, share),
                    || $parts(s, list, right, threads - share),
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
