// New blocks.

use crate::execution::{Execution, NO_ANSWER, Payload, Verdict};
use crate::store::{Entry, Store};
use crate::tree::PayloadStatus;
use std::mem::take;
use transition::{
    Invalid, Outcome, Rooted, Step, Totals, Unchecked, ensure, has_whole_transactions,
};
use types::{
    BeaconBlock, BeaconState, ExecutionPayload, ExecutionPayloadHeader, Fork, NewPayloadRequest,
    Root, SignedBeaconBlock, Spec, Ssz,
};

/// A block that was applied to its parent's state, and has nothing wrong as far as that says.
/// `Store::finish_block` adds it once `unchecked` was checked.
pub struct Begun {
    root: Root,
    parent: usize,
    is_merge: bool,
    totals: Totals,
    request: Option<NewPayloadRequest>,
    /// The rules of the block's fork, for the root of the state.
    pub s: Spec,
    pub state: BeaconState,
    pub unchecked: Unchecked,
}

/// Whether a number is at least as large as a limit. Both are little-endian.
fn has_reached(number: &[u8; 32], limit: &[u8; 32]) -> bool {
    let mut i = 32;
    while i > 0 {
        i -= 1;
        if number[i] != limit[i] {
            return number[i] > limit[i];
        }
    }
    true
}

impl Store {
    /// Checks that the first payload builds on the last block of the old chain
    /// (EIP-3675).
    fn check_merge<E: Execution>(&self, block: &BeaconBlock, execution: &E) -> Outcome {
        let parent_hash = &block.body.execution_payload.parent_hash;
        if self.s.terminal_block_hash != [0; 32] {
            ensure(
                self.epoch_of(block.slot) >= self.s.terminal_block_hash_activation_epoch,
                "the merge is too early",
            )?;
            return ensure(
                *parent_hash == self.s.terminal_block_hash,
                "the merge has another parent",
            );
        }
        let Some(last) = execution.pow_block(parent_hash) else {
            return Err(Invalid("the merge's parent isn't known"));
        };
        let limit = &self.s.terminal_total_difficulty;
        // The first block of all has no parent.
        if last.parent_hash == [0; 32] {
            return ensure(
                has_reached(&last.total_difficulty, limit),
                "the merge comes before the old chain's last block",
            );
        }
        let Some(before) = execution.pow_block(&last.parent_hash) else {
            return Err(Invalid("the merge's grandparent isn't known"));
        };
        ensure(
            has_reached(&last.total_difficulty, limit)
                && !has_reached(&before.total_difficulty, limit),
            "the merge's parent isn't the last block of its chain",
        )
    }

    /// Whether a block can be looked at now. Gives its parent.
    pub(crate) fn check_place(&self, block: &BeaconBlock) -> Outcome<usize> {
        let Some(parent) = self.find(&block.parent_root) else {
            return Err(Invalid("a block's parent isn't known"));
        };
        ensure(
            !self.entry(parent)?.is_invalid,
            "a block builds on an invalid one",
        )?;
        ensure(
            self.current_slot() >= block.slot,
            "a block is from the future",
        )?;
        let epoch = self.finalized.epoch;
        ensure(
            self.epoch_of(block.slot) >= epoch
                && block.slot > epoch.saturating_mul(self.s.slots_per_epoch),
            "a block is older than what is final",
        )?;
        ensure(
            self.has_checkpoint(parent, &self.finalized),
            "a block doesn't build on what is final",
        )?;
        let parent_hash = &block
            .body
            .signed_execution_payload_bid
            .message
            .parent_block_hash;
        ensure(
            self.status_of_parent(parent, parent_hash) != PayloadStatus::Full
                || self.has_payload(parent),
            "a block builds on an unknown payload",
        )?;
        Ok(parent)
    }

    /// Whether a block leads to a state, as far as can be said without its blobs and without
    /// an execution client. Changes nothing.
    pub fn check_block(&mut self, signed: &SignedBeaconBlock) -> Outcome {
        let parent = self.check_place(&signed.message)?;
        let (fork, mut state, _) = self.state_before(parent, signed.message.slot)?;
        Step::new(&self.s.at(fork), &mut state, &mut self.shared).apply(signed)
    }

    /// Adds a block and the state that it leads to. `is_data_available` says
    /// whether its blobs are there, which matters from Deneb until Gloas.
    pub fn on_block<E: Execution>(
        &mut self,
        signed: &SignedBeaconBlock,
        is_data_available: bool,
        execution: &mut E,
    ) -> Outcome {
        let Some(mut begun) = self.begin_block(signed, is_data_available)? else {
            return Ok(());
        };
        let validators = &begun.state.validators;
        begun
            .unchecked
            .check_signatures(&begun.s, &mut self.shared, validators)?;
        begun.unchecked.check_root(&begun.s, &mut begun.state)?;
        self.finish_block(signed, begun, execution)
    }

    /// The first part of `on_block`, before the signatures and the state's root are checked, so
    /// that a caller can do that on several threads. `None` if the block is known already.
    pub fn begin_block(
        &mut self,
        signed: &SignedBeaconBlock,
        is_data_available: bool,
    ) -> Outcome<Option<Begun>> {
        let s = self.rules_at(signed.message.slot);
        self.begin_rooted(&Rooted::new(&s, signed), is_data_available)
    }

    /// The rules of a slot.
    fn rules_at(&self, slot: u64) -> Spec {
        self.s.at(self.s.fork_at(self.epoch_of(slot)))
    }

    /// The same for a block whose root was worked out with the rules of its slot.
    pub fn begin_rooted(
        &mut self,
        rooted: &Rooted,
        is_data_available: bool,
    ) -> Outcome<Option<Begun>> {
        let block = &rooted.signed().message;
        let s = self.rules_at(block.slot);
        let fork = s.fork;
        ensure(
            rooted.fork() == fork,
            "a block has the root of another fork",
        )?;
        let root = rooted.root();
        if self.find(&root).is_some() {
            return Ok(None);
        }
        let parent = self.check_place(block)?;
        ensure(
            self.s.slashes_attesters(self.epoch_of(block.slot))
                || block.body.attester_slashings.is_empty(),
            "a block slashes attesters, which is turned off",
        )?;
        ensure(
            is_data_available || fork < Fork::Deneb || fork >= Fork::Gloas,
            "a block's blobs aren't available",
        )?;
        let (from, mut state, totals) = self.take_state_before(parent, block.slot)?;
        // Empty slots don't change the header.
        let is_merge = fork == Fork::Bellatrix
            && state.latest_execution_payload_header == ExecutionPayloadHeader::zero(&s)
            && block.body.execution_payload != ExecutionPayload::zero(&s);
        let mut step = Step::new(&self.s.at(from), &mut state, &mut self.shared);
        step.recall(&totals);
        let unchecked = step.apply_rooted(rooted)?;
        let totals = step.totals();
        let request = step.payload_request.take();
        Ok(Some(Begun {
            root,
            parent,
            is_merge,
            totals,
            request,
            s,
            state,
            unchecked,
        }))
    }

    /// The rest of `on_block`. The caller has checked `begun.unchecked`, for the block that
    /// `begin_block` was called with, and changed nothing in the store since.
    pub fn finish_block<E: Execution>(
        &mut self,
        signed: &SignedBeaconBlock,
        begun: Begun,
        execution: &mut E,
    ) -> Outcome {
        let block = &signed.message;
        let Begun {
            root,
            parent,
            is_merge,
            totals,
            request,
            s,
            state,
            mut unchecked,
        } = begun;
        let fork = s.fork;
        if is_merge {
            self.check_merge(block, execution)?;
        }
        // From Gloas on, the payload comes later. Before the merge there is
        // none, which can't be wrong.
        let mut payload = if fork >= Fork::Gloas {
            Payload::Missing
        } else {
            Payload::Valid
        };
        if let Some(request) = request {
            ensure(
                has_whole_transactions(&request.execution_payload),
                "a payload has an empty transaction",
            )?;
            payload = match execution.new_payload(&s, &request).ok_or(NO_ANSWER)? {
                Verdict::Valid => Payload::Valid,
                Verdict::Unknown => Payload::Optimistic,
                Verdict::Invalid(last_valid) => {
                    self.blame_parents(parent, last_valid);
                    return Err(Invalid("a block's payload is invalid"));
                }
            };
        }

        let head = self.head()?.place;
        let (justified, finalized) = (
            state.current_justified_checkpoint,
            state.finalized_checkpoint,
        );
        let mut entry = self.new_entry(root, block, state, Some(parent));
        entry.payload = payload;
        entry.totals = totals;
        self.note_time(&mut entry);
        let is_timely = entry.is_timely;
        let place = self.insert(entry);
        if payload == Payload::Valid && self.has_payload(parent) {
            self.mark_valid(parent);
        }
        self.count_payload_attestations(place, block);
        self.voters = Some((root, take(&mut unchecked.voters)));

        // The first block that comes in time counts for more, if it has the
        // same proposers as the head.
        let epoch = self.current_epoch();
        if is_timely
            && self.boosted.is_none()
            && self.dependent_block(head, epoch) == self.dependent_block(place, epoch)
        {
            self.boosted = Some(place);
        }
        self.update_checkpoints(justified, finalized);
        self.pull_up(place)
    }

    /// The execution layer says where a chain of payloads went wrong, which can
    /// be before the block that it was asked about.
    fn blame_parents(&mut self, parent: usize, last_valid: Option<[u8; 32]>) {
        let Some(last_valid) = last_valid else {
            return;
        };
        if let Some(entry) = self.entries.get(parent)
            && entry.block_hash != last_valid
        {
            self.mark_invalid(parent, Some(last_valid));
        }
    }

    /// Notes whether a block came in time.
    fn note_time(&self, entry: &mut Entry) {
        let is_now = self.current_slot() == entry.slot;
        let time = self.time_into_slot_ms();
        let attestation_due = if entry.fork >= Fork::Gloas {
            self.s.attestation_due_bps_gloas
        } else {
            self.s.attestation_due_bps
        };
        entry.is_timely = is_now && time < self.moment_ms(attestation_due);
        let payload_due = self.moment_ms(self.s.payload_attestation_due_bps);
        entry.is_timely_for_ptc = is_now && time < payload_due;
    }
}
