// The state of the next epoch, made before its first block comes.
//
// The end of an epoch is much more work than a block. If a node only does it when the next
// epoch's first block is here, this block becomes the head late, and so does what builds on
// it. The state doesn't depend on that block, so it can be made in the slot before.

use crate::store::{CheckpointState, Store};
use transition::{Invalid, Outcome, Totals};
use types::{BeaconBlock, BeaconState, Checkpoint, Fork, Root, Ssz};

/// How many epochs `prepare_epoch` goes on at most. Lighthouse stops at 256 slots, but
/// doesn't let new blocks wait meanwhile.
const MOST_EPOCHS: u64 = 3;

impl CheckpointState {
    /// Whether it is of a block, and nearer to a slot than the state of another slot, but not
    /// later.
    fn goes_before(&self, root: &Root, slot: u64, other: Option<u64>) -> bool {
        let is_later = match other {
            Some(other) => self.state.slot > other,
            None => true,
        };
        self.checkpoint.root == *root && is_later && self.state.slot <= slot
    }
}

impl Store {
    /// Makes the state of the next epoch's start on top of the head, with its root. It is
    /// kept as that of a checkpoint, which it is if the epoch's first slot stays empty. Says
    /// whether there was anything to do. There isn't if the head is far behind, as while a
    /// node catches up: each epoch in between takes time, and no block will need the state.
    pub fn prepare_epoch(&mut self) -> Outcome<bool> {
        let head = self.head()?.place;
        let epoch = self.current_epoch().saturating_add(1);
        let entry = self.entry(head)?;
        let missing = epoch.saturating_sub(self.epoch_of(entry.slot));
        if missing == 0 || missing > MOST_EPOCHS {
            return Ok(false);
        }
        let checkpoint = Checkpoint {
            epoch,
            root: entry.root,
        };
        let is_far = self.is_far(entry.state_slot(), epoch);
        if is_far && !self.has_state_of(&checkpoint) {
            // Whoever makes it brings it back.
            self.want(head, epoch.saturating_mul(self.s.slots_per_epoch));
            return Ok(false);
        }
        let before = self.checkpoint_states.len();
        self.at_checkpoint(&checkpoint, |step| {
            step.state_root();
            step.learn_totals()
        })??;
        Ok(self.checkpoint_states.len() > before)
    }

    /// A state to go on from after the block at a place, for one in a later slot, with the
    /// state's fork: that after the block, or a later one without blocks in between. Also gives
    /// what is known about it. If that isn't here, or is many epochs before the slot, someone
    /// else has to make it.
    pub fn state_before(
        &mut self,
        place: usize,
        slot: u64,
    ) -> Outcome<(Fork, BeaconState, Totals)> {
        if !self.has_before(place, slot) {
            return Err(self.want(place, slot));
        }
        self.nearest(place, slot)
            .ok_or(Invalid("a state isn't here"))
    }

    /// Whether `state_before` has a state for a slot. If not, it is wanted.
    pub fn has_or_wants_before(&mut self, place: usize, slot: u64) -> bool {
        let is_here = self.has_before(place, slot);
        if !is_here {
            self.want(place, slot);
        }
        is_here
    }

    fn has_before(&self, place: usize, slot: u64) -> bool {
        match self.find_nearest(place, slot) {
            Some((_, state, _)) => !self.is_far(state.slot, self.epoch_of(slot)),
            None => false,
        }
    }

    /// The same as `state_before`, however far it is from the slot. `None` if there is no such
    /// state here.
    pub fn nearest(&self, place: usize, slot: u64) -> Option<(Fork, BeaconState, Totals)> {
        let (fork, state, totals) = self.find_nearest(place, slot)?;
        Some((fork, state.clone(), *totals))
    }

    fn find_nearest(&self, place: usize, slot: u64) -> Option<(Fork, &BeaconState, &Totals)> {
        let entry = self.entries.get(place)?;
        let mut found = entry
            .state()
            .map(|state| (entry.fork, state, &entry.totals));
        for ahead in &self.checkpoint_states {
            if ahead.goes_before(&entry.root, slot, found.map(|(_, state, _)| state.slot)) {
                found = Some((ahead.fork, &ahead.state, &ahead.totals));
            }
        }
        if let Some(ahead) = &self.ahead
            && ahead.goes_before(&entry.root, slot, found.map(|(_, state, _)| state.slot))
        {
            found = Some((ahead.fork, &ahead.state, &ahead.totals));
        }
        found
    }

    /// If a block is the first one of its epoch, the state after the block before it, for the
    /// caller to move it on to the epoch's start on several threads and to give it to
    /// `keep_ahead`. `None` if that isn't needed, if there is more than one epoch in between, or
    /// if the block can't be added.
    pub fn epoch_before(&self, block: &BeaconBlock) -> Option<CheckpointState> {
        let epoch = self.epoch_of(block.slot);
        let parent = self.find(&block.parent_root)?;
        let is_first = self.epoch_of(self.entry(parent).ok()?.slot) < epoch;
        if !is_first || self.check_place(block).is_err() {
            return None;
        }
        let s = self.s.at(self.s.fork_at(epoch));
        if self.find(&block.root(&s)).is_some() {
            return None;
        }
        self.last_before(parent, block.slot)
    }

    /// The same for the next epoch before any block of it is here, for `prepare_epoch`. `None` if
    /// that has its state already.
    pub fn epoch_after_head(&mut self) -> Option<CheckpointState> {
        let head = self.head().ok()?.place;
        let epoch = self.current_epoch().saturating_add(1);
        let start = epoch.checked_mul(self.s.slots_per_epoch)?;
        self.last_before(head, start)
    }

    /// The state after the block at a place, or a later one without blocks in between, if it is
    /// in the epoch before that of a slot.
    fn last_before(&self, place: usize, slot: u64) -> Option<CheckpointState> {
        let epoch = self.epoch_of(slot);
        let (fork, state, totals) = self.nearest(place, slot)?;
        if self.epoch_of(state.slot).saturating_add(1) != epoch {
            return None;
        }
        let checkpoint = Checkpoint {
            epoch,
            root: self.entry(place).ok()?.root,
        };
        Some(CheckpointState {
            checkpoint,
            fork,
            state,
            totals,
        })
    }

    /// Takes the state at an epoch's start, for the block that `epoch_before` was called with or
    /// for `prepare_epoch`.
    pub fn keep_ahead(&mut self, ahead: CheckpointState) {
        self.ahead = Some(ahead);
    }

    /// The same as `state_before`, but doesn't keep a state that was made for a block in the
    /// epoch's first slot: no checkpoint needs it, and without it the block's own state needn't
    /// copy what it changes.
    pub(crate) fn take_state_before(
        &mut self,
        place: usize,
        slot: u64,
    ) -> Outcome<(Fork, BeaconState, Totals)> {
        let root = self.entry(place)?.root;
        let is_for =
            |ahead: &mut CheckpointState| ahead.checkpoint.root == root && ahead.state.slot == slot;
        match self.ahead.take_if(is_for) {
            Some(ahead) => Ok((ahead.fork, ahead.state, ahead.totals)),
            None => self.state_before(place, slot),
        }
    }
}
