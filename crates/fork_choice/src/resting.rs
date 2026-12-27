// States that leave the memory while nothing is final.
//
// The fork choice has each block since the last final one. While the chain is well, those are
// the blocks of three or four epochs. Without finality there are more and more of them, and
// each has a state: on Hoodi, a block's own part of it is about 7 MB, and that of an epoch's
// start about 50 MB. So the states of older blocks go, and one of them is made again if
// something needs it, from an older state that stayed and the blocks in between. This store
// doesn't have those, so its caller does that: `take_wanted` says what is needed, `way_to` from
// where it can be made, and `bring_back` takes it.
//
// The same goes for a state that would have to be moved on by many epochs, for a block or a
// vote that builds on an old block. That takes long, and anybody with a validator can ask for
// it, so the caller can do it on another thread.
//
// This learns from Lodestar, which has the states of 64 blocks in memory and makes others again
// from their blocks, and from Teku, Lighthouse and Grandine, which do so, too.

use crate::store::{CheckpointState, Store};
use std::mem::take;
use transition::math::divide;
use transition::{Invalid, Totals};
use types::{BeaconState, Checkpoint, Root};

/// As many of the newest blocks have their states as there are slots in so many epochs, and so
/// do all blocks of as many slots. With finality, no other states are here.
const AWAKE_EPOCHS: u64 = 4;

/// Of the head's chain, the first state in each window of so many epochs stays as well, to
/// make others from it.
const WINDOW_EPOCHS: u64 = 8;

/// Older windows have fewer of them: about so many each time that the age doubles.
const PER_DOUBLING: u64 = 4;

/// At most so many states are asked for at once.
const MOST_WANTED: usize = 4;

/// So many of those that came back stay, however old they are.
const MOST_BACK: usize = 6;

/// So many states of checkpoints stay that nothing here depends on.
const MOST_CHECKPOINTS: usize = 8;

/// By so many epochs a state is moved on at once.
const NEAR_EPOCHS: u64 = 1;

/// Why something can't be checked yet: a state has left the memory, or is many epochs behind.
/// `take_wanted` says which one.
pub const RESTING: Invalid = Invalid("a state has to be made again first");

/// A state that is needed: that after a block, or if the epoch is later than the block's, also
/// that at the epoch's start, without blocks in between.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wanted {
    pub root: Root,
    pub epoch: u64,
}

/// Whether the state of a window stays when the newest window is `age` later. If one doesn't,
/// it never does later on.
pub(crate) fn stays_long(window: u64, age: u64) -> bool {
    let doublings = 64u32.saturating_sub((age / PER_DOUBLING).leading_zeros());
    window.trailing_zeros() >= doublings.saturating_sub(1)
}

/// Notes that the state after a block stays.
fn keep(stays: &mut [bool], place: Option<usize>) {
    if let Some(place) = place
        && let Some(stays) = stays.get_mut(place)
    {
        *stays = true;
    }
}

impl Store {
    /// Notes that the state after a block is needed, moved on to the epoch of a slot. Gives the
    /// reason why the caller has to wait.
    pub(crate) fn want(&mut self, place: usize, slot: u64) -> Invalid {
        if let Some(entry) = self.entries.get(place) {
            let wanted = Wanted {
                root: entry.root,
                epoch: self.epoch_of(slot.max(entry.slot)),
            };
            if self.wanted.len() < MOST_WANTED && !self.wanted.contains(&wanted) {
                self.wanted.push(wanted);
            }
        }
        RESTING
    }

    /// Whether a state is so far from an epoch that someone else has to move it on.
    pub(crate) fn is_far(&self, slot: u64, epoch: u64) -> bool {
        self.rests && epoch > self.epoch_of(slot).saturating_add(NEAR_EPOCHS)
    }

    /// Whether the state after a block is here. If not, it is wanted.
    pub fn has_or_wants(&mut self, place: usize) -> bool {
        let is_here = match self.entries.get(place) {
            Some(entry) => entry.state().is_some(),
            None => true,
        };
        if !is_here {
            self.want(place, 0);
        }
        is_here
    }

    /// Whether a state that was wanted is here. One of a block that is gone isn't wanted.
    pub fn is_awake(&self, wanted: &Wanted) -> bool {
        let Some(place) = self.find(&wanted.root) else {
            return true;
        };
        match self.entries.get(place) {
            Some(entry) if wanted.epoch > self.epoch_of(entry.slot) => {
                self.has_state_of(&Checkpoint {
                    epoch: wanted.epoch,
                    root: wanted.root,
                })
            }
            Some(entry) => entry.state().is_some(),
            None => true,
        }
    }

    /// What was needed since the last time, and wasn't here.
    pub fn take_wanted(&mut self) -> Vec<Wanted> {
        take(&mut self.wanted)
    }

    /// From where the state after a block can be made: the place of the last block up to it
    /// that has its state, and those of the blocks after that, the oldest first.
    pub fn way_to(&self, place: usize) -> Option<(usize, Vec<usize>)> {
        let mut way = Vec::new();
        let mut next = place;
        for _ in 0..self.entries.len() {
            let entry = self.entries.get(next)?;
            if entry.state().is_some() {
                way.reverse();
                return Some((next, way));
            }
            way.push(next);
            next = entry.parent?;
        }
        None
    }

    /// Takes the state after a block, and one of the same block at a later epoch's start. The
    /// caller has made them from the blocks, or moved them on.
    pub fn bring_back(
        &mut self,
        root: &Root,
        state: Option<BeaconState>,
        ahead: Option<CheckpointState>,
    ) {
        let Some(place) = self.find(root) else {
            return;
        };
        if let Some(state) = state
            && let Some(entry) = self.entries.get_mut(place)
            && entry.state.is_none()
        {
            entry.state = Some(state);
            entry.totals = Totals::unknown();
            let epoch = self.epoch_of(self.slot_of(place));
            self.note_back(Wanted { root: *root, epoch });
        }
        if let Some(ahead) = ahead
            && ahead.checkpoint.root == *root
            && !self.has_state_of(&ahead.checkpoint)
        {
            let epoch = ahead.checkpoint.epoch;
            self.checkpoint_states.push(ahead);
            self.note_back(Wanted { root: *root, epoch });
            self.drop_checkpoints();
        }
    }

    fn slot_of(&self, place: usize) -> u64 {
        match self.entries.get(place) {
            Some(entry) => entry.slot,
            None => 0,
        }
    }

    /// Notes a state that came back. The one that has been back for longest goes with the next
    /// block.
    fn note_back(&mut self, state: Wanted) {
        let mut spare = self.back.len().saturating_add(1).saturating_sub(MOST_BACK);
        for old in take(&mut self.back) {
            if spare > 0 {
                spare = spare.saturating_sub(1);
            } else {
                self.back.push(old);
            }
        }
        self.back.push(state);
    }

    /// Lets the states go that few will need. `head` is the head's root, if it is known. The
    /// others are made from those in its chain.
    pub fn rest(&mut self, head: &Root) {
        if !self.rests {
            return;
        }
        self.drop_checkpoints();
        let count = AWAKE_EPOCHS.saturating_mul(self.s.slots_per_epoch);
        if self.entries.len() as u64 <= count {
            return;
        }
        let stays = self.awake(count, head);
        for place in 0..self.entries.len() {
            if stays.get(place) == Some(&false)
                && let Some(entry) = self.entries.get_mut(place)
            {
                entry.state = None;
                entry.totals = Totals::unknown();
            }
        }
    }

    /// For each block, whether its state stays.
    fn awake(&self, count: u64, head: &Root) -> Vec<bool> {
        let mut stays = vec![false; self.entries.len()];
        let first = (self.entries.len() as u64).saturating_sub(count);
        let oldest = self.newest_slot.saturating_sub(count);
        let mut newest = None;
        for place in 0..self.entries.len() {
            let Some(entry) = self.entries.get(place) else {
                continue;
            };
            if place as u64 >= first || entry.slot > oldest {
                keep(&mut stays, Some(place));
                // An epoch that is justified next can begin with it, however old it is.
                keep(&mut stays, entry.parent);
            }
            if entry.slot == self.newest_slot {
                newest = Some(place);
            }
        }
        // All others can be made from the first one.
        keep(&mut stays, Some(0));
        keep(&mut stays, self.boosted);
        for checkpoint in [
            &self.justified,
            &self.finalized,
            &self.unrealized_justified,
            &self.unrealized_finalized,
        ] {
            keep(&mut stays, self.find(&checkpoint.root));
        }
        for state in &self.back {
            keep(&mut stays, self.find(&state.root));
        }
        let head = self.find(head).or(newest);
        keep(&mut stays, head);
        self.keep_windows(&mut stays, head);
        stays
    }

    /// Keeps the first state of a window in the chain of a block, fewer of the older ones.
    fn keep_windows(&self, stays: &mut [bool], head: Option<usize>) {
        let length = WINDOW_EPOCHS.saturating_mul(self.s.slots_per_epoch);
        let now = divide(self.newest_slot, length);
        let mut next = head;
        for _ in 0..self.entries.len() {
            let Some(entry) = next.and_then(|place| self.entries.get(place)) else {
                return;
            };
            let window = divide(entry.slot, length);
            let before = entry.parent.and_then(|place| self.entries.get(place));
            let is_first = before.is_some_and(|before| divide(before.slot, length) < window);
            if is_first && stays_long(window, now.saturating_sub(window)) {
                keep(stays, next);
            }
            next = entry.parent;
        }
    }

    /// Drops the states of old checkpoints, and the oldest of too many. They can be made again
    /// from those of their blocks.
    fn drop_checkpoints(&mut self) {
        if !self.rests {
            return;
        }
        let newest = self.epoch_of(self.newest_slot);
        let mut count = 0usize;
        for known in &self.checkpoint_states {
            let checkpoint = &known.checkpoint;
            if !self.needs(checkpoint) && checkpoint.epoch.saturating_add(1) >= newest {
                count = count.saturating_add(1);
            }
        }
        let mut spare = count.saturating_sub(MOST_CHECKPOINTS);
        for known in take(&mut self.checkpoint_states) {
            if self.needs(&known.checkpoint) {
                self.checkpoint_states.push(known);
            } else if known.checkpoint.epoch.saturating_add(1) >= newest {
                if spare > 0 {
                    spare = spare.saturating_sub(1);
                } else {
                    self.checkpoint_states.push(known);
                }
            }
        }
    }

    /// Whether the state of a checkpoint stays however many others there are: votes are counted
    /// by it, may be soon, or it came back lately.
    fn needs(&self, checkpoint: &Checkpoint) -> bool {
        let state = Wanted {
            root: checkpoint.root,
            epoch: checkpoint.epoch,
        };
        *checkpoint == self.justified
            || *checkpoint == self.counted(&self.justified)
            || *checkpoint == self.unrealized_justified
            || self.back.contains(&state)
    }
}
