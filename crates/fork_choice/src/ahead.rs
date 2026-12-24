// The state of the next epoch, made before its first block comes.
//
// The end of an epoch is much more work than a block. If a node only does it when the next
// epoch's first block is here, this block becomes the head late, and so does what builds on
// it. The state doesn't depend on that block, so it can be made in the slot before.

use crate::store::Store;
use transition::{Outcome, Totals};
use types::{BeaconState, Checkpoint, Fork};

/// How many epochs `prepare_epoch` goes on at most. Lighthouse stops at 256 slots, but
/// doesn't let new blocks wait meanwhile.
const MOST_EPOCHS: u64 = 3;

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
        let before = self.checkpoint_states.len();
        self.at_checkpoint(&checkpoint, |step| {
            step.state_root();
            step.learn_totals()
        })??;
        Ok(self.checkpoint_states.len() > before)
    }

    /// A state to go on from after the block at a place, for one in a later slot, with the
    /// state's fork: that after the block, or a later one without blocks in between. Also gives
    /// what is known about it.
    pub fn state_before(&self, place: usize, slot: u64) -> Outcome<(Fork, BeaconState, Totals)> {
        let entry = self.entry(place)?;
        let (mut fork, mut state, mut totals) = (entry.fork, &entry.state, &entry.totals);
        for ahead in &self.checkpoint_states {
            let is_nearer = ahead.state.slot > state.slot && ahead.state.slot <= slot;
            if ahead.checkpoint.root == entry.root && is_nearer {
                (fork, state, totals) = (ahead.fork, &ahead.state, &ahead.totals);
            }
        }
        Ok((fork, state.clone(), *totals))
    }
}
