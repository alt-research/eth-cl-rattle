// Forgetting what can't matter any more.

use crate::store::Store;
use table::Table;

/// Where a block goes that was at some place, if it stays.
fn moved(new_places: &[Option<usize>], place: Option<usize>) -> Option<usize> {
    *new_places.get(place?)?
}

impl Store {
    /// Drops all blocks that don't build on the last final one, and the states
    /// of older checkpoints. Votes for dropped blocks stay known, so that older
    /// ones can't replace them.
    pub fn prune(&mut self) {
        let Some(finalized) = self.find(&self.finalized.root) else {
            return;
        };
        let Some(justified) = self.find(&self.justified.root) else {
            return;
        };
        let mut new_places: Vec<Option<usize>> = vec![None; self.entries.len()];
        let mut kept = 0usize;
        let mut i = finalized;
        while i < self.entries.len() {
            let stays = moved(&new_places, self.entries[i].parent).is_some();
            if (i == finalized || stays)
                && let Some(new_place) = new_places.get_mut(i)
            {
                *new_place = Some(kept);
                kept = kept.saturating_add(1);
            }
            i += 1;
        }
        if kept == self.entries.len() || moved(&new_places, Some(justified)).is_none() {
            return;
        }
        let old = std::mem::take(&mut self.entries);
        let mut places = Table::new();
        for mut entry in old {
            if let Some(place) = moved(&new_places, self.find(&entry.root)) {
                entry.parent = moved(&new_places, entry.parent);
                places.insert(entry.root, place);
                self.entries.push(entry);
            }
        }
        self.places = places;
        i = 0;
        while i < self.messages.len() {
            if let Some(message) = &mut self.messages[i] {
                message.set_place(moved(&new_places, message.place()));
            }
            i += 1;
        }
        self.tally = None;
        self.boosted = moved(&new_places, self.boosted);
        let oldest = self.finalized.epoch;
        let states = std::mem::take(&mut self.checkpoint_states);
        for state in states {
            if state.checkpoint.epoch >= oldest {
                self.checkpoint_states.push(state);
            }
        }
        if let Some(ahead) = &self.ahead
            && ahead.checkpoint.epoch < oldest
        {
            self.ahead = None;
        }
    }
}
