// Which block a proposer should build on.

use crate::checkpoints::percent_of;
use crate::store::Store;
use crate::tree::{Node, score_of};
use transition::{Invalid, Outcome, ensure};
use types::{Fork, Root};

impl Store {
    pub(crate) fn justified_balances(&mut self) -> Outcome<(&[u64], u64)> {
        let balances = self.balances()?;
        Ok((&balances.each, balances.per_slot))
    }

    /// Whether the proposer of a block made another one for the same slot.
    fn is_equivocation(&self, place: usize) -> bool {
        let Some(entry) = self.entries.get(place) else {
            return false;
        };
        let mut i = 0;
        while i < self.entries.len() {
            let other = &self.entries[i];
            if i != place
                && other.proposer_index == entry.proposer_index
                && other.slot == entry.slot
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Whether a payload of a slot that builds on `parent_root` and
    /// `parent_hash` is of use to the slot's proposer.
    pub fn is_useful_parent(
        &self,
        head: Node,
        slot: u64,
        parent_root: &Root,
        parent_hash: &Root,
    ) -> bool {
        let Some(entry) = self.entries.get(head.place) else {
            return false;
        };
        if *parent_root == entry.parent_root && *parent_hash == entry.parent_hash {
            // It would replace the head.
            return entry.slot.checked_add(1) == Some(slot)
                && (!entry.is_timely || self.is_equivocation(head.place));
        }
        let expected = if self.should_build_on_full(head, slot) {
            &entry.block_hash
        } else {
            &entry.parent_hash
        };
        *parent_root == entry.root && parent_hash == expected
    }

    /// Whether a block of `slot` could replace the head, as far as that is
    /// known without the votes: only the last slot's block, which came late.
    fn is_late_head(&self, head: usize, parent: usize, slot: u64) -> Outcome<bool> {
        let entry = self.entry(head)?;
        let before = self.entry(parent)?;
        // The proposers could change with the epoch, before EIP-7917.
        let is_shuffling_stable =
            self.s.fork_at(self.epoch_of(slot)) >= Fork::Fulu || !self.is_epoch_start(slot);
        let since_final = self.epoch_of(slot).saturating_sub(self.finalized.epoch);
        Ok(!entry.is_timely
            && is_shuffling_stable
            && entry.unrealized_justified == before.unrealized_justified
            && since_final <= self.s.reorg_max_epochs_since_finalization
            && before.slot.checked_add(1) == Some(entry.slot)
            && entry.slot.checked_add(1) == Some(slot))
    }

    /// The node that a block of a slot should build on instead of the head, if
    /// there is one. In the slot itself that is what `proposer_head` says. In
    /// the slot before, the votes for the head aren't in yet, so then it is a
    /// guess for those who have to get ready.
    pub fn replacing_parent(&mut self, head: Node, slot: u64) -> Outcome<Option<Node>> {
        let entry = self.entry(head.place)?;
        let now = self.current_slot();
        if entry.slot.checked_add(1) != Some(slot) || self.boosted == Some(head.place) {
            return Ok(None);
        }
        let Some(parent) = self.parent_node(head.place) else {
            return Ok(None);
        };
        if now == slot {
            let found = self.proposer_head(head, slot)?;
            return Ok(if found.place == head.place {
                None
            } else {
                Some(found)
            });
        }
        let is_likely = now.checked_add(1) == Some(slot)
            && (self.is_late_head(head.place, parent.place, slot)?
                || self.is_equivocation(head.place));
        Ok(if is_likely { Some(parent) } else { None })
    }

    /// The node to build on in a slot. That is the head, unless it came late
    /// and has few votes, so that a new block can replace it.
    pub fn proposer_head(&mut self, head: Node, slot: u64) -> Outcome<Node> {
        ensure(
            self.boosted != Some(head.place),
            "the head still counts for more",
        )?;
        let Some(parent) = self.parent_node(head.place) else {
            return Err(Invalid("the head's parent isn't known"));
        };
        let scores = self.justified_scores()?;
        let is_head_weak = self.is_weak(head.place, &scores)?;
        let (_, per_slot) = self.justified_balances()?;
        let strength = percent_of(per_slot, self.s.reorg_parent_weight_threshold);
        let is_parent_strong = score_of(&scores, parent.place) > strength;

        let is_next_slot = self.entry(head.place)?.slot.checked_add(1) == Some(slot);
        let cutoff = self.moment_ms(self.s.proposer_reorg_cutoff_bps);
        let can_replace_late_head = self.is_late_head(head.place, parent.place, slot)?
            && self.time_into_slot_ms() <= cutoff
            && is_head_weak
            && is_parent_strong;
        if can_replace_late_head || is_head_weak && is_next_slot && self.is_equivocation(head.place)
        {
            Ok(parent)
        } else {
            Ok(head)
        }
    }
}
