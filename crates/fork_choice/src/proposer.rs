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
        let scores = {
            let (each, _) = self.justified_balances()?;
            let each = each.to_vec();
            self.attestation_scores(&each)
        };
        let is_head_weak = self.is_weak(head.place, &scores)?;
        let (_, per_slot) = self.justified_balances()?;
        let strength = percent_of(per_slot, self.s.reorg_parent_weight_threshold);
        let is_parent_strong = score_of(&scores, parent.place) > strength;

        let entry = self.entry(head.place)?;
        let before = self.entry(parent.place)?;
        // The proposers could change with the epoch, before EIP-7917.
        let is_shuffling_stable =
            self.s.fork_at(self.epoch_of(slot)) >= Fork::Fulu || !self.is_epoch_start(slot);
        let is_next_slot = entry.slot.checked_add(1) == Some(slot);
        let since_final = self.epoch_of(slot).saturating_sub(self.finalized.epoch);
        let cutoff = self.moment_ms(self.s.proposer_reorg_cutoff_bps);
        let can_replace_late_head = !entry.is_timely
            && is_shuffling_stable
            && entry.unrealized_justified == before.unrealized_justified
            && since_final <= self.s.reorg_max_epochs_since_finalization
            && self.time_into_slot_ms() <= cutoff
            && before.slot.checked_add(1) == Some(entry.slot)
            && is_next_slot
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
