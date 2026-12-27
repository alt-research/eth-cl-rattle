// The fast confirmation rule: a block that so many have voted for that it stays
// in the chain, if messages arrive in time and at most a quarter of the
// validators are dishonest. That takes about a slot, and finality takes two
// epochs.

use crate::checkpoints::{balance_per_slot, percent_of, sum_of, voting_balances};
use crate::store::Store;
use crate::tree::{Node, Scores, pending, score_of};
use transition::{Invalid, Outcome, Step};
use types::{Checkpoint, Fork, Root};

/// The assumed part of dishonest validators, in percent.
const DISHONEST: u64 = 25;

pub struct FastConfirmation {
    pub confirmed_root: Root,
    /// What the head of the chain had justified when an epoch started.
    pub previous_observed: Checkpoint,
    pub current_observed: Checkpoint,
    /// What would have been justified just before that.
    pub previous_greatest_unrealized: Checkpoint,
    pub previous_slot_head: Root,
    pub current_slot_head: Root,
}

/// The validators of a state, by what they count.
pub(crate) struct Source {
    /// Effective balances of active validators. From Izar on, only the core counts as active
    /// here.
    active: Vec<u64>,
    /// The same without slashed ones.
    voting: Vec<u64>,
    total_active: u64,
    per_slot: u64,
}

/// All that a decision needs, so that it's only computed once. Nothing in the
/// store changes meanwhile.
pub(crate) struct View<'a> {
    store: &'a mut Store,
    head: usize,
    current_slot: u64,
    current_epoch: u64,
    /// The committees of slots, as the head's state has them.
    committees: Vec<(u64, Vec<u64>)>,
}

impl Source {
    /// What a validator counts if it is active.
    fn active_balance(&self, validator: usize) -> u64 {
        self.active.get(validator).copied().unwrap_or(0)
    }

    fn new(step: &mut Step) -> Source {
        let active = voting_balances(step, true);
        let voting = voting_balances(step, false);
        Source {
            per_slot: balance_per_slot(step, &voting),
            total_active: sum_of(step, &active),
            active,
            voting,
        }
    }
}

fn unknown_block() -> Invalid {
    Invalid("a block of the confirmed chain isn't known")
}

impl FastConfirmation {
    pub fn new(store: &Store) -> FastConfirmation {
        let finalized = store.finalized;
        FastConfirmation {
            confirmed_root: finalized.root,
            previous_observed: finalized,
            current_observed: finalized,
            previous_greatest_unrealized: finalized,
            previous_slot_head: finalized.root,
            current_slot_head: finalized.root,
        }
    }

    /// Looks for a newer confirmed block. Has to be called at the start of each
    /// slot, once the votes of the last slot are counted.
    pub fn on_slot(&mut self, store: &mut Store) -> Outcome {
        let head = store.head()?.place;
        let current_slot = store.current_slot();
        self.previous_slot_head = self.current_slot_head;
        self.current_slot_head = store.entry(head)?.root;
        if store.is_epoch_start(current_slot.saturating_add(1)) {
            self.previous_greatest_unrealized = store.unrealized_justified;
        }
        if store.is_epoch_start(current_slot) {
            self.previous_observed = self.current_observed;
            self.current_observed = self.previous_greatest_unrealized;
        }
        let mut view = View::new(store, head);
        let confirmed = self.latest_confirmed(&mut view)?;
        self.confirmed_root = view.store.entry(confirmed)?.root;
        Ok(())
    }

    /// The hash of the last payload that the confirmed block makes safe.
    pub fn safe_block_hash(&self, store: &Store) -> Option<Root> {
        let entry = store.entries.get(store.find(&self.confirmed_root)?)?;
        Some(if entry.fork >= Fork::Gloas {
            entry.parent_hash
        } else {
            entry.block_hash
        })
    }

    fn latest_confirmed(&self, view: &mut View) -> Outcome<usize> {
        let is_epoch_start = view.store.is_epoch_start(view.current_slot);
        let finalized = view.find(&view.store.finalized.root)?;
        // Blocks can be pruned that once were confirmed.
        let mut confirmed = match view.store.find(&self.confirmed_root) {
            Some(place) => place,
            None => finalized,
        };
        let is_lost = !view.is_recent(view.epoch(confirmed)?)
            || !view
                .store
                .is_ancestor(pending(view.head), pending(confirmed))
            || is_epoch_start && !self.is_chain_safe(view, confirmed)?;
        if is_lost {
            confirmed = finalized;
        }
        // A new start, from what the last epoch has justified.
        let observed = view.find(&self.current_observed.root)?;
        if is_epoch_start
            && view.epoch(observed)?.checked_add(1) == Some(view.current_epoch)
            && view.store.entry(view.head)?.unrealized_justified == self.current_observed
            && view.slot(confirmed)? < view.slot(observed)?
        {
            confirmed = observed;
        }
        if view.is_recent(view.epoch(confirmed)?) {
            self.advance(view, confirmed)
        } else {
            Ok(confirmed)
        }
    }

    /// Whether the confirmed chain would be confirmed again with what was
    /// justified an epoch ago.
    fn is_chain_safe(&self, view: &mut View, confirmed: usize) -> Outcome<bool> {
        let observed = self.current_observed;
        if !view.store.has_checkpoint(confirmed, &observed) {
            return Ok(false);
        }
        let start = if view.is_recent(observed.epoch) {
            Some(view.find(&observed.root)?)
        } else {
            // If the first block of the previous epoch is safe, so are all
            // before it.
            let previous = view.current_epoch.saturating_sub(1);
            let Some(ancestor) = view.store.checkpoint_block(confirmed, previous) else {
                return Ok(false);
            };
            if view.epoch(ancestor)? == previous {
                view.store.entry(ancestor)?.parent
            } else {
                Some(ancestor)
            }
        };
        let source = view.source(&self.previous_observed)?;
        let scores = view.store.attestation_scores(&source.voting);
        for place in view.chain(confirmed, start) {
            if !view.is_confirmed(&source, &scores, place)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Moves on from a confirmed block towards the head, as far as blocks are
    /// confirmed.
    fn advance(&self, view: &mut View, confirmed: usize) -> Outcome<usize> {
        let mut confirmed = confirmed;
        let head = view.head;
        let epoch = view.current_epoch;
        let is_epoch_start = view.store.is_epoch_start(view.current_slot);
        let source = view.source(&self.current_observed)?;
        let scores = view.store.attestation_scores(&source.voting);
        let previous_head = view.find(&self.previous_slot_head)?;
        let mut no_conflict: Option<bool> = None;

        // First, blocks of the previous epoch.
        if view.epoch(confirmed)?.checked_add(1) == Some(epoch)
            && view.has_recent_source(previous_head)
            && (is_epoch_start
                || (view.is_recent(view.unrealized(previous_head)?)
                    || view.is_recent(view.unrealized(head)?))
                    && view.has_no_conflict(&mut no_conflict)?)
        {
            for place in view.chain(head, Some(confirmed)) {
                if view.epoch(place)? == epoch
                    || !view
                        .store
                        .is_ancestor(pending(previous_head), pending(place))
                    || !view.is_confirmed(&source, &scores, place)?
                {
                    break;
                }
                confirmed = place;
            }
        }

        // Then those of the current one, if its target is going to be
        // justified.
        if is_epoch_start || view.is_recent(view.unrealized(head)?) {
            let mut tentative = confirmed;
            for place in view.chain(head, Some(confirmed)) {
                if view.epoch(place)? > view.epoch(tentative)?
                    && !view.will_target_be_justified()?
                {
                    break;
                }
                if !view.is_confirmed(&source, &scores, place)? {
                    break;
                }
                tentative = place;
            }
            if view.epoch(tentative)? == epoch
                || view.has_recent_source(tentative)
                    && (is_epoch_start || view.has_no_conflict(&mut no_conflict)?)
            {
                confirmed = tentative;
            }
        }
        Ok(confirmed)
    }

    /// Whether a block that was confirmed before a restart can be taken over,
    /// once `on_slot` has been called.
    pub fn resume(&self, store: &mut Store, before_restart: &Root) -> Outcome<Root> {
        let (Some(before), Some(now)) =
            (store.find(before_restart), store.find(&self.confirmed_root))
        else {
            return Ok(self.confirmed_root);
        };
        let slot = store.entry(before)?.slot;
        let slots = store.s.slots_per_epoch;
        let last = slot.saturating_add(slots).saturating_sub(1);
        let final_epoch = store.epoch_of(last).saturating_add(2);
        let head = store.head()?;
        if slot <= store.entry(now)?.slot
            || final_epoch.saturating_mul(slots) <= store.current_slot()
            || !store.is_ancestor(head, pending(before))
        {
            return Ok(self.confirmed_root);
        }
        Ok(*before_restart)
    }
}

impl<'a> View<'a> {
    pub(crate) fn new(store: &'a mut Store, head: usize) -> View<'a> {
        let current_slot = store.current_slot();
        View {
            current_epoch: store.epoch_of(current_slot),
            current_slot,
            head,
            store,
            committees: Vec::new(),
        }
    }

    fn find(&self, root: &Root) -> Outcome<usize> {
        match self.store.find(root) {
            Some(place) => Ok(place),
            None => Err(unknown_block()),
        }
    }

    fn slot(&self, place: usize) -> Outcome<u64> {
        Ok(self.store.entry(place)?.slot)
    }

    fn epoch(&self, place: usize) -> Outcome<u64> {
        Ok(self.store.epoch_of(self.slot(place)?))
    }

    /// Whether an epoch is the previous one, or not even older than the current.
    fn is_recent(&self, epoch: u64) -> bool {
        epoch.saturating_add(1) >= self.current_epoch
    }

    /// Whether those who build on a block have justified an epoch not long ago.
    fn has_recent_source(&self, place: usize) -> bool {
        self.store.voting_source(place).saturating_add(2) >= self.current_epoch
    }

    /// The epoch that would be justified if a block's epoch ended with it.
    fn unrealized(&self, place: usize) -> Outcome<u64> {
        Ok(self.store.entry(place)?.unrealized_justified.epoch)
    }

    pub(crate) fn source(&mut self, checkpoint: &Checkpoint) -> Outcome<Source> {
        let checkpoint = self.store.counted(checkpoint);
        self.store.at_checkpoint(&checkpoint, Source::new)
    }

    /// The blocks after `start` up to `end`. None if `start` isn't in the
    /// chain.
    fn chain(&self, end: usize, start: Option<usize>) -> Vec<usize> {
        let mut blocks = Vec::new();
        let Some(start) = start else {
            return blocks;
        };
        let mut place = end;
        for _ in 0..self.store.entries.len() {
            if place == start {
                blocks.reverse();
                return blocks;
            }
            blocks.push(place);
            match self.store.entries.get(place) {
                Some(entry) if place > start => match entry.parent {
                    Some(parent) => place = parent,
                    None => break,
                },
                _ => break,
            }
        }
        Vec::new()
    }

    /// All who attest in some slots, once each.
    pub(crate) fn members(&mut self, start: u64, end: u64) -> Outcome<Vec<usize>> {
        let mut is_member: Vec<bool> = Vec::new();
        let mut members = Vec::new();
        for slot in start..end.saturating_add(1) {
            let place = self.committee_place(slot)?;
            let Some((_, committee)) = self.committees.get(place) else {
                continue;
            };
            for member in committee {
                let member = *member as usize;
                if is_member.len() <= member {
                    is_member.resize(member.saturating_add(1), false);
                }
                if let Some(is_known) = is_member.get_mut(member)
                    && !*is_known
                {
                    *is_known = true;
                    members.push(member);
                }
            }
        }
        Ok(members)
    }

    /// Where the committee of a slot is. Finds it first if it isn't there yet.
    fn committee_place(&mut self, slot: u64) -> Outcome<usize> {
        let mut i = 0;
        while i < self.committees.len() {
            if self.committees[i].0 == slot {
                return Ok(i);
            }
            i += 1;
        }
        let committee = if self.store.counts_core() {
            self.committee_then(slot)?
        } else {
            self.store
                .at_block(self.head, |step| step.slot_committee(slot))??
        };
        let place = self.committees.len();
        self.committees.push((slot, committee));
        Ok(place)
    }

    /// The committee of a slot from Izar on. A state only has those of three epochs, so it is
    /// asked of the last block up to that slot.
    fn committee_then(&mut self, slot: u64) -> Outcome<Vec<u64>> {
        let Some(node) = self.store.ancestor(pending(self.head), slot) else {
            return Err(unknown_block());
        };
        let entry = self.store.entry(node.place)?;
        let (root, known) = (entry.root, self.store.epoch_of(entry.state_slot()));
        let epoch = self.store.epoch_of(slot);
        if known < epoch {
            let checkpoint = Checkpoint { epoch, root };
            return self
                .store
                .at_checkpoint(&checkpoint, |step| step.slot_committee(slot))?;
        }
        self.store
            .at_block(node.place, |step| step.slot_committee(slot))?
    }

    /// The balance of all who attest from one slot to another.
    pub(crate) fn committee_weight(
        &mut self,
        source: &Source,
        start: u64,
        end: u64,
    ) -> Outcome<u64> {
        if start > end {
            return Ok(0);
        }
        // A whole epoch has everyone, until there is an orbit as well.
        let slots = self.store.s.slots_per_epoch;
        let last = start.saturating_add(slots).saturating_sub(1);
        if !self.store.counts_core()
            && self.store.epoch_of(last) < self.store.epoch_of(end.saturating_add(1))
        {
            return Ok(source.total_active);
        }
        let mut weight: u64 = 0;
        for member in self.members(start, end)? {
            weight = weight.saturating_add(source.active_balance(member));
        }
        Ok(weight.max(self.store.s.effective_balance_increment))
    }

    /// The balance that dishonest validators could have in some slots, without
    /// those who are already known to be.
    fn dishonest_weight(&mut self, source: &Source, start: u64, end: u64) -> Outcome<u64> {
        let most = self.committee_weight(source, start, end)? / 100;
        let most = most.saturating_mul(DISHONEST);
        let mut known: u64 = 0;
        for member in self.members(start, end)? {
            if self.store.is_equivocating(member) {
                known = known.saturating_add(source.active_balance(member));
            }
        }
        Ok(most.saturating_sub(known))
    }

    /// The votes for a block's parent from slots that had no block. They don't
    /// speak against the block.
    fn empty_slot_discount(&mut self, source: &Source, place: usize, parent: Node) -> Outcome<u64> {
        let start = self.slot(parent.place)?.saturating_add(1);
        let end = self.slot(place)?;
        if start == end {
            return Ok(0);
        }
        let last = end.saturating_sub(1);
        let mut support: u64 = 0;
        for member in self.members(start, last)? {
            if let Some(balance) = source.voting.get(member)
                && !self.store.is_equivocating(member)
                && let Some(node) = self.store.supported_node(member)
                && (node == parent || node == pending(parent.place))
            {
                support = support.saturating_add(*balance);
            }
        }
        let dishonest = self.dishonest_weight(source, start, last)?;
        Ok(support.saturating_sub(dishonest))
    }

    /// Whether a block has so many votes that no other can win against it.
    fn is_confirmed(&mut self, source: &Source, scores: &Scores, place: usize) -> Outcome<bool> {
        let Some(parent) = self.store.parent_node(place) else {
            return Err(unknown_block());
        };
        let last = self.current_slot.saturating_sub(1);
        let boost = percent_of(source.per_slot, self.store.s.proposer_score_boost);
        let after_parent = self.slot(parent.place)?.saturating_add(1);
        let most = self.committee_weight(source, after_parent, last)?;
        let discount = self.empty_slot_discount(source, place, parent)?;
        let epoch = self.epoch(place)?;
        let start = if epoch > self.epoch(parent.place)? {
            epoch.saturating_mul(self.store.s.slots_per_epoch)
        } else {
            self.slot(place)?
        };
        let dishonest = self.dishonest_weight(source, start, last)?;
        let Some(against) = most.checked_sub(discount) else {
            return Err(Invalid("more votes than validators"));
        };
        let threshold = against
            .saturating_add(boost)
            .saturating_add(dishonest.saturating_mul(2))
            / 2;
        Ok(score_of(scores, place) > threshold)
    }

    /// The balances of the head's state in the current epoch.
    fn head_source(&mut self) -> Outcome<Source> {
        let checkpoint = Checkpoint {
            epoch: self.current_epoch,
            root: self.store.entry(self.head)?.root,
        };
        self.source(&checkpoint)
    }

    fn target(&self) -> Option<usize> {
        self.store.checkpoint_block(self.head, self.current_epoch)
    }

    /// At least how much of the honest balance is going to vote for the current
    /// epoch's target.
    fn honest_target_support(&mut self, source: &Source) -> Outcome<u64> {
        let target = self.target();
        let mut support: u64 = 0;
        let mut validator = 0;
        while validator < source.voting.len() {
            if !self.store.is_equivocating(validator)
                && let Some(message) = self.store.last_message(validator)
                && let Some(place) = message.place()
                && self.store.epoch_of(message.slot) == self.current_epoch
                && self.store.checkpoint_block(place, self.current_epoch) == target
            {
                support = support.saturating_add(source.voting[validator]);
            }
            validator += 1;
        }
        let start = self
            .current_epoch
            .saturating_mul(self.store.s.slots_per_epoch);
        let last = self.current_slot.saturating_sub(1);
        let so_far = self.committee_weight(source, start, last)?;
        let left = source.total_active.saturating_sub(so_far) / 100;
        let left = left.saturating_mul(100 - DISHONEST);
        let dishonest = self.dishonest_weight(source, start, last)?;
        Ok(support.saturating_sub(dishonest).saturating_add(left))
    }

    fn will_target_be_justified(&mut self) -> Outcome<bool> {
        let source = self.head_source()?;
        let support = self.honest_target_support(&source)?;
        Ok(support.saturating_mul(3) >= source.total_active.saturating_mul(2))
    }

    /// Whether no other target can be justified in the current epoch.
    fn has_no_conflict(&mut self, known: &mut Option<bool>) -> Outcome<bool> {
        if let Some(known) = known {
            return Ok(*known);
        }
        let justified = self.store.unrealized_justified;
        let is_target = match self.target() {
            Some(place) => {
                justified.epoch == self.current_epoch
                    && self.store.root_of(place) == Some(justified.root)
            }
            None => false,
        };
        let outcome = is_target || {
            let source = self.head_source()?;
            let support = self.honest_target_support(&source)?;
            support.saturating_mul(3) > source.total_active
        };
        *known = Some(outcome);
        Ok(outcome)
    }
}
