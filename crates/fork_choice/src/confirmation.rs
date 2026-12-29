// The fast confirmation rule: a block that so many have voted for that it stays
// in the chain, if messages arrive in time and at most a quarter of the
// validators are dishonest. That takes about a slot, and finality takes two
// epochs.

use crate::checkpoints::percent_of;
use crate::store::{Balances, Store};
use crate::tree::{Node, Scores, pending, score_of};
use std::sync::Arc;
use transition::{Invalid, Outcome, Step, is_active};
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
    /// The balances at the observed checkpoints. They stay the same for an epoch or two, and to
    /// find them takes a look at each validator.
    pub(crate) balances: Vec<Arc<Balances>>,
}

/// What some validators count together.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Weight {
    pub all: u64,
    /// Those of them who are known to be dishonest.
    pub known: u64,
}

/// The slots up to one of them, and what those count who attest in the last slot, in the last
/// two, and so on. So each slot is only added up once, however many blocks are looked at.
pub(crate) struct Span {
    end: u64,
    is_member: Vec<bool>,
    weights: Vec<Weight>,
}

/// What blocks are judged by.
struct Source {
    balances: Arc<Balances>,
    scores: Scores,
    /// All slots before the current one.
    span: Span,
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
    /// What `target_support` has found.
    target_support: Option<(u64, u64)>,
}

const NOTHING: Weight = Weight { all: 0, known: 0 };

impl Weight {
    /// The balance that dishonest validators could have here, without those who are already
    /// known to be.
    fn dishonest(&self) -> u64 {
        (self.all / 100)
            .saturating_mul(DISHONEST)
            .saturating_sub(self.known)
    }
}

impl Span {
    pub(crate) fn new(balances: &Balances, end: u64) -> Span {
        Span {
            end,
            is_member: vec![false; balances.each.len()],
            weights: Vec::new(),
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
            balances: Vec::new(),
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

    /// What blocks are judged by, with the balances at one of the observed checkpoints.
    fn source(&mut self, view: &mut View, checkpoint: &Checkpoint) -> Outcome<Source> {
        let checkpoint = view.store.counted(checkpoint);
        let mut found = None;
        for balances in &self.balances {
            if balances.checkpoint == checkpoint {
                found = Some(Arc::clone(balances));
            }
        }
        let balances = match found {
            Some(balances) => balances,
            None => {
                let balances = view.store.balances_at(&checkpoint)?;
                // Of those from before, only the newest can still be needed.
                let before = self.balances.pop();
                self.balances.clear();
                if let Some(before) = before {
                    self.balances.push(before);
                }
                self.balances.push(Arc::clone(&balances));
                balances
            }
        };
        Ok(Source {
            scores: view.store.scores_with(&balances)?,
            span: Span::new(&balances, view.current_slot.saturating_sub(1)),
            balances,
        })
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

    fn latest_confirmed(&mut self, view: &mut View) -> Outcome<usize> {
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
    fn is_chain_safe(&mut self, view: &mut View, confirmed: usize) -> Outcome<bool> {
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
        let previous = self.previous_observed;
        let mut source = self.source(view, &previous)?;
        for place in view.chain(confirmed, start) {
            if !view.is_confirmed(&mut source, place)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Moves on from a confirmed block towards the head, as far as blocks are
    /// confirmed.
    fn advance(&mut self, view: &mut View, confirmed: usize) -> Outcome<usize> {
        let mut confirmed = confirmed;
        let head = view.head;
        let epoch = view.current_epoch;
        let is_epoch_start = view.store.is_epoch_start(view.current_slot);
        let observed = self.current_observed;
        let mut source = self.source(view, &observed)?;
        let previous_head = view.find(&self.previous_slot_head)?;

        // First, blocks of the previous epoch.
        if view.epoch(confirmed)?.checked_add(1) == Some(epoch)
            && view.has_recent_source(previous_head)
            && (is_epoch_start
                || (view.is_recent(view.unrealized(previous_head)?)
                    || view.is_recent(view.unrealized(head)?))
                    && view.has_no_conflict()?)
        {
            for place in view.chain(head, Some(confirmed)) {
                if view.epoch(place)? == epoch
                    || !view
                        .store
                        .is_ancestor(pending(previous_head), pending(place))
                    || !view.is_confirmed(&mut source, place)?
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
                if !view.is_confirmed(&mut source, place)? {
                    break;
                }
                tentative = place;
            }
            if view.epoch(tentative)? == epoch
                || view.has_recent_source(tentative)
                    && (is_epoch_start || view.has_no_conflict()?)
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
            target_support: None,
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

    /// What all count together who attest in a span's slots from one on.
    pub(crate) fn weigh(
        &mut self,
        balances: &Balances,
        span: &mut Span,
        start: u64,
    ) -> Outcome<Weight> {
        let Some(before_end) = span.end.checked_sub(start) else {
            return Ok(NOTHING);
        };
        for back in span.weights.len() as u64..before_end.saturating_add(1) {
            let place = self.committee_place(span.end.saturating_sub(back))?;
            let mut weight = span.weights.last().copied().unwrap_or(NOTHING);
            if let Some((_, committee)) = self.committees.get(place) {
                for member in committee {
                    let member = *member as usize;
                    // Who isn't in the balances doesn't count, and nobody counts twice.
                    let Some(is_member) = span.is_member.get_mut(member) else {
                        continue;
                    };
                    if *is_member {
                        continue;
                    }
                    *is_member = true;
                    let balance = balances.with_slashed(member);
                    weight.all = weight.all.saturating_add(balance);
                    if self.store.is_equivocating(member) {
                        weight.known = weight.known.saturating_add(balance);
                    }
                }
            }
            span.weights.push(weight);
        }
        let weight = span.weights.get(before_end as usize);
        let mut weight = weight.copied().unwrap_or(NOTHING);
        // A whole epoch has everyone, until there is an orbit as well.
        let slots = self.store.s.slots_per_epoch;
        let last = start.saturating_add(slots).saturating_sub(1);
        let is_whole = !self.store.counts_core()
            && self.store.epoch_of(last) < self.store.epoch_of(span.end.saturating_add(1));
        weight.all = if is_whole {
            balances.total
        } else {
            weight.all.max(self.store.s.effective_balance_increment)
        };
        Ok(weight)
    }

    /// The votes for a block's parent from slots that had no block. They don't
    /// speak against the block.
    fn empty_slot_discount(
        &mut self,
        balances: &Balances,
        place: usize,
        parent: Node,
    ) -> Outcome<u64> {
        let start = self.slot(parent.place)?.saturating_add(1);
        let end = self.slot(place)?;
        if start == end {
            return Ok(0);
        }
        let last = end.saturating_sub(1);
        let mut support: u64 = 0;
        for member in self.members(start, last)? {
            if let Some(balance) = balances.each.get(member)
                && !self.store.is_equivocating(member)
                && let Some(node) = self.store.supported_node(member)
                && (node == parent || node == pending(parent.place))
            {
                support = support.saturating_add(*balance);
            }
        }
        let weight = self.weigh(balances, &mut Span::new(balances, last), start)?;
        Ok(support.saturating_sub(weight.dishonest()))
    }

    /// Whether a block has so many votes that no other can win against it.
    fn is_confirmed(&mut self, source: &mut Source, place: usize) -> Outcome<bool> {
        let Source {
            balances,
            scores,
            span,
        } = source;
        let Some(parent) = self.store.parent_node(place) else {
            return Err(unknown_block());
        };
        let boost = percent_of(balances.per_slot, self.store.s.proposer_score_boost);
        let after_parent = self.slot(parent.place)?.saturating_add(1);
        let most = self.weigh(balances, span, after_parent)?.all;
        let discount = self.empty_slot_discount(balances, place, parent)?;
        let epoch = self.epoch(place)?;
        let start = if epoch > self.epoch(parent.place)? {
            epoch.saturating_mul(self.store.s.slots_per_epoch)
        } else {
            self.slot(place)?
        };
        let dishonest = self.weigh(balances, span, start)?.dishonest();
        let Some(against) = most.checked_sub(discount) else {
            return Err(Invalid("more votes than validators"));
        };
        let threshold = against
            .saturating_add(boost)
            .saturating_add(dishonest.saturating_mul(2))
            / 2;
        Ok(score_of(scores, place) > threshold)
    }

    fn target(&self) -> Option<usize> {
        self.store.checkpoint_block(self.head, self.current_epoch)
    }

    /// Who has voted for the current epoch's target in this epoch.
    fn target_voters(&self) -> Outcome<Vec<usize>> {
        let has_target = match self.target() {
            Some(target) => self.store.all_with_checkpoint(&Checkpoint {
                epoch: self.current_epoch,
                root: self.store.entry(target)?.root,
            }),
            // The store begins in this epoch, so all its blocks have the same target.
            None => vec![true; self.store.entries.len()],
        };
        let slots = self.store.s.slots_per_epoch;
        let start = self.current_epoch.saturating_mul(slots);
        let end = start.saturating_add(slots);
        let mut voters = Vec::new();
        for (validator, message) in self.store.messages.iter().enumerate() {
            if let Some(message) = message
                && message.slot >= start
                && message.slot < end
                && let Some(place) = message.place()
                && has_target.get(place) == Some(&true)
                && !self.store.is_equivocating(validator)
            {
                voters.push(validator);
            }
        }
        Ok(voters)
    }

    /// At least how much of the honest balance is going to vote for the current
    /// epoch's target, and how much there is. The balances are those of the
    /// head's state in the current epoch.
    fn target_support(&mut self) -> Outcome<(u64, u64)> {
        if let Some(known) = self.target_support {
            return Ok(known);
        }
        let voters = self.target_voters()?;
        let slots = self.store.s.slots_per_epoch;
        let start = self.current_epoch.saturating_mul(slots);
        let last = self.current_slot.saturating_sub(1);
        let members = self.members(start, last)?;
        let mut dishonest = Vec::new();
        for member in &members {
            if self.store.is_equivocating(*member) {
                dishonest.push(*member);
            }
        }
        let head = self.store.entry(self.head)?;
        let known_epoch = self.store.epoch_of(head.state_slot());
        let checkpoint = Checkpoint {
            epoch: self.current_epoch,
            root: head.root,
        };
        let look = |step: &mut Step| {
            let core = if step.s.has(Fork::Izar) {
                Some(Balances::new(step, checkpoint))
            } else {
                None
            };
            let support = sum_in(step, &core, &voters, false);
            let weight = Weight {
                all: sum_in(step, &core, &members, true),
                known: sum_in(step, &core, &dishonest, true),
            };
            let total = match core {
                Some(core) => core.total,
                None => step.total_active_balance(),
            };
            (support, weight, total)
        };
        let (support, mut weight, total) = if known_epoch < self.current_epoch {
            self.store.at_checkpoint(&checkpoint, look)?
        } else {
            self.store.at_block(self.head, look)?
        };
        if start <= last {
            weight.all = weight.all.max(self.store.s.effective_balance_increment);
        }
        let left = total.saturating_sub(weight.all) / 100;
        let left = left.saturating_mul(100 - DISHONEST);
        let honest = support.saturating_sub(weight.dishonest());
        let known = (honest.saturating_add(left), total);
        self.target_support = Some(known);
        Ok(known)
    }

    fn will_target_be_justified(&mut self) -> Outcome<bool> {
        let (support, total) = self.target_support()?;
        Ok(support.saturating_mul(3) >= total.saturating_mul(2))
    }

    /// Whether no other target can be justified in the current epoch.
    fn has_no_conflict(&mut self) -> Outcome<bool> {
        let justified = self.store.unrealized_justified;
        if justified.epoch == self.current_epoch
            && let Some(target) = self.target()
            && self.store.root_of(target) == Some(justified.root)
        {
            return Ok(true);
        }
        let (support, total) = self.target_support()?;
        Ok(support.saturating_mul(3) > total)
    }
}

/// What some validators of a state count together, with the slashed ones or without them. No
/// others are looked at. From Izar on, only the core counts, whose balances are given then.
fn sum_in(step: &Step, core: &Option<Balances>, some: &[usize], with_slashed: bool) -> u64 {
    let epoch = step.current_epoch();
    let mut sum: u64 = 0;
    for index in some {
        let Some(validator) = step.state.validators.get(*index) else {
            continue;
        };
        if !with_slashed && validator.slashed() {
            continue;
        }
        let balance = match core {
            Some(core) => core.with_slashed(*index),
            None if is_active(validator, epoch) => validator.effective_balance,
            None => 0,
        };
        sum = sum.saturating_add(balance);
    }
    sum
}
