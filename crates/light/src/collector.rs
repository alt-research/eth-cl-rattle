// What a full node collects to serve light clients: a starting point for each
// final epoch, the best update of each committee's period, and the latest one.

use crate::client::{is_better, period_of};
use crate::places::{
    CURRENT_COMMITTEE, FINALIZED_CHECKPOINT, NEXT_COMMITTEE, header_of, header_to, update_to,
};
use ssz::merkle::number_chunk;
use transition::math::divide;
use transition::{Invalid, Outcome, ensure};
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientHeader,
    LightClientOptimisticUpdate, LightClientUpdate,
};
use types::{BeaconBlock, BeaconState, Fork, Root, Seq, Spec, Ssz, SyncAggregate, SyncCommittee};

/// What is known of a block.
struct Entry {
    root: Root,
    slot: u64,
    parent: Option<usize>,
    /// Has the fork of the block.
    s: Spec,
    header: LightClientHeader,
    sync_aggregate: SyncAggregate,
    current_committee: SyncCommittee,
    next_committee: SyncCommittee,
    current_branch: Vec<Root>,
    next_branch: Vec<Root>,
    finality_branch: Vec<Root>,
    finalized_epoch: u64,
    finalized_root: Root,
    /// The best update of the period up to this block.
    best: Option<Forked<LightClientUpdate>>,
    /// The last block up to this one that was signed for by its successor, as
    /// the place of that successor.
    latest_signature: Option<usize>,
}

/// Data and the fork whose rules it follows.
pub type Forked<T> = (Fork, T);

pub struct Collector {
    s: Spec,
    /// Parents come before their children. Nothing older than the last final
    /// block is in here, except for the first block.
    entries: Vec<Entry>,
    head: usize,
    pub finalized_epoch: u64,
    pub finalized_root: Root,
    /// The newest comes last.
    pub bootstraps: Vec<(Root, Forked<LightClientBootstrap>)>,
    pub best_updates: Vec<(u64, Forked<LightClientUpdate>)>,
}

impl Entry {
    /// `s` has the fork of the state. The roots of the state's fields are worked out once,
    /// and those of its long lists are known already once the state's root is.
    fn new(s: &Spec, block: &BeaconBlock, state: &BeaconState) -> Entry {
        let header = header_of(s, block);
        let leaves = state.leaves(s);
        let mut finality_branch = vec![number_chunk(state.finalized_checkpoint.epoch)];
        finality_branch.extend_from_slice(&leaves.branch(FINALIZED_CHECKPOINT));
        Entry {
            // The block has the same root as its header.
            root: header.beacon.root(s),
            slot: block.slot,
            parent: None,
            s: s.clone(),
            header,
            sync_aggregate: block.body.sync_aggregate.clone(),
            current_committee: (*state.current_sync_committee).clone(),
            next_committee: (*state.next_sync_committee).clone(),
            current_branch: leaves.branch(CURRENT_COMMITTEE),
            next_branch: leaves.branch(NEXT_COMMITTEE),
            finality_branch,
            finalized_epoch: state.finalized_checkpoint.epoch,
            finalized_root: state.finalized_checkpoint.root,
            best: None,
            latest_signature: None,
        }
    }

    fn bootstrap(&self) -> Forked<LightClientBootstrap> {
        let bootstrap = LightClientBootstrap {
            header: self.header.clone(),
            current_sync_committee: self.current_committee.clone(),
            current_sync_committee_branch: Seq::new(self.current_branch.clone()),
        };
        (self.s.fork, bootstrap)
    }
}

/// Where a block goes that was at some place, if it stays.
fn moved(places: &[Option<usize>], place: Option<usize>) -> Option<usize> {
    *places.get(place?)?
}

impl Collector {
    /// Starts from a final block and the state after it, which has to have sync
    /// committees. `s` has the fork of the state.
    pub fn new(s: &Spec, block: &BeaconBlock, state: &BeaconState) -> Outcome<Collector> {
        ensure(
            s.has(Fork::Altair),
            "there are no sync committees before Altair",
        )?;
        let entry = Entry::new(s, block, state);
        Ok(Collector {
            s: s.clone(),
            head: 0,
            finalized_epoch: entry.finalized_epoch,
            finalized_root: entry.finalized_root,
            bootstraps: vec![(entry.root, entry.bootstrap())],
            best_updates: Vec::new(),
            entries: vec![entry],
        })
    }

    fn find(&self, root: &Root) -> Option<usize> {
        let mut i = self.entries.len();
        while i > 0 {
            i -= 1;
            if self.entries[i].root == *root {
                return Some(i);
            }
        }
        None
    }

    fn header(&self, root: &Root) -> Option<(Spec, LightClientHeader)> {
        if let Some(place) = self.find(root)
            && let Some(entry) = self.entries.get(place)
        {
            return Some((entry.s.clone(), entry.header.clone()));
        }
        for (known, (fork, bootstrap)) in self.bootstraps.iter() {
            if known == root {
                return Some((self.s.at(*fork), bootstrap.header.clone()));
            }
        }
        None
    }

    /// What the signatures in a block say about its parent.
    fn update(&self, signed: &Entry, attested: &Entry) -> Forked<LightClientUpdate> {
        let s = &attested.s;
        let mut update = LightClientUpdate::zero(s);
        update.attested_header = attested.header.clone();
        if period_of(s, attested.slot) == period_of(s, signed.slot) {
            update.next_sync_committee = attested.next_committee.clone();
            update.next_sync_committee_branch = Seq::new(attested.next_branch.clone());
        }
        // At first nothing is final, which can be proved too.
        if attested.finalized_root == [0; 32] {
            update.finality_branch = Seq::new(attested.finality_branch.clone());
        } else if let Some((old, header)) = self.header(&attested.finalized_root) {
            update.finalized_header = header_to(&old, s, &header);
            update.finality_branch = Seq::new(attested.finality_branch.clone());
        }
        update.sync_aggregate = signed.sync_aggregate.clone();
        update.signature_slot = signed.slot;
        (s.fork, update)
    }

    /// Takes in a block and the state after it.
    pub fn on_block(&mut self, block: &BeaconBlock, state: &BeaconState) {
        let epoch = divide(block.slot, self.s.slots_per_epoch);
        let s = self.s.at(self.s.fork_at(epoch));
        let mut entry = Entry::new(&s, block, state);
        if self.find(&entry.root).is_some() {
            return;
        }
        if let Some(place) = self.find(&block.parent_root)
            && let Some(parent) = self.entries.get(place)
        {
            let is_signed = entry.sync_aggregate.sync_committee_bits.count() > 0;
            let is_same_period = period_of(&s, parent.slot) == period_of(&s, entry.slot);
            entry.parent = Some(place);
            entry.latest_signature = if is_signed {
                Some(self.entries.len())
            } else {
                parent.latest_signature
            };
            if is_same_period {
                entry.best = parent.best.clone();
            }
            if is_same_period && is_signed {
                let (fork, update) = self.update(&entry, parent);
                let is_best = match &entry.best {
                    None => true,
                    Some((old, best)) => {
                        let to = s.at(fork);
                        is_better(&to, &update, &update_to(&s.at(*old), &to, best))
                    }
                };
                if is_best {
                    entry.best = Some((fork, update));
                }
            }
        }
        self.entries.push(entry);
    }

    /// A known block has become the head of the chain.
    pub fn on_head(&mut self, root: &Root) -> Outcome {
        let Some(head) = self.find(root) else {
            return Err(Invalid("the head isn't known"));
        };
        self.head = head;

        // The best update of a period is that of its last block.
        let mut at = Some(head);
        let mut period = None;
        for _ in 0..self.entries.len() {
            let Some(entry) = self.entry(at) else {
                break;
            };
            let this = period_of(&self.s, entry.slot);
            if period != Some(this) {
                period = Some(this);
                let (best, parent) = (entry.best.clone(), entry.parent);
                self.set_best(this, best);
                at = parent;
            } else {
                at = entry.parent;
            }
        }

        let Some(entry) = self.entries.get(head) else {
            return Ok(());
        };
        if entry.finalized_epoch > self.finalized_epoch {
            let (epoch, root) = (entry.finalized_epoch, entry.finalized_root);
            let Some(finalized) = self.find(&root) else {
                return Err(Invalid("the last final block isn't known"));
            };
            self.keep_bootstraps(finalized);
            self.finalized_epoch = epoch;
            self.finalized_root = root;
            self.prune(finalized);
        }
        Ok(())
    }

    /// What is known of a block.
    fn entry(&self, place: Option<usize>) -> Option<&Entry> {
        self.entries.get(place?)
    }

    /// Replaces the best update of a period.
    fn set_best(&mut self, period: u64, best: Option<Forked<LightClientUpdate>>) {
        let old = std::mem::take(&mut self.best_updates);
        for (known, update) in old {
            if known != period {
                self.best_updates.push((known, update));
            }
        }
        if let Some(best) = best {
            self.best_updates.push((period, best));
        }
    }

    fn has_bootstrap(&self, root: &Root) -> bool {
        for (known, _) in self.bootstraps.iter() {
            if known == root {
                return true;
            }
        }
        false
    }

    /// Keeps a starting point for each epoch: the last block before it starts.
    fn keep_bootstraps(&mut self, finalized: usize) {
        let slots = self.s.slots_per_epoch;
        let mut found = Vec::new();
        let mut last = None;
        let mut at = Some(finalized);
        for _ in 0..self.entries.len() {
            let Some(entry) = self.entry(at) else {
                break;
            };
            // The first epoch that starts with this slot or after it.
            let end = entry.slot.saturating_add(slots.saturating_sub(1));
            let epoch = divide(end, slots);
            if last != Some(epoch) && !self.has_bootstrap(&entry.root) {
                found.push((entry.root, entry.bootstrap()));
            }
            last = Some(epoch);
            at = entry.parent;
        }
        found.reverse();
        for bootstrap in found {
            self.bootstraps.push(bootstrap);
        }
    }

    /// Drops everything before a place, and what doesn't build on it.
    fn prune(&mut self, first: usize) {
        let mut places: Vec<Option<usize>> = vec![None; self.entries.len()];
        let mut kept = Vec::new();
        let old = std::mem::take(&mut self.entries);
        let mut i = 0usize;
        for mut entry in old {
            let parent = moved(&places, entry.parent);
            if i == first || parent.is_some() {
                if let Some(place) = places.get_mut(i) {
                    *place = Some(kept.len());
                }
                entry.parent = parent;
                entry.latest_signature = moved(&places, entry.latest_signature);
                kept.push(entry);
            }
            i = i.saturating_add(1);
        }
        self.entries = kept;
        self.head = moved(&places, Some(self.head)).unwrap_or(0);
    }

    /// The best update of the period of the last final block, up to that block. Nothing
    /// can change it any more.
    pub fn final_best(&self) -> Option<(u64, Forked<LightClientUpdate>)> {
        let first = self.entries.first()?;
        let best = first.best.clone()?;
        Some((period_of(&self.s, first.slot), best))
    }

    /// The slot of the last final block.
    pub fn final_slot(&self) -> Option<u64> {
        Some(self.entries.first()?.slot)
    }

    /// The root of the head.
    pub fn head(&self) -> Option<Root> {
        Some(self.entries.get(self.head)?.root)
    }

    /// The latest header that a committee has signed, and what was final then.
    pub fn finality_update(&self) -> Option<Forked<LightClientFinalityUpdate>> {
        let head = self.entries.get(self.head)?;
        let signed = self.entry(head.latest_signature)?;
        let attested = self.entry(signed.parent)?;
        let (fork, update) = self.update(signed, attested);
        let update = LightClientFinalityUpdate {
            attested_header: update.attested_header,
            finalized_header: update.finalized_header,
            finality_branch: update.finality_branch,
            sync_aggregate: update.sync_aggregate,
            signature_slot: update.signature_slot,
        };
        Some((fork, update))
    }

    /// The latest header that a committee has signed.
    pub fn optimistic_update(&self) -> Option<Forked<LightClientOptimisticUpdate>> {
        let (fork, update) = self.finality_update()?;
        let update = LightClientOptimisticUpdate {
            attested_header: update.attested_header,
            sync_aggregate: update.sync_aggregate,
            signature_slot: update.signature_slot,
        };
        Some((fork, update))
    }
}
