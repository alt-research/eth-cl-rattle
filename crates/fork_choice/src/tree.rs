// The tree of blocks, and the votes for its nodes.

use crate::store::{Balances, Entry, Message, Store};
use transition::Outcome;
use types::{BeaconState, Checkpoint, Fork, Root};

/// A vote for a block can also say whether the block's payload was there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PayloadStatus {
    Empty,
    Full,
    /// The block itself, whatever happens to its payload. Before Gloas there
    /// are only such nodes.
    Pending,
}

impl PayloadStatus {
    /// The number that the specs give it.
    pub fn index(self) -> usize {
        match self {
            PayloadStatus::Empty => 0,
            PayloadStatus::Full => 1,
            PayloadStatus::Pending => 2,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Node {
    /// Where the block is among the store's.
    pub place: usize,
    pub status: PayloadStatus,
}

pub(crate) fn pending(place: usize) -> Node {
    Node {
        place,
        status: PayloadStatus::Pending,
    }
}

/// Something for each of a block's three nodes, by the status. Blocks are in the
/// order of the store.
pub(crate) type PerNode<T> = Vec<[T; 3]>;

pub(crate) type Scores = PerNode<u64>;

pub(crate) fn get<T: Copy>(list: &PerNode<T>, node: Node) -> Option<T> {
    list.get(node.place)?.get(node.status.index()).copied()
}

pub(crate) fn get_mut<T>(list: &mut PerNode<T>, node: Node) -> Option<&mut T> {
    list.get_mut(node.place)?.get_mut(node.status.index())
}

pub(crate) fn add_score(scores: &mut Scores, node: Node, amount: u64) {
    if let Some(score) = get_mut(scores, node) {
        *score = score.saturating_add(amount);
    }
}

/// The score of a whole block.
pub(crate) fn score_of(scores: &Scores, place: usize) -> u64 {
    get(scores, pending(place)).unwrap_or(0)
}

impl Entry {
    /// The state after the block. `None` if it has left the memory.
    pub fn state(&self) -> Option<&BeaconState> {
        self.state.as_ref()
    }

    /// The slot of the state. That after the first block may have gone through empty slots
    /// since, and stays.
    pub fn state_slot(&self) -> u64 {
        match &self.state {
            Some(state) => state.slot,
            None => self.slot,
        }
    }

    /// Whether the payload comes apart from the block.
    pub fn has_late_payload(&self) -> bool {
        self.fork >= Fork::Gloas
    }
}

impl Store {
    /// Where a block is.
    pub fn find(&self, root: &Root) -> Option<usize> {
        self.places.get(root).copied()
    }

    /// The node that a block builds on.
    pub(crate) fn parent_node(&self, place: usize) -> Option<Node> {
        let entry = self.entries.get(place)?;
        Some(Node {
            place: entry.parent?,
            status: entry.parent_status,
        })
    }

    /// The last node in a node's chain that isn't newer than a slot. `None` if
    /// the store doesn't go back that far.
    pub fn ancestor(&self, node: Node, slot: u64) -> Option<Node> {
        let mut node = node;
        // No block is in a chain twice.
        for _ in 0..self.entries.len() {
            if self.entries.get(node.place)?.slot <= slot {
                return Some(node);
            }
            node = self.parent_node(node.place)?;
        }
        None
    }

    pub(crate) fn is_ancestor(&self, node: Node, ancestor: Node) -> bool {
        let Some(entry) = self.entries.get(ancestor.place) else {
            return false;
        };
        match self.ancestor(node, entry.slot) {
            Some(found) => {
                found.place == ancestor.place
                    && (found.status == ancestor.status
                        || ancestor.status == PayloadStatus::Pending)
            }
            None => false,
        }
    }

    /// The block at the start of an epoch in a block's chain.
    pub fn checkpoint_block(&self, place: usize, epoch: u64) -> Option<usize> {
        let slot = epoch.checked_mul(self.s.slots_per_epoch)?;
        Some(self.ancestor(pending(place), slot)?.place)
    }

    /// Whether a checkpoint is in a block's chain.
    pub fn has_checkpoint(&self, place: usize, checkpoint: &Checkpoint) -> bool {
        match self.checkpoint_block(place, checkpoint.epoch) {
            Some(found) => self.root_of(found) == Some(checkpoint.root),
            None => false,
        }
    }

    /// For each block, whether a checkpoint is in its chain. It is what `has_checkpoint` says,
    /// but takes one step for each block and not one for each block of its chain.
    pub(crate) fn all_with_checkpoint(&self, checkpoint: &Checkpoint) -> Vec<bool> {
        let slot = checkpoint.epoch.checked_mul(self.s.slots_per_epoch);
        let mut found: Vec<bool> = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let mut has_it = false;
            if let Some(slot) = slot {
                if entry.slot <= slot {
                    has_it = entry.root == checkpoint.root;
                } else if let Some(parent) = entry.parent {
                    // It comes before those that build on it.
                    has_it = found.get(parent).copied().unwrap_or(false);
                }
            }
            found.push(has_it);
        }
        found
    }

    /// The last vote of a validator.
    pub(crate) fn last_message(&self, validator: usize) -> Option<Message> {
        *self.messages.get(validator)?
    }

    /// The node that a validator's last vote is for.
    pub(crate) fn supported_node(&self, validator: usize) -> Option<Node> {
        self.node_of(&self.last_message(validator)?)
    }

    /// The node that a vote is for.
    fn node_of(&self, message: &Message) -> Option<Node> {
        let place = message.place()?;
        let entry = self.entries.get(place)?;
        let status = if !entry.has_late_payload() || entry.slot >= message.slot {
            PayloadStatus::Pending
        } else if message.payload_present {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        };
        Some(Node { place, status })
    }

    pub(crate) fn is_equivocating(&self, validator: usize) -> bool {
        self.equivocating.get(validator) == Some(&true)
    }

    /// The balance that votes for each node or something that builds on it.
    /// `balances` says how much each validator counts.
    pub(crate) fn attestation_scores(&self, balances: &[u64]) -> Scores {
        self.with_descendants(self.count_all(balances))
    }

    /// The same with the balances of the justified checkpoint.
    pub(crate) fn justified_scores(&mut self) -> Outcome<Scores> {
        self.balances()?;
        if self.tally.is_none()
            && let Some(balances) = &self.balances
        {
            let tally = self.count_all(&balances.each);
            self.tally = Some(tally);
            self.moved = 0;
        }
        Ok(match &self.tally {
            Some(tally) => self.with_descendants(tally.clone()),
            None => Vec::new(),
        })
    }

    /// The same with the balances of any checkpoint.
    pub(crate) fn scores_with(&mut self, balances: &Balances) -> Outcome<Scores> {
        if self.balances()?.checkpoint == balances.checkpoint {
            return self.justified_scores();
        }
        Ok(self.attestation_scores(&balances.each))
    }

    /// Changes the tally after a validator's vote has changed.
    pub(crate) fn move_vote(&mut self, validator: usize, old: Option<Message>, new: Message) {
        if self.tally.is_none() {
            return;
        }
        let balance = match &self.balances {
            Some(balances) => balances.each.get(validator).copied().unwrap_or(0),
            None => 0,
        };
        let from = match &old {
            Some(old) => self.node_of(old),
            None => None,
        };
        let to = self.node_of(&new);
        let Some(tally) = &mut self.tally else {
            return;
        };
        if let Some(from) = from
            && let Some(score) = get_mut(tally, from)
        {
            *score = score.saturating_sub(balance);
        }
        if let Some(to) = to {
            add_score(tally, to, balance);
        }
    }

    /// The balance that votes for each node itself.
    fn count_all(&self, balances: &[u64]) -> Scores {
        let mut scores: Scores = vec![[0; 3]; self.entries.len()];
        let mut validator = 0;
        while validator < balances.len() {
            let balance = balances[validator];
            if balance > 0
                && !self.is_equivocating(validator)
                && let Some(node) = self.supported_node(validator)
            {
                add_score(&mut scores, node, balance);
            }
            validator += 1;
        }
        scores
    }

    /// Adds to each node's score those of the nodes that build on it.
    fn with_descendants(&self, own: Scores) -> Scores {
        let mut scores = own;
        // Blocks come after those that they build on.
        let mut place = scores.len();
        while place > 0 {
            place -= 1;
            let Some(own) = scores.get_mut(place) else {
                continue;
            };
            let [empty, full, rest] = *own;
            let sum = rest.saturating_add(empty).saturating_add(full);
            own[2] = sum;
            if let Some(parent) = self.parent_node(place) {
                add_score(&mut scores, parent, sum);
            }
        }
        scores
    }
}
