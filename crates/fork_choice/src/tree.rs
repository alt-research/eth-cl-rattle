// The tree of blocks, and the votes for its nodes.

use crate::store::{Entry, Message, Store};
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
    /// The state after the block.
    pub fn state(&self) -> &BeaconState {
        &self.state
    }

    /// Whether the payload comes apart from the block.
    pub(crate) fn has_late_payload(&self) -> bool {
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

    /// The last vote of a validator.
    pub(crate) fn last_message(&self, validator: usize) -> Option<Message> {
        *self.messages.get(validator)?
    }

    /// The node that a validator's last vote is for.
    pub(crate) fn supported_node(&self, validator: usize) -> Option<Node> {
        let message = self.last_message(validator)?;
        let place = message.place?;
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
