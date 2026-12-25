// The choice of the head.

use crate::checkpoints::percent_of;
use crate::store::Store;
use crate::tree::{
    Node, PayloadStatus, PerNode, Scores, add_score, get, get_mut, pending, score_of,
};
use transition::{Invalid, Outcome};
use types::Root;

/// A node that nothing builds on and that could become the head.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Leaf {
    pub root: Root,
    pub status: PayloadStatus,
    pub weight: u64,
}

impl Store {
    /// What counts as justified for those who build on a block.
    pub(crate) fn voting_source(&self, place: usize) -> u64 {
        let Some(entry) = self.entries.get(place) else {
            return 0;
        };
        if self.current_epoch() > self.epoch_of(entry.slot) {
            entry.unrealized_justified.epoch
        } else {
            entry.justified.epoch
        }
    }

    /// Whether a block that nothing builds on agrees with what is justified.
    fn is_leaf_justified(&self, place: usize) -> bool {
        let source = self.voting_source(place);
        self.justified.epoch == 0
            || source == self.justified.epoch
            || source.saturating_add(2) >= self.current_epoch()
    }

    /// For each node, whether the head can be there or further on.
    fn viable_nodes(&self) -> PerNode<bool> {
        let count = self.entries.len();
        let has_final = self.all_with_checkpoint(&self.finalized);
        let mut viable = vec![[false; 3]; count];
        let mut has_children = vec![[false; 3]; count];
        let mut place = count;
        while place > 0 {
            place -= 1;
            let (Some(entry), Some(own), Some(children)) = (
                self.entries.get(place),
                viable.get_mut(place),
                has_children.get(place),
            ) else {
                continue;
            };
            if entry.is_invalid {
                *own = [false; 3];
                continue;
            }
            let is_final = self.finalized.epoch == 0 || has_final.get(place) == Some(&true);
            let is_leaf_viable = is_final && self.is_leaf_justified(place);
            let [empty, full, rest] = *children;
            if entry.has_late_payload() {
                own[0] |= !empty && is_leaf_viable;
                own[1] |= !full && is_leaf_viable;
                own[1] &= self.has_payload(place);
                own[2] = own[0] || own[1];
            } else {
                own[2] |= !rest && is_leaf_viable;
            }
            let is_viable = own[2];
            if let Some(parent) = self.parent_node(place) {
                if let Some(has_children) = get_mut(&mut has_children, parent) {
                    *has_children = true;
                }
                if let Some(is_parent_viable) = get_mut(&mut viable, parent) {
                    *is_parent_viable |= is_viable;
                }
            }
        }
        viable
    }

    /// Whether a node is about the payload of the last slot, for which there
    /// are no votes yet.
    fn is_last_payload_decision(&self, node: Node) -> bool {
        let Some(entry) = self.entries.get(node.place) else {
            return false;
        };
        node.status != PayloadStatus::Pending
            && entry.slot.checked_add(1) == Some(self.current_slot())
    }

    /// The weight of each node. A block that came in time counts as much as a
    /// part of a slot's votes.
    fn weights(&mut self) -> Outcome<Scores> {
        let per_slot = self.balances()?.per_slot;
        let boost = percent_of(per_slot, self.s.proposer_score_boost);
        let mut weights = self.justified_scores()?;
        if let Some(boosted) = self.boosted
            && self.should_boost(boosted, &weights)?
        {
            let mut next = Some(pending(boosted));
            for _ in 0..self.entries.len() {
                let Some(node) = next else {
                    break;
                };
                add_score(&mut weights, pending(node.place), boost);
                if node.status != PayloadStatus::Pending {
                    add_score(&mut weights, node, boost);
                }
                next = self.parent_node(node.place);
            }
        }
        Ok(weights)
    }

    /// The weight of each node, by the block's place and the number of the status, as the
    /// head is chosen with them.
    pub fn node_weights(&mut self) -> Outcome<Vec<[u64; 3]>> {
        self.weights()
    }

    fn weight(&self, weights: &Scores, node: Node) -> u64 {
        if self.is_last_payload_decision(node) {
            0
        } else {
            get(weights, node).unwrap_or(0)
        }
    }

    /// Which of a block's two payload nodes wins if they weigh the same.
    fn payload_rank(&self, node: Node) -> u64 {
        if !self.is_last_payload_decision(node) {
            return node.status.index() as u64;
        }
        // Without votes, an empty node wins unless the payload should stay.
        if node.status == PayloadStatus::Empty {
            1
        } else if self.should_extend_payload(node.place) {
            2
        } else {
            0
        }
    }

    /// The head of the chain.
    pub fn head(&mut self) -> Outcome<Node> {
        let weights = self.weights()?;
        let viable = self.viable_nodes();
        let Some(justified) = self.find(&self.justified.root) else {
            return Err(Invalid("the justified block isn't known"));
        };
        // For each node, the best block that builds on it.
        let mut best: PerNode<Option<usize>> = vec![[None; 3]; self.entries.len()];
        for place in justified.saturating_add(1)..self.entries.len() {
            if get(&viable, pending(place)) == Some(true)
                && let Some(parent) = self.parent_node(place)
                && let Some(best) = get_mut(&mut best, parent)
                && self.is_better(&weights, place, *best)
            {
                *best = Some(place);
            }
        }
        let mut node = pending(justified);
        // A chain has each block at most twice: as a whole, and with a status.
        for _ in 0..self.entries.len().saturating_mul(2) {
            if node.status == PayloadStatus::Pending && self.entry(node.place)?.has_late_payload() {
                node = self.better_status(&weights, &viable, node.place);
                continue;
            }
            match get(&best, node) {
                Some(Some(child)) => node = pending(child),
                _ => return Ok(node),
            }
        }
        Err(Invalid("the tree of blocks has no end"))
    }

    /// Whether a block wins against the best one so far that builds on the same
    /// node. The weight decides, then the root.
    fn is_better(&self, weights: &Scores, place: usize, best: Option<usize>) -> bool {
        let Some(best) = best else {
            return true;
        };
        let (new, old) = (score_of(weights, place), score_of(weights, best));
        new > old || new == old && self.root_of(place) > self.root_of(best)
    }

    /// Whether a block's chain goes on with its payload or without it.
    fn better_status(&self, weights: &Scores, viable: &PerNode<bool>, place: usize) -> Node {
        let empty = Node {
            place,
            status: PayloadStatus::Empty,
        };
        let full = Node {
            place,
            status: PayloadStatus::Full,
        };
        if get(viable, full) != Some(true) {
            // Also if nothing is viable.
            return empty;
        }
        let (with, without) = (self.weight(weights, full), self.weight(weights, empty));
        let is_full = get(viable, empty) != Some(true)
            || with > without
            || with == without && self.payload_rank(full) > self.payload_rank(empty);
        if is_full { full } else { empty }
    }

    /// All nodes that could become the head, with their weights.
    pub fn leaves(&mut self) -> Outcome<Vec<Leaf>> {
        let weights = self.weights()?;
        let viable = self.viable_nodes();
        let Some(justified) = self.find(&self.justified.root) else {
            return Ok(Vec::new());
        };
        let mut has_children: PerNode<bool> = vec![[false; 3]; self.entries.len()];
        let mut leaves = Vec::new();
        let mut place = self.entries.len();
        while place > 0 {
            place -= 1;
            let entry = self.entry(place)?;
            let statuses: &[PayloadStatus] = if entry.has_late_payload() {
                &[PayloadStatus::Empty, PayloadStatus::Full]
            } else {
                &[PayloadStatus::Pending]
            };
            for status in statuses {
                let node = Node {
                    place,
                    status: *status,
                };
                if get(&viable, node) == Some(true)
                    && get(&has_children, node) == Some(false)
                    && self.is_ancestor(node, pending(justified))
                {
                    leaves.push(Leaf {
                        root: entry.root,
                        status: *status,
                        weight: self.weight(&weights, node),
                    });
                }
            }
            if !entry.is_invalid
                && let Some(parent) = self.parent_node(place)
                && let Some(has_children) = get_mut(&mut has_children, parent)
            {
                *has_children = true;
            }
        }
        Ok(leaves)
    }
}
