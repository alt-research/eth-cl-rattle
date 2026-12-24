// Which of the nodes to ask first.

use crate::answers::Syncing;

/// A node this many slots behind can still be asked.
const FEW_SLOTS: u64 = 8;
/// Nodes may hear of a block at different times, so that one of them is a slot ahead for a moment.
const ONE_BLOCK: u64 = 1;

/// How good a node is, the best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Health {
    Ready,
    /// Behind another of our nodes, or its execution client is behind or away.
    Late,
    Syncing,
    /// It doesn't answer, or it is of another network.
    Gone,
}

/// How good a node is that answered this. `newest` is the slot of the newest head that any of our
/// nodes told of. Without a newer one, a head a few slots back is no sign of trouble: the slots
/// after it may just have no block.
pub fn health(syncing: &Syncing, newest: u64) -> Health {
    if syncing.sync_distance > FEW_SLOTS {
        Health::Syncing
    } else if syncing.is_syncing
        || syncing.head_slot.saturating_add(ONE_BLOCK) < newest
        || syncing.is_optimistic
        || syncing.is_execution_offline
    {
        Health::Late
    } else {
        Health::Ready
    }
}

/// The places of the nodes, the best first, and otherwise in their own order. None is left
/// out, since the state of a node may have changed since it was looked at.
pub fn order(nodes: &[Health]) -> Vec<usize> {
    let mut places = Vec::with_capacity(nodes.len());
    for wanted in [Health::Ready, Health::Late, Health::Syncing, Health::Gone] {
        for i in 0..nodes.len() {
            if nodes.get(i) == Some(&wanted) {
                places.push(i);
            }
        }
    }
    places
}
