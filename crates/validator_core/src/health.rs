// Which of the nodes to ask first.

use crate::answers::Syncing;

/// A node this many slots behind can still be asked.
const FEW_SLOTS: u64 = 8;

/// How good a node is, the best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Health {
    Ready,
    /// A few slots behind, or its execution client is.
    Late,
    Syncing,
    /// It doesn't answer, or it is of another network.
    Gone,
}

pub fn health(syncing: &Syncing) -> Health {
    if syncing.sync_distance > FEW_SLOTS {
        Health::Syncing
    } else if syncing.is_syncing
        || syncing.sync_distance > 1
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
