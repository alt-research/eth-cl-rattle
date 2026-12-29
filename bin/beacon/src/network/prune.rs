// When more nodes are here than the target, the network says goodbye to some. It keeps the
// last ones of each subnet that this node needs, of its columns, of votes and of the sync
// committee, as Lighthouse and Lodestar do, so that pruning doesn't make a subnet lack
// nodes and the search dial them again. First go nodes with a bad score, then those in
// none of these subnets, and then those whose subnets have the most others. A fifth of the
// target is kept of the nodes that this one dialed, since others can't choose those, and a
// new node has its subnets told before it may go.

use crate::network::subnets::{FEW, Subnets};

/// A node that is here, as far as pruning goes.
pub struct Peer {
    /// The subnets that it has joined.
    pub subnets: Subnets,
    pub score: i64,
    pub is_dialed: bool,
    /// Since when it is here, and whether that is too short a time to tell.
    pub since: u64,
    pub is_new: bool,
}

/// How one node compares with others as one to go: the lower the sooner.
struct Rank {
    /// 0 with a bad score, 1 in none of the subnets, and 2 for the rest.
    class: u8,
    score: i64,
    /// The fewest nodes in one of its subnets, and in how many it is.
    crowd: usize,
    shared: usize,
    since: u64,
}

/// Whether a node with rank `a` goes before one with `b`.
fn goes_before(a: &Rank, b: &Rank) -> bool {
    if a.class != b.class {
        return a.class < b.class;
    }
    if a.score != b.score {
        return a.score < b.score;
    }
    if a.crowd != b.crowd {
        return a.crowd > b.crowd;
    }
    if a.shared != b.shared {
        return a.shared < b.shared;
    }
    a.since > b.since
}

/// How many of the nodes that this one dialed stay, of so many that it wants.
pub fn to_keep(target: usize) -> usize {
    target / 5
}

/// Up to how many nodes others are dialed: first those in a subnet that lacks some, and then any.
/// `all` are here or being dialed, and this node dialed `dialed` of them. `most` is how many fit
/// in if all places are taken. If others have called until no place was left, this node still
/// dials a few, since it may be one party that has called so often. Lighthouse and Prysm do the
/// same.
pub fn to_dial(
    all: usize,
    is_dialing: bool,
    dialed: usize,
    target: usize,
    most: usize,
) -> (usize, usize) {
    if all < target {
        return (target, target);
    }
    if is_dialing {
        return (0, 0);
    }
    // A few come at a time, since only then it shows what is still lacking.
    let few = most.min(all.saturating_add(FEW));
    (
        few,
        if has_few_dialed(dialed, target) {
            few
        } else {
            0
        },
    )
}

/// Whether more nodes should be here that this one has dialed.
pub fn has_few_dialed(dialed: usize, target: usize) -> bool {
    dialed < to_keep(target)
}

/// The places in `peers` of those to say goodbye to, so that `target` stay. Fewer go if
/// the others are among the last of a subnet in `wanted`.
pub fn to_prune(peers: &[Peer], wanted: Subnets, target: usize) -> Vec<usize> {
    let mut pruned = Vec::new();
    let mut left = peers.len();
    if left <= target {
        return pruned;
    }
    let mut is_gone = Vec::new();
    let mut dialed = 0usize;
    for peer in peers {
        is_gone.push(false);
        if peer.is_dialed {
            dialed = dialed.saturating_add(1);
        }
    }
    let keep_dialed = to_keep(target);
    let mut subnets = Vec::new();
    for topic in wanted.topics() {
        let one = Subnets::of(topic);
        let mut count = 0usize;
        for peer in peers {
            if peer.subnets.shares(one) {
                count = count.saturating_add(1);
            }
        }
        subnets.push((one, count));
    }
    while left > target {
        let mut best: Option<(usize, Rank)> = None;
        for (place, peer) in peers.iter().enumerate() {
            let is_out = is_gone.get(place).copied().unwrap_or(true)
                || peer.is_new
                || (peer.is_dialed && dialed <= keep_dialed);
            if is_out {
                continue;
            }
            let mut crowd = usize::MAX;
            let mut shared = 0usize;
            for (one, count) in &subnets {
                if peer.subnets.shares(*one) {
                    crowd = crowd.min(*count);
                    shared = shared.saturating_add(1);
                }
            }
            // One of the last of a subnet stays.
            if crowd <= FEW {
                continue;
            }
            let class = if peer.score < 0 {
                0
            } else if shared == 0 {
                1
            } else {
                2
            };
            let rank = Rank {
                class,
                score: peer.score,
                crowd,
                shared,
                since: peer.since,
            };
            let is_better = match &best {
                Some((_, other)) => goes_before(&rank, other),
                None => true,
            };
            if is_better {
                best = Some((place, rank));
            }
        }
        let Some((place, _)) = best else {
            break;
        };
        let Some(peer) = peers.get(place) else {
            break;
        };
        if let Some(gone) = is_gone.get_mut(place) {
            *gone = true;
        }
        for (one, count) in subnets.iter_mut() {
            if peer.subnets.shares(*one) {
                *count = count.saturating_sub(1);
            }
        }
        if peer.is_dialed {
            dialed = dialed.saturating_sub(1);
        }
        left = left.saturating_sub(1);
        pruned.push(place);
    }
    pruned
}
