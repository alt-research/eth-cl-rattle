// Merkle proofs of several leaves at once, which only the vectors need.

use hashes::sha256_pair;
use ssz::Root;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadRequest {
    /// It asks for nothing.
    Empty,
    /// It asks for the same index twice.
    Repeated,
    /// One index lies below another.
    Nested,
    /// The number of leaves or of proof nodes is wrong.
    Length,
}

fn contains(list: &[u128], wanted: u128) -> bool {
    let mut i = 0;
    while i < list.len() {
        if list[i] == wanted {
            return true;
        }
        i += 1;
    }
    false
}

/// The nodes, from the highest index down, that prove several leaves at once.
pub fn helper_indices(indices: &[u128]) -> Result<Vec<u128>, BadRequest> {
    if indices.is_empty() || contains(indices, 0) {
        return Err(BadRequest::Empty);
    }
    let mut known = Vec::new();
    let mut i = 0;
    while i < indices.len() {
        if contains(&indices[..i], indices[i]) {
            return Err(BadRequest::Repeated);
        }
        let mut at = indices[i];
        while at > 1 {
            known.push(at);
            at /= 2;
            if contains(indices, at) {
                return Err(BadRequest::Nested);
            }
        }
        i += 1;
    }
    let mut helpers = Vec::new();
    i = 0;
    while i < known.len() {
        let sibling = known[i] ^ 1;
        if !contains(&known, sibling) && !contains(&helpers, sibling) {
            helpers.push(sibling);
        }
        i += 1;
    }
    sort_down(&mut helpers);
    Ok(helpers)
}

/// Sorts a short list, the greatest first.
fn sort_down(list: &mut [u128]) {
    let mut i = 1;
    while i < list.len() {
        let mut at = i;
        while at > 0 && list[at - 1] < list[at] {
            list.swap(at - 1, at);
            at -= 1;
        }
        i += 1;
    }
}

/// The root that several leaves and their helper nodes lead to.
pub fn root_from_multiproof(
    leaves: &[Root],
    proof: &[Root],
    indices: &[u128],
) -> Result<Root, BadRequest> {
    let helpers = helper_indices(indices)?;
    if leaves.len() != indices.len() || proof.len() != helpers.len() {
        return Err(BadRequest::Length);
    }
    // All known nodes by index, the highest first. Each step joins the first
    // two, which are siblings, and puts their parent in its place.
    let mut at = Vec::new();
    let mut i = 0;
    while i < indices.len() {
        at.push((indices[i], leaves[i]));
        i += 1;
    }
    i = 0;
    while i < helpers.len() {
        at.push((helpers[i], proof[i]));
        i += 1;
    }
    while at.len() > 1 {
        let right = take_highest(&mut at);
        let left = take_highest(&mut at);
        if left.0 ^ 1 != right.0 {
            return Err(BadRequest::Length);
        }
        at.push((left.0 / 2, sha256_pair(&left.1, &right.1)));
    }
    if at[0].0 == 1 {
        Ok(at[0].1)
    } else {
        Err(BadRequest::Length)
    }
}

/// Takes out the node with the highest index of a list that isn't empty.
fn take_highest(nodes: &mut Vec<(u128, Root)>) -> (u128, Root) {
    let mut best = 0;
    let mut i = 1;
    while i < nodes.len() {
        if nodes[i].0 > nodes[best].0 {
            best = i;
        }
        i += 1;
    }
    nodes.swap_remove(best)
}
