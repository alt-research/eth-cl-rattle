// Generalized indices and Merkle proofs.
//
// The root has index 1, and the children of node n have 2n and 2n + 1.

use crate::merkle::{Root, close_spine, root_at_depth};
use hashes::sha256_pair;

/// How far below the root an index lies.
pub fn depth_of(index: u128) -> usize {
    if index == 0 {
        0
    } else {
        127 - index.leading_zeros() as usize
    }
}

/// The index of node `inner` of the subtree at node `outer`, if it fits.
pub fn join(outer: u128, inner: u128) -> Option<u128> {
    let depth = depth_of(inner);
    if inner == 0 || depth > 126 || depth_of(outer) > 126 - depth {
        return None;
    }
    Some(outer << depth | (inner ^ (1 << depth)))
}

/// The root of a tree that has `leaf` at an index, with these siblings from
/// the leaf upward. The branch has to be as long as the index is deep.
pub fn root_from_branch(leaf: &Root, branch: &[Root], index: u128) -> Option<Root> {
    if index == 0 || branch.len() != depth_of(index) {
        return None;
    }
    let mut node = *leaf;
    let mut at = index;
    let mut i = 0;
    while i < branch.len() {
        node = if at % 2 == 1 {
            sha256_pair(&branch[i], &node)
        } else {
            sha256_pair(&node, &branch[i])
        };
        at /= 2;
        i += 1;
    }
    Some(node)
}

/// The same as `root_from_branch`, if zeros were put before a branch to fill it
/// up.
pub fn root_from_padded_branch(leaf: &Root, branch: &[Root], index: u128) -> Option<Root> {
    let extra = branch.len().checked_sub(depth_of(index))?;
    let mut i = 0;
    while i < extra {
        if branch[i] != [0; 32] {
            return None;
        }
        i += 1;
    }
    root_from_branch(leaf, &branch[extra..], index)
}

/// Whether `leaf` is at place `position` of the row that lies `depth` below
/// the root.
pub fn is_valid_branch(
    leaf: &Root,
    branch: &[Root],
    depth: usize,
    position: u64,
    root: &Root,
) -> bool {
    if depth > 63 || branch.len() != depth {
        return false;
    }
    let place = position as u128 & !(u128::MAX << depth);
    match root_from_branch(leaf, branch, 1 << depth | place) {
        Some(found) => found == *root,
        None => false,
    }
}

/// The siblings on the way up from one leaf of a tree of the given depth.
pub fn branch_of(leaves: &[Root], depth: usize, position: usize) -> Vec<Root> {
    let mut branch = Vec::new();
    let mut height = 0;
    while height < depth && height < 63 {
        let width = 1usize << height;
        let sibling = (position >> height) ^ 1;
        branch.push(subtree(leaves, sibling, width, height));
        height += 1;
    }
    branch
}

/// The same in a progressive tree.
pub fn branch_in_progressive(leaves: &[Root], position: usize) -> Vec<Root> {
    // The subtrees before the leaf's own are left siblings of the spine.
    let mut before = Vec::new();
    let mut start = 0;
    let mut depth = 0;
    while depth < 62 && position - start >= 1 << depth {
        before.push(subtree(
            &leaves[start.min(leaves.len())..],
            0,
            1 << depth,
            depth,
        ));
        start += 1 << depth;
        depth += 2;
    }
    let rest = &leaves[start.min(leaves.len())..];
    let width = (1usize << depth).min(rest.len());
    let mut branch = branch_of(&rest[..width], depth, position - start);
    branch.push(progressive_from(&rest[width..], depth + 2));
    while let Some(sibling) = before.pop() {
        branch.push(sibling);
    }
    branch
}

/// What is left of a progressive tree from a subtree of some depth on.
fn progressive_from(leaves: &[Root], depth: usize) -> Root {
    let mut roots = Vec::new();
    let mut start = 0;
    let mut depth = depth;
    while start < leaves.len() && depth < 62 {
        roots.push(subtree(&leaves[start..], 0, 1 << depth, depth));
        start = start.saturating_add(1 << depth);
        depth += 2;
    }
    close_spine(&roots)
}

/// The index of a leaf of a progressive tree.
pub fn progressive_index(position: u64) -> u128 {
    let mut rest = position;
    let mut spine = 2u128;
    let mut depth = 0u32;
    while depth < 62 && rest >= 1 << depth {
        rest -= 1 << depth;
        spine = spine << 1 | 2;
        depth += 2;
    }
    // Each level's subtree is the left child of a node of the spine.
    spine << depth | rest as u128
}

/// The root of the `i`th subtree of `width` leaves, which is 2 to the `depth`.
fn subtree(leaves: &[Root], i: usize, width: usize, depth: usize) -> Root {
    let start = match i.checked_mul(width) {
        Some(start) => start,
        None => leaves.len(),
    };
    if start >= leaves.len() {
        return root_at_depth(&[], depth);
    }
    let end = if leaves.len() - start < width {
        leaves.len()
    } else {
        start + width
    };
    root_at_depth(&leaves[start..end], depth)
}
