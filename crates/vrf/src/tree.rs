// The tree of a validator's secrets, as the validator guide of Izar makes it.

use crate::{DEPTH, NODE, Node, PART, SEED};
use hashes::{shake256, shake256_into};

/// How many secrets one SHAKE256 gives, `VRF_SECRET_BATCH_SIZE`.
const BATCH: u64 = 1024;

/// What the secrets of a batch are read from.
fn batch_input(seed: &[u8; SEED], batch: u64) -> [u8; 50] {
    let mut input = [0; 50];
    input[..10].copy_from_slice(b"VRF_SECRET");
    input[10..42].copy_from_slice(seed);
    input[42..].copy_from_slice(&batch.to_le_bytes());
    input
}

/// The secret of a slot, `compute_vrf_secret`.
pub fn secret(seed: &[u8; SEED], slot: u64) -> Node {
    let place = (slot % BATCH) as usize;
    let mut stream = vec![0; place.saturating_add(1).saturating_mul(NODE)];
    shake256_into(&batch_input(seed, slot / BATCH), &mut stream);
    let mut out = [0; NODE];
    if let Some(last) = stream.last_chunk::<NODE>() {
        out = *last;
    }
    out
}

/// The leaf that stands for the secret of a slot, `compute_vrf_leaf`.
pub fn leaf(secret: &Node, slot: u64) -> Node {
    let mut input = [0; 56];
    input[..8].copy_from_slice(b"VRF_LEAF");
    input[8..48].copy_from_slice(secret);
    input[48..].copy_from_slice(&slot.to_le_bytes());
    shake256(&input)
}

pub fn parent(left: &Node, right: &Node) -> Node {
    let mut both = [0; 2 * NODE];
    both[..NODE].copy_from_slice(left);
    both[NODE..].copy_from_slice(right);
    shake256(&both)
}

/// The leaves of the `count` slots from `first` on.
fn leaves(seed: &[u8; SEED], first: u64, count: u64) -> Vec<Node> {
    let mut out = Vec::new();
    let mut secrets = Vec::new();
    for k in 0..count {
        let slot = first.saturating_add(k);
        if k == 0 || slot % BATCH == 0 {
            secrets = vec![0; BATCH as usize * NODE];
            shake256_into(&batch_input(seed, slot / BATCH), &mut secrets);
        }
        let at = (slot % BATCH) as usize * NODE;
        let mut secret = [0; NODE];
        if let Some(bytes) = secrets.get(at..at.saturating_add(NODE)) {
            secret.copy_from_slice(bytes);
        }
        out.push(leaf(&secret, slot));
    }
    out
}

/// The level above some nodes.
fn above(nodes: &[Node]) -> Vec<Node> {
    let mut out = Vec::with_capacity(nodes.len() / 2);
    for [left, right] in nodes.as_chunks::<2>().0 {
        out.push(parent(left, right));
    }
    out
}

/// The levels of a subtree of `height` from its leaves up, those of the slots from `first` on.
fn subtree(seed: &[u8; SEED], first: u64, height: u32) -> Vec<Vec<Node>> {
    let mut levels = vec![leaves(seed, first, 1 << height.min(DEPTH))];
    for _ in 0..height {
        let next = match levels.last() {
            Some(level) => above(level),
            None => Vec::new(),
        };
        levels.push(next);
    }
    levels
}

/// The node at `index` of those `height` levels above the leaves, `compute_vrf_node`. It
/// takes 2^height leaves.
pub fn node(seed: &[u8; SEED], height: u32, index: u64) -> Option<Node> {
    if height > DEPTH || index >= 1 << (DEPTH - height) {
        return None;
    }
    let levels = subtree(seed, index << height, height);
    levels.last()?.first().copied()
}

/// The height of the lowest level that a tree of `depth` keeps.
fn low(depth: u32) -> u32 {
    depth.min(PART)
}

/// How many parts a tree of `depth` is made of, which are independent of each other.
pub fn parts(depth: u32) -> u64 {
    1 << depth.min(DEPTH).saturating_sub(PART)
}

/// The root of one part of a tree of `depth`: its nodes at level 16, unless it is smaller.
pub fn part(seed: &[u8; SEED], depth: u32, index: u64) -> Option<Node> {
    if depth > DEPTH || index >= parts(depth) {
        return None;
    }
    node(seed, low(depth), index)
}

/// A seed's tree, from level 16 up. Its depth is 32, or less in tests: then it is the
/// subtree of the first slots.
pub struct Tree {
    seed: [u8; SEED],
    depth: u32,
    /// From the lowest that is kept up to the root.
    levels: Vec<Vec<Node>>,
}

impl Tree {
    pub fn generate(seed: &[u8; SEED], depth: u32) -> Option<Tree> {
        let mut all = Vec::new();
        for index in 0..parts(depth) {
            all.push(part(seed, depth, index)?);
        }
        Tree::from_parts(seed, depth, &all)
    }

    /// A tree from all of its parts, in their order.
    pub fn from_parts(seed: &[u8; SEED], depth: u32, all: &[Node]) -> Option<Tree> {
        if depth > DEPTH || all.len() as u64 != parts(depth) {
            return None;
        }
        let mut levels = vec![all.to_vec()];
        for _ in low(depth)..depth {
            let next = above(levels.last()?);
            levels.push(next);
        }
        Some(Tree {
            seed: *seed,
            depth,
            levels,
        })
    }

    pub fn root(&self) -> Node {
        let mut root = [0; NODE];
        if let Some(Some(node)) = self.levels.last().map(|level| level.first()) {
            root = *node;
        }
        root
    }

    /// The proof of a slot, `compute_vrf_proof`: its secret, and then its leaf's path to the
    /// root. It makes the part of the tree under the slot again.
    pub fn proof(&self, slot: u64) -> Option<Vec<Node>> {
        let depth = self.depth.min(DEPTH);
        if slot >= 1 << depth {
            return None;
        }
        let low = depth.min(PART);
        let first = slot >> low << low;
        let lower = subtree(&self.seed, first, low);
        let mut proof = vec![secret(&self.seed, slot)];
        for height in 0..depth {
            let sibling = (slot >> height) ^ 1;
            let node = if height < low {
                let level = lower.get(height as usize)?;
                level.get(sibling.checked_sub(first >> height)? as usize)?
            } else {
                let level = self.levels.get((height - low) as usize)?;
                level.get(sibling as usize)?
            };
            proof.push(*node);
        }
        Some(proof)
    }

    /// The nodes that it keeps lowest, which hold no secret: the first slot and the last, four
    /// bytes each, and then the nodes. For a whole tree, this is py-lean-pq's cache.
    pub fn cache(&self) -> Vec<u8> {
        let last = (1u64 << self.depth.min(DEPTH)).wrapping_sub(1) as u32;
        let mut out = 0u32.to_le_bytes().to_vec();
        out.extend_from_slice(&last.to_le_bytes());
        if let Some(nodes) = self.levels.first() {
            for node in nodes {
                out.extend_from_slice(node);
            }
        }
        out
    }

    /// A tree from its cache, which has to lead to its root.
    pub fn from_cache(seed: &[u8; SEED], root: &Node, cache: &[u8]) -> Option<Tree> {
        let (first, rest) = cache.split_first_chunk::<4>()?;
        let (last, nodes) = rest.split_first_chunk::<4>()?;
        let slots = u64::from(u32::from_le_bytes(*last)) + 1;
        if *first != [0; 4] || !slots.is_power_of_two() {
            return None;
        }
        let depth = slots.trailing_zeros();
        let (nodes, []) = nodes.as_chunks::<NODE>() else {
            return None;
        };
        let tree = Tree::from_parts(seed, depth, nodes)?;
        if tree.root() != *root {
            return None;
        }
        Some(tree)
    }
}
