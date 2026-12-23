// Keys that sign, made from a secret seed of 32 bytes, as `keygen` of the leanXMSS
// specification makes them.
//
// A key is a tree of height 32 over one-time keys, one at each leaf. It may be pruned to the
// leaves below `2^height`, for tests: then at each level from `height` up, node 1 is a number
// from the seed that stands for the subtree that the key doesn't have, its surrogate. A seed
// makes one key: it must never be used with two heights.
//
// Nobody keeps a whole tree, since its 2^32 leaves would take 160 GB. The specification keeps
// the levels from 10 up, 160 MB, and rebuilds the 1024 leaves below a signature's node of level
// 10 for each signature. Here a key keeps the levels from `kept` up, which is 10 or more, and
// the levels below that only around the leaf where it signs now. Its leaves are used one after
// another, so that part changes only every 1024 signatures, and the part between 10 and
// `kept` only every `2^kept`. A whole key keeps 160 MB with `kept` at 10, and 2.6 MB at 16.

use crate::hash::{chain, key_values, leaf, parent, starts, surrogate};
use crate::{CHAINS, HEIGHT, NODE, Node, PUBLIC_KEY, SEED};

/// The level that the specification keeps, below which a part of the tree is made at once.
pub const PART: u32 = 10;

/// The index of the node of a level above a leaf.
fn above(number: u32, level: u32) -> u32 {
    ((number as u64) >> level.min(HEIGHT as u32)) as u32
}

/// The first leaf under a node of a level.
fn below(index: u64, level: u32) -> u32 {
    (index << level.min(HEIGHT as u32)) as u32
}

/// The levels of a part of the tree, from its first leaf on.
struct Part {
    first: u32,
    /// From the lowest level up. Level `z` starts with node `first >> z`.
    levels: Vec<Vec<Node>>,
}

impl Part {
    /// The node at a level with an index, if the part has it.
    fn node(&self, low: u32, height: u32, index: u32) -> Option<Node> {
        let level = self.levels.get(height.checked_sub(low)? as usize)?;
        let at = index.checked_sub(above(self.first, height))?;
        level.get(at as usize).copied()
    }
}

/// A key that signs. It holds its seed, so it is as secret as that.
pub struct Key {
    seed: [u8; SEED],
    own: Node,
    prf: [u8; 32],
    root: Node,
    /// It has the leaves below `2^height`.
    height: u32,
    /// The lowest level of `upper`.
    kept: u32,
    /// The levels from `kept` up to the root. One below `height` has all its nodes, and one
    /// from `height` on has node 0 and the surrogate.
    upper: Vec<Vec<Node>>,
    /// The levels from `low()` to `kept` under the node of `kept` where it signs now.
    middle: Option<Part>,
    /// The levels below `low()` under the node of `low()` where it signs now.
    bottom: Option<Part>,
}

/// The leaf of a one-time key: the hash of the ends of its chains.
fn one_time(own: &Node, seed: &[u8; SEED], number: u32) -> Node {
    let mut ends = starts(own, seed, number);
    let mut i = 0;
    while i < CHAINS {
        ends[i] = chain(own, number, i as u32, 0, 3, ends[i]);
        i += 1;
    }
    leaf(own, number, &ends)
}

/// The nodes one level up from some nodes at `height`, the first of which has the index
/// `first`, which is even.
fn pairs(own: &Node, height: u32, first: u32, nodes: &[Node]) -> Vec<Node> {
    let mut above = Vec::with_capacity(nodes.len() / 2);
    let mut rest = nodes;
    let mut index = first >> 1;
    while let Some((two, after)) = rest.split_first_chunk::<2>() {
        above.push(parent(
            own,
            height.saturating_add(1),
            index,
            &two[0],
            &two[1],
        ));
        index = index.wrapping_add(1);
        rest = after;
    }
    above
}

/// The levels from 0 to `top` of the subtree over the `2^top` leaves from `first` on.
fn subtree(own: &Node, seed: &[u8; SEED], first: u32, top: u32) -> Vec<Vec<Node>> {
    let count = 1u64 << top.min(HEIGHT as u32);
    let mut leaves = Vec::with_capacity(count as usize);
    let mut k: u64 = 0;
    while k < count {
        leaves.push(one_time(own, seed, first.wrapping_add(k as u32)));
        k += 1;
    }
    climb(own, leaves, 0, first, top)
}

/// The levels from `from` to `to` above some nodes of `from`, the first of which is the one
/// above leaf `first`.
fn climb(own: &Node, nodes: Vec<Node>, from: u32, first: u32, to: u32) -> Vec<Vec<Node>> {
    let mut levels = vec![nodes];
    let mut height = from;
    while height < to && height < HEIGHT as u32 {
        let index = above(first, height);
        let Some(below) = levels.last() else {
            break;
        };
        let above = pairs(own, height, index, below);
        levels.push(above);
        height += 1;
    }
    levels
}

/// The levels from `kept` up to the root, from all nodes of `kept`.
fn upper(
    own: &Node,
    seed: &[u8; SEED],
    height: u32,
    kept: u32,
    nodes: Vec<Node>,
) -> Vec<Vec<Node>> {
    let mut levels = Vec::new();
    let mut level = nodes;
    let mut at = kept;
    while at < HEIGHT as u32 {
        if at >= height {
            level.push(surrogate(own, seed, at));
        }
        let above = pairs(own, at, 0, &level);
        levels.push(level);
        level = above;
        at += 1;
    }
    levels.push(level);
    levels
}

/// The lowest level that a key with leaves below `2^height` keeps.
fn low(height: u32) -> u32 {
    height.min(PART)
}

/// `kept`, or the nearest level from `low` to `height`.
fn between(kept: u32, low: u32, height: u32) -> u32 {
    if kept < low {
        low
    } else if kept > height {
        height
    } else {
        kept
    }
}

/// The first leaf under the node of a level above a leaf.
fn first_under(number: u32, level: u32) -> u32 {
    below(above(number, level) as u64, level)
}

/// The part between `from` and `to` around a leaf, from all nodes of these levels.
fn cut(levels: &[Vec<Node>], from: u32, to: u32, number: u32) -> Option<Part> {
    let first = first_under(number, to);
    let mut part = Vec::new();
    let mut height = from;
    for level in levels {
        let start = above(first, height) as usize;
        let count = 1usize << to.checked_sub(height)?.min(HEIGHT as u32);
        part.push(level.get(start..start.checked_add(count)?)?.to_vec());
        height = height.saturating_add(1);
    }
    Some(Part {
        first,
        levels: part,
    })
}

/// How many nodes of `low(height)` a key has: each is the top of a part, with 1024 leaves
/// below it, or all of the leaves if they are fewer.
pub fn parts(height: u32) -> u64 {
    1u64 << height.saturating_sub(PART).min(HEIGHT as u32)
}

/// Part `index` of a key, of `parts(height)`: the node of `low(height)` above its leaves. The
/// parts of a key are independent of each other, so they can be made at the same time. `None`
/// if there is no such part.
pub fn part(seed: &[u8; SEED], height: u32, index: u64) -> Option<Node> {
    if height > HEIGHT as u32 || index >= parts(height) {
        return None;
    }
    let (own, _) = key_values(seed, last_leaf(height));
    let low = low(height);
    let first = below(index, low);
    let levels = subtree(&own, seed, first, low);
    levels.last()?.first().copied()
}

/// The last leaf of a key, `2^height - 1`.
fn last_leaf(height: u32) -> u32 {
    (1u64 << height.min(HEIGHT as u32)).wrapping_sub(1) as u32
}

impl Key {
    /// The key of a seed with the leaves below `2^height`, which is at most 32. This makes all
    /// `2^height` one-time keys, which takes hours for a whole key: see `part`. `None` if the
    /// height is above 32.
    pub fn generate(seed: &[u8; SEED], height: u32) -> Option<Key> {
        let mut all = Vec::new();
        for index in 0..parts(height) {
            all.push(part(seed, height, index)?);
        }
        Key::from_parts(seed, height, low(height), &all)
    }

    /// A key from all of its parts in order, keeping the levels from `kept` up. `None` if the
    /// parts are too few or too many.
    pub fn from_parts(seed: &[u8; SEED], height: u32, kept: u32, all: &[Node]) -> Option<Key> {
        if height > HEIGHT as u32 || all.len() as u64 != parts(height) {
            return None;
        }
        let (own, prf) = key_values(seed, last_leaf(height));
        let low = low(height);
        let kept = between(kept, low, height);
        let mut levels = climb(&own, all.to_vec(), low, 0, kept);
        let nodes = levels.pop()?;
        let upper = upper(&own, seed, height, kept, nodes);
        let root = *upper.last()?.first()?;
        // The parts below the first node of `kept` are known now.
        let mut first = Vec::new();
        let mut at = low;
        for level in &levels {
            let count = 1usize << kept.saturating_sub(at).min(HEIGHT as u32);
            first.push(level.get(..count)?.to_vec());
            at = at.saturating_add(1);
        }
        let middle = if kept > low {
            Some(Part {
                first: 0,
                levels: first,
            })
        } else {
            None
        };
        Some(Key {
            seed: *seed,
            own,
            prf,
            root,
            height,
            kept,
            upper,
            middle,
            bottom: None,
        })
    }

    /// What can be kept beside a key, so that it needn't be made again: its first and last
    /// leaf, four bytes each, little-endian, and its nodes of `kept`. Nothing in it is secret.
    /// With `kept` at 10, it is the cache of py-lean-pq, 80 MB for a whole key. A key with fewer
    /// than 1024 leaves keeps its node of level 10.
    pub fn cache(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&last_leaf(self.height).to_le_bytes());
        // The nodes of level 10, or of `kept` if it is higher.
        let level = self.kept.max(PART);
        let count = 1usize << self.height.saturating_sub(level).min(HEIGHT as u32);
        if let Some(nodes) = self.upper.get((level - self.kept) as usize) {
            for node in nodes.iter().take(count) {
                out.extend_from_slice(node);
            }
        }
        out
    }

    /// A key from its seed, its public key and its cache, keeping the levels from `kept` up,
    /// or from the level of the cache if that is higher, and what the cache has below that
    /// around the leaf `number`, where it signs next. The public key has to come from a
    /// place that can be trusted, such as the chain, and not from next to the cache: a cache
    /// and a public key that are made up could make the key sign with a one-time key twice.
    /// `None` if they don't fit together.
    pub fn from_cache(
        seed: &[u8; SEED],
        public_key: &[u8; PUBLIC_KEY],
        cache: &[u8],
        kept: u32,
        number: u32,
    ) -> Option<Key> {
        let (first, rest) = cache.split_first_chunk::<4>()?;
        let (last, nodes) = rest.split_first_chunk::<4>()?;
        let last = u32::from_le_bytes(*last);
        let height = last.count_ones();
        if u32::from_le_bytes(*first) != 0 || last != last_leaf(height) {
            return None;
        }
        let (own, prf) = key_values(seed, last);
        if public_key[..NODE] != own {
            return None;
        }
        let key = if height < PART {
            // Its leaves are few, so they are made again, and the cache only checked.
            let key = Key::generate(seed, height)?;
            if key.cache() != cache {
                return None;
            }
            key
        } else {
            let (nodes, []) = nodes.as_chunks::<NODE>() else {
                return None;
            };
            let count = nodes.len() as u64;
            if count == 0 || !count.is_power_of_two() || count > parts(height) {
                return None;
            }
            let level = height.saturating_sub(count.trailing_zeros());
            let kept = between(kept, level, height);
            let mut levels = climb(&own, nodes.to_vec(), level, 0, kept);
            let nodes = levels.pop()?;
            let middle = if kept > level && level == low(height) && number <= last {
                Some(cut(&levels, level, kept, number)?)
            } else {
                None
            };
            let upper = upper(&own, seed, height, kept, nodes);
            let root = *upper.last()?.first()?;
            Key {
                seed: *seed,
                own,
                prf,
                root,
                height,
                kept,
                upper,
                middle,
                bottom: None,
            }
        };
        if key.public_key() != *public_key {
            return None;
        }
        Some(key)
    }

    /// The key's own number and the root of its tree.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY] {
        let mut key = [0; PUBLIC_KEY];
        key[..NODE].copy_from_slice(&self.own);
        key[NODE..].copy_from_slice(&self.root);
        key
    }

    /// How many leaves it has, `2^height`.
    pub fn leaves(&self) -> u64 {
        1u64 << self.height.min(HEIGHT as u32)
    }

    pub(crate) fn own(&self) -> &Node {
        &self.own
    }

    pub(crate) fn root(&self) -> &Node {
        &self.root
    }

    pub(crate) fn seed(&self) -> &[u8; SEED] {
        &self.seed
    }

    pub(crate) fn prf(&self) -> &[u8; 32] {
        &self.prf
    }

    /// Makes the parts of the tree around a leaf, if they aren't there yet, which signing at
    /// the leaf needs. It takes a while at the first leaf of a part: 1024 one-time keys, or
    /// `2^kept` at the first leaf of a node of `kept`. A program can call it ahead of time.
    /// `false` if the key has no such leaf.
    pub fn prepare(&mut self, number: u32) -> bool {
        if number as u64 >= self.leaves() {
            return false;
        }
        let low = low(self.height);
        if self.kept > low {
            let first = first_under(number, self.kept);
            if self.middle.as_ref().map(|part| part.first) != Some(first) {
                let mut tops = Vec::new();
                for k in 0..1u64 << (self.kept - low).min(HEIGHT as u32) {
                    let start = first.wrapping_add(below(k, low));
                    let levels = subtree(&self.own, &self.seed, start, low);
                    match levels.last().and_then(|level| level.first()) {
                        Some(top) => tops.push(*top),
                        None => return false,
                    }
                }
                let mut levels = climb(&self.own, tops, low, first, self.kept);
                levels.pop();
                self.middle = Some(Part { first, levels });
            }
        }
        let first = first_under(number, low);
        if self.bottom.as_ref().map(|part| part.first) != Some(first) {
            let mut levels = subtree(&self.own, &self.seed, first, low);
            levels.pop();
            self.bottom = Some(Part { first, levels });
        }
        true
    }

    /// The other node at each level on the way from a leaf to the root.
    pub(crate) fn path(&mut self, number: u32) -> Option<[Node; HEIGHT]> {
        if !self.prepare(number) {
            return None;
        }
        let low = low(self.height);
        let mut path = [[0; NODE]; HEIGHT];
        let mut z = 0;
        while z < HEIGHT {
            let height = z as u32;
            let other = (number >> height) ^ 1;
            path[z] = if height < low {
                self.bottom.as_ref()?.node(0, height, other)?
            } else if height < self.kept {
                self.middle.as_ref()?.node(low, height, other)?
            } else {
                let level = self.upper.get((height - self.kept) as usize)?;
                *level.get(other as usize)?
            };
            z += 1;
        }
        Some(path)
    }
}
