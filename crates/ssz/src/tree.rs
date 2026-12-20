// A hash tree that remembers its nodes, so that a change costs only the path
// from the changed chunk to the root.

use crate::merkle::{Root, ZERO_ROOT, close_spine, depth_for, pad, zero_root};
use hashes::{sha256_pair, sha256_pairs};

/// What a tree looks like above its chunks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Form {
    /// A binary tree of the given depth.
    Binary(usize),
    /// EIP-7916's tree, which grows with its content.
    Progressive,
}

/// One binary tree. `levels[0]` holds the chunks, and the last level at most
/// one node.
#[derive(Clone, Default)]
struct Levels {
    levels: Vec<Vec<Root>>,
}

impl Levels {
    /// Sets the number of chunks to `size` and replaces some, whose places count
    /// from `start` on. Then it works out the nodes above them.
    fn update(&mut self, start: usize, size: usize, changes: &[(usize, Root)]) {
        if self.levels.is_empty() {
            self.levels.push(Vec::new());
        }
        let chunks = &mut self.levels[0];
        let before = chunks.len();
        if changes.is_empty() && before == size {
            return;
        }
        chunks.resize(size, ZERO_ROOT);
        let mut changed = Vec::with_capacity(changes.len());
        for (place, chunk) in changes {
            if *place >= start {
                if let Some(old) = chunks.get_mut(*place - start) {
                    *old = *chunk;
                    changed.push(*place - start);
                }
            }
        }
        // After a cut, the new last chunk has lost what was to its right.
        if size < before && size > 0 && changed.last() != Some(&(size - 1)) {
            changed.push(size - 1);
        }
        self.lift(&mut changed);
    }

    /// Brings the nodes above the places in `changed` up to date. These are in order.
    fn lift(&mut self, changed: &mut Vec<usize>) {
        let mut height = 0;
        while height < 64 && height < self.levels.len() && self.levels[height].len() > 1 {
            let width = self.levels[height].len().div_ceil(2);
            if self.levels.len() == height + 1 {
                self.levels.push(Vec::new());
            }
            let (below, above) = self.levels.split_at_mut(height + 1);
            above[0].resize(width, ZERO_ROOT);
            join_changed(&below[height], &mut above[0], height, changed);
            height += 1;
        }
        self.levels.truncate(height + 1);
    }

    fn root(&self, depth: usize) -> Root {
        match self.levels.last() {
            Some(top) if !top.is_empty() => pad(top[0], self.levels.len() - 1, depth),
            _ => zero_root(depth),
        }
    }
}

/// Hashes the parents of changed nodes, and lists those in their place.
fn join_changed(below: &[Root], above: &mut [Root], height: usize, changed: &mut Vec<usize>) {
    let mut kept = 0;
    let mut i = 0;
    while i < changed.len() {
        let parent = changed[i] / 2;
        if kept == 0 || changed[kept - 1] != parent {
            changed[kept] = parent;
            kept += 1;
        }
        i += 1;
    }
    changed.truncate(kept);
    let spare = zero_root(height);
    // Eight parents at a time, as far as that goes.
    let mut rest = changed.as_slice();
    while let Some((parents, after)) = rest.split_first_chunk::<8>() {
        let mut nodes = [ZERO_ROOT; 16];
        let mut pair = 0;
        while pair < 8 {
            let (left, right) = children(below, parents[pair], &spare);
            nodes[2 * pair] = left;
            nodes[2 * pair + 1] = right;
            pair += 1;
        }
        let hashes = sha256_pairs(&nodes);
        pair = 0;
        while pair < 8 {
            put(below, above, parents[pair], hashes[pair]);
            pair += 1;
        }
        rest = after;
    }
    for parent in rest {
        let (left, right) = children(below, *parent, &spare);
        put(below, above, *parent, sha256_pair(&left, &right));
    }
}

/// The two nodes below a parent. `spare` stands in for one that isn't there.
fn children(below: &[Root], parent: usize, spare: &Root) -> (Root, Root) {
    let left = parent.saturating_mul(2);
    (
        *below.get(left).unwrap_or(spare),
        *below.get(left.saturating_add(1)).unwrap_or(spare),
    )
}

/// Sets a parent's hash, if it has a place and a node below it.
fn put(below: &[Root], above: &mut [Root], parent: usize, hash: Root) {
    if parent.saturating_mul(2) < below.len() {
        if let Some(place) = above.get_mut(parent) {
            *place = hash;
        }
    }
}

/// The tree over a list of chunks.
#[derive(Clone)]
pub struct Tree {
    form: Form,
    parts: Vec<Levels>,
    count: usize,
    root: Root,
}

impl Tree {
    pub fn new(form: Form) -> Tree {
        Tree {
            form,
            parts: Vec::new(),
            count: 0,
            root: match form {
                Form::Binary(depth) => zero_root(depth),
                Form::Progressive => ZERO_ROOT,
            },
        }
    }

    pub fn form(&self) -> Form {
        self.form
    }

    /// How many chunks there are.
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn root(&self) -> Root {
        self.root
    }

    /// Replaces chunks and sets their number. `changes` has to be in order
    /// without repeats, name every new place, and stay below `count`.
    pub fn update(&mut self, count: usize, changes: &[(usize, Root)]) {
        match self.form {
            Form::Binary(depth) => {
                if self.parts.is_empty() {
                    self.parts.push(Levels::default());
                }
                let levels = &mut self.parts[0];
                levels.update(0, count, changes);
                self.root = levels.root(depth);
            }
            Form::Progressive => self.update_spine(count, changes),
        }
        self.count = count;
    }

    fn update_spine(&mut self, count: usize, changes: &[(usize, Root)]) {
        let mut roots = Vec::new();
        let mut start = 0;
        let mut depth = 0;
        let mut part = 0;
        let mut rest = changes;
        while start < count && depth < 62 {
            let size = (1usize << depth).min(count - start);
            if self.parts.len() <= part {
                self.parts.push(Levels::default());
            }
            let mut end = 0;
            while end < rest.len() && rest[end].0 < start + size {
                end += 1;
            }
            let levels = &mut self.parts[part];
            levels.update(start, size, &rest[..end]);
            roots.push(levels.root(depth));
            rest = &rest[end..];
            start += size;
            part += 1;
            depth += 2;
        }
        self.parts.truncate(part);
        self.root = close_spine(&roots);
    }
}

/// The form of a binary tree with room for `limit` chunks.
pub fn binary(limit: u64) -> Form {
    Form::Binary(depth_for(limit))
}
