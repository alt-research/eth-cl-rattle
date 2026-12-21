// A hash tree that remembers its nodes, so that a change costs only the path
// from the changed chunk to the root. Copies of a tree share the nodes that are the same.

use crate::merkle::{Root, ZERO_ROOT, close_spine, depth_for, pad, zero_root};
use crate::pages::Pages;
use hashes::{sha256_pair, sha256_pairs};

/// What a tree looks like above its chunks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Form {
    /// A binary tree of the given depth.
    Binary(usize),
    /// EIP-7916's tree, which grows with its content.
    Progressive,
}

/// One level of nodes that a tree is built on. For its chunks, that is whoever has the
/// list: the tree keeps only what is above them.
pub trait Nodes {
    /// The node at a place. Zeros if there is none.
    fn node(&self, place: usize) -> Root;
}

impl Nodes for Pages<Root> {
    fn node(&self, place: usize) -> Root {
        *self.get(place).unwrap_or(&ZERO_ROOT)
    }
}

impl Nodes for Vec<Root> {
    fn node(&self, place: usize) -> Root {
        *self.get(place).unwrap_or(&ZERO_ROOT)
    }
}

/// The chunks from `start` on.
struct From<'a, C> {
    chunks: &'a C,
    start: usize,
}

impl<C: Nodes> Nodes for From<'_, C> {
    fn node(&self, place: usize) -> Root {
        self.chunks.node(self.start.saturating_add(place))
    }
}

/// Copies share nodes in groups of two to the power of this. With fewer, there are more
/// groups to count. With more, a change copies more.
const PAGE_SHIFT: u32 = 4;

/// One binary tree. `levels[0]` holds the parents of the chunks, and the last level one
/// node. There are none for a single chunk.
#[derive(Clone, Default)]
struct Levels {
    levels: Vec<Pages<Root>>,
    /// How many chunks there are.
    size: usize,
    /// The node that is above all chunks, at the height of the last level.
    top: Root,
}

impl Levels {
    /// Sets the number of chunks to `size` and works out the nodes above those that
    /// changed. Their places are in order.
    fn update(&mut self, size: usize, mut changed: Vec<usize>, chunks: &impl Nodes) {
        let before = self.size;
        if changed.is_empty() && before == size {
            return;
        }
        // After a cut, the new last chunk has lost what was to its right.
        if size < before && size > 0 && changed.last() != Some(&(size - 1)) {
            changed.push(size - 1);
        }
        self.size = size;
        let mut width = size;
        let mut height = 0;
        while height < 64 && width > 1 {
            let above = width.div_ceil(2);
            if self.levels.len() <= height {
                self.levels.push(Pages::new(Vec::new(), PAGE_SHIFT));
            }
            let (below, rest) = self.levels.split_at_mut(height);
            if let Some(level) = rest.first_mut() {
                level.resize(above, ZERO_ROOT);
                match below.last() {
                    Some(below) => join_changed(below, width, level, height, &mut changed),
                    None => join_changed(chunks, width, level, height, &mut changed),
                }
            }
            width = above;
            height += 1;
        }
        self.levels.truncate(height);
        self.top = match self.levels.last() {
            Some(top) => top.node(0),
            None => chunks.node(0),
        };
    }

    fn root(&self, depth: usize) -> Root {
        if self.size == 0 {
            return zero_root(depth);
        }
        pad(self.top, self.levels.len(), depth)
    }
}

/// Hashes the parents of changed nodes, and lists those in their place. There are `width`
/// nodes below.
fn join_changed(
    below: &impl Nodes,
    width: usize,
    above: &mut Pages<Root>,
    height: usize,
    changed: &mut Vec<usize>,
) {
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
            let (left, right) = children(below, width, parents[pair], &spare);
            nodes[2 * pair] = left;
            nodes[2 * pair + 1] = right;
            pair += 1;
        }
        above.put(parents, &sha256_pairs(&nodes));
        rest = after;
    }
    for parent in rest {
        let (left, right) = children(below, width, *parent, &spare);
        above.put(&[*parent], &[sha256_pair(&left, &right)]);
    }
}

/// The two nodes below a parent. `spare` stands in for one that isn't there.
fn children(below: &impl Nodes, width: usize, parent: usize, spare: &Root) -> (Root, Root) {
    let left = parent.saturating_mul(2);
    let right = left.saturating_add(1);
    (
        if left < width {
            below.node(left)
        } else {
            *spare
        },
        if right < width {
            below.node(right)
        } else {
            *spare
        },
    )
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

    /// Sets the number of chunks. `changes` has the places of those that aren't what they
    /// were at the last time. It has to be in order without repeats, name every new place,
    /// and stay below `count`.
    pub fn update(&mut self, count: usize, changes: &[usize], chunks: &impl Nodes) {
        match self.form {
            Form::Binary(depth) => {
                if self.parts.is_empty() {
                    self.parts.push(Levels::default());
                }
                let levels = &mut self.parts[0];
                levels.update(count, changes.to_vec(), chunks);
                self.root = levels.root(depth);
            }
            Form::Progressive => self.update_spine(count, changes, chunks),
        }
        self.count = count;
    }

    fn update_spine(&mut self, count: usize, changes: &[usize], chunks: &impl Nodes) {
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
            let mut changed = Vec::new();
            while end < rest.len() && rest[end] < start + size {
                changed.push(rest[end].saturating_sub(start));
                end += 1;
            }
            let levels = &mut self.parts[part];
            levels.update(size, changed, &From { chunks, start });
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
