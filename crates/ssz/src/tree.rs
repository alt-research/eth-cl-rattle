// A hash tree that remembers its nodes, so that a change costs only the path
// from the changed chunk to the root. Copies of a tree share the nodes that are the same.

use crate::merkle::{Root, ZERO_ROOT, close_spine, depth_for, pad, zero_root};
use crate::pages::Pages;
use hashes::{sha256_level, sha256_pair, sha256_pairs};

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

    /// The levels over chunks, made anew. They are the same as those of `update` with
    /// every chunk changed, and quicker to make, since each level is hashed in one go.
    fn of_chunks(chunks: &[Root]) -> Levels {
        let levels = levels_above(chunks, depth_for(chunks.len() as u64));
        Levels {
            top: match levels.last() {
                Some(top) => top.node(0),
                None => chunks.first().copied().unwrap_or(ZERO_ROOT),
            },
            levels,
            size: chunks.len(),
        }
    }
}

/// The first `height` levels above some chunks, the parents of the chunks first. A level of
/// one node has a parent too, with a tree of zeros beside it.
fn levels_above(chunks: &[Root], height: usize) -> Vec<Pages<Root>> {
    let mut levels = Vec::with_capacity(height);
    if height == 0 {
        return levels;
    }
    let mut level = Vec::with_capacity(chunks.len() / 2 + 1);
    sha256_level(chunks, &ZERO_ROOT, &mut level);
    let mut done = 1;
    while done < height && done < 64 {
        let mut above = Vec::with_capacity(level.len() / 2 + 1);
        sha256_level(&level, &zero_root(done), &mut above);
        levels.push(Pages::new(level, PAGE_SHIFT));
        level = above;
        done += 1;
    }
    levels.push(Pages::new(level, PAGE_SHIFT));
    levels
}

/// Chunks of a list from a place on, which a part of its tree stands on: at most two to
/// the power of `height` of them, from a place that is a multiple of that.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub start: usize,
    pub count: usize,
    pub height: usize,
}

/// Spans of one height that cover `count` chunks: as few as there can be with no more than
/// `wanted` of them, all full but the last. None if one would be enough, since then there is
/// nothing to share out.
pub fn spans(count: usize, wanted: usize) -> Vec<Span> {
    let mut height = 1;
    let mut size: usize = 2;
    while height < 62 && size.saturating_mul(wanted) < count {
        height += 1;
        size = size.saturating_mul(2);
    }
    let mut spans = Vec::new();
    if count <= size {
        return spans;
    }
    let mut start = 0;
    while start < count {
        let end = start.saturating_add(size).min(count);
        if end <= start {
            break;
        }
        spans.push(Span {
            start,
            count: end - start,
            height,
        });
        start = end;
    }
    spans
}

/// The lowest levels of a binary tree above the chunks of a span, which can be worked out
/// apart from the rest, as on another thread. `Tree::of_parts` puts them together.
pub struct Part {
    start: usize,
    /// How many chunks it was made of.
    count: usize,
    height: usize,
    /// The parents of the chunks, theirs, and so on, `height` levels of them.
    levels: Vec<Pages<Root>>,
}

impl Part {
    /// The part above a span's chunks, which are given.
    pub fn of(span: &Span, chunks: &[Root]) -> Part {
        Part {
            start: span.start,
            count: chunks.len(),
            height: span.height,
            levels: levels_above(chunks, span.height),
        }
    }

    /// Whether each level is as long as it has to be over the chunks.
    fn is_whole(&self) -> bool {
        let mut width = self.count;
        for level in &self.levels {
            width = width.div_ceil(2);
            if level.len() != width {
                return false;
            }
        }
        self.levels.len() == self.height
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

    /// A binary tree of the given depth, made anew over its chunks. It is the same as a new
    /// tree after `update` with all of them.
    pub fn binary_of(depth: usize, chunks: &[Root]) -> Tree {
        let levels = Levels::of_chunks(chunks);
        Tree {
            form: Form::Binary(depth),
            root: levels.root(depth),
            parts: vec![levels],
            count: chunks.len(),
        }
    }

    /// The binary tree of `count` chunks from parts of it, which have to follow each other
    /// from the first chunk on, each of one height and full but the last. Then it is the
    /// same as `binary_of` with the chunks that the parts were made of. `None` if they don't
    /// fit, or if there is only one.
    pub fn of_parts(form: Form, count: usize, parts: Vec<Part>) -> Option<Tree> {
        let Form::Binary(depth) = form else {
            return None;
        };
        let height = parts.first()?.height;
        if parts.len() < 2 || height == 0 || height >= 62 {
            return None;
        }
        let size = 1usize.wrapping_shl(height as u32);
        // Each part has to start where the last one ended, at a multiple of `size`.
        let mut next = 0usize;
        let mut end = 0usize;
        for part in &parts {
            if part.start != next || part.start != end || part.height != height {
                return None;
            }
            if part.count == 0 || part.count > size || !part.is_whole() {
                return None;
            }
            end = part.start.saturating_add(part.count);
            next = next.saturating_add(size);
        }
        if end != count {
            return None;
        }
        let mut levels = Vec::new();
        for place in 0..height {
            let mut pieces = Vec::with_capacity(parts.len());
            for part in &parts {
                if let Some(level) = part.levels.get(place) {
                    pieces.push(level.clone());
                }
            }
            levels.push(Pages::joined(&pieces, PAGE_SHIFT));
        }
        // The few levels above the parts.
        let mut below = match levels.last() {
            Some(level) => level.to_vec(),
            None => Vec::new(),
        };
        let mut done = height;
        while below.len() > 1 && done < 64 {
            let mut above = Vec::with_capacity(below.len() / 2 + 1);
            sha256_level(&below, &zero_root(done), &mut above);
            levels.push(Pages::new(above.clone(), PAGE_SHIFT));
            below = above;
            done += 1;
        }
        let top = below.first().copied().unwrap_or(ZERO_ROOT);
        let levels = Levels {
            levels,
            size: count,
            top,
        };
        Some(Tree {
            form,
            root: levels.root(depth),
            parts: vec![levels],
            count,
        })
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
