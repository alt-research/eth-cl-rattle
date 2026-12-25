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

/// The spans of a tree of `count` chunks, which `Tree::of_parts` takes the parts of.
pub fn spans_for(form: Form, count: usize, wanted: usize) -> Vec<Span> {
    match form {
        Form::Binary(_) => spans(count, wanted),
        Form::Progressive => progressive_spans(count, wanted),
    }
}

/// Chunks of a list from a place on, which a part of its tree stands on: at most two to
/// the power of `height` of them. In a binary tree they start at a multiple of that, and in
/// a progressive one at such a distance from the start of their subtree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub start: usize,
    pub count: usize,
    pub height: usize,
}

/// The height and size of pieces for `count` chunks: the fewest chunks, a power of two,
/// such that no more than `wanted` pieces cover them.
fn piece_size(count: usize, wanted: usize) -> (usize, usize) {
    let mut height = 1;
    let mut size: usize = 2;
    while height < 62 && size.saturating_mul(wanted) < count {
        height += 1;
        size = size.saturating_mul(2);
    }
    (height, size)
}

/// Spans of one height from `start` to `end`, all full but the last.
fn cut(start: usize, end: usize, height: usize, size: usize, spans: &mut Vec<Span>) {
    let mut place = start;
    while place < end {
        let next = place.saturating_add(size).min(end);
        if next <= place {
            break;
        }
        spans.push(Span {
            start: place,
            count: next - place,
            height,
        });
        place = next;
    }
}

/// Spans of one height that cover `count` chunks of a binary tree: as few as there can be
/// with no more than `wanted` of them, all full but the last.
fn spans(count: usize, wanted: usize) -> Vec<Span> {
    let (height, size) = piece_size(count, wanted);
    let mut spans = Vec::new();
    if count > size {
        cut(0, count, height, size, &mut spans);
    } else if count > 0 {
        spans.push(Span {
            start: 0,
            count,
            height: depth_for(count as u64),
        });
    }
    spans
}

/// Spans that cover `count` chunks of a progressive tree. A subtree that is no larger than
/// the pieces for `wanted` of them is one span, and the others are cut into such pieces.
fn progressive_spans(count: usize, wanted: usize) -> Vec<Span> {
    let (height, size) = piece_size(count, wanted);
    let mut spans = Vec::new();
    for subtree in subtrees(count) {
        if subtree.size <= size {
            spans.push(Span {
                start: subtree.start,
                count: subtree.size,
                height: depth_for(subtree.size as u64),
            });
        } else {
            let end = subtree.start.saturating_add(subtree.size);
            cut(subtree.start, end, height, size, &mut spans);
        }
    }
    spans
}

/// One of the binary trees of a progressive tree.
#[derive(Clone, Copy)]
struct Subtree {
    /// Its first chunk.
    start: usize,
    /// How many chunks it has.
    size: usize,
    depth: usize,
}

/// The binary trees of a progressive tree over `count` chunks, the smallest first. That of
/// depth `2 k` holds up to `4^k` chunks.
fn subtrees(count: usize) -> Vec<Subtree> {
    let mut subtrees = Vec::new();
    let mut start = 0;
    let mut depth = 0;
    while start < count && depth < 62 {
        let size = (1usize << depth).min(count - start);
        subtrees.push(Subtree { start, size, depth });
        start += size;
        depth += 2;
    }
    subtrees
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
    /// The first node of the last level, or the first chunk if there are no levels.
    top: Root,
}

impl Part {
    /// The part above a span's chunks, which are given.
    pub fn of(span: &Span, chunks: &[Root]) -> Part {
        let levels = levels_above(chunks, span.height);
        Part {
            start: span.start,
            count: chunks.len(),
            height: span.height,
            top: match levels.last() {
                Some(level) => level.node(0),
                None => chunks.first().copied().unwrap_or(ZERO_ROOT),
            },
            levels,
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

/// The levels of a binary tree over the `size` chunks from `base` on, from parts that follow
/// each other from there, each of one height and full but the last. Then they are those of
/// `Levels::of_chunks` with the same chunks. `None` if they don't fit.
fn join_parts(parts: Vec<Part>, base: usize, size: usize) -> Option<Levels> {
    let first = parts.first()?;
    let (height, top) = (first.height, first.top);
    if height >= 62 {
        return None;
    }
    let width = 1usize << height;
    let mut next = base;
    let mut seen = 0usize;
    for part in &parts {
        seen = seen.saturating_add(1);
        let is_full = part.count == width;
        if part.start != next || part.height != height || part.count == 0 {
            return None;
        }
        if part.count > width || !(is_full || seen == parts.len()) || !part.is_whole() {
            return None;
        }
        next = next.saturating_add(part.count);
    }
    if next != base.saturating_add(size) {
        return None;
    }
    // The pieces of each level.
    let mut rows = Vec::new();
    rows.resize(height, Vec::new());
    for part in parts {
        let mut place = 0usize;
        for level in part.levels {
            if let Some(row) = rows.get_mut(place) {
                row.push(level);
            }
            place = place.saturating_add(1);
        }
    }
    let mut levels = Vec::new();
    for row in rows {
        levels.push(Pages::joined(row, PAGE_SHIFT));
    }
    // The few levels above the parts.
    let mut below = match levels.last() {
        Some(level) if seen > 1 => level.to_vec(),
        _ => Vec::new(),
    };
    let mut done = height;
    while below.len() > 1 && done < 64 {
        let mut above = Vec::with_capacity(below.len() / 2 + 1);
        sha256_level(&below, &zero_root(done), &mut above);
        levels.push(Pages::new(above.clone(), PAGE_SHIFT));
        below = above;
        done += 1;
    }
    if levels.len() != depth_for(size as u64) {
        return None;
    }
    Some(Levels {
        top: match levels.last() {
            Some(level) => level.node(0),
            None => top,
        },
        levels,
        size,
    })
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

    /// A tree made anew over its chunks. It is the same as a new tree after `update` with
    /// all of them.
    pub fn of_chunks(form: Form, chunks: &[Root]) -> Tree {
        match form {
            Form::Binary(depth) => {
                let levels = Levels::of_chunks(chunks);
                Tree {
                    form,
                    root: levels.root(depth),
                    parts: vec![levels],
                    count: chunks.len(),
                }
            }
            Form::Progressive => {
                let mut parts = Vec::new();
                let mut roots = Vec::new();
                for subtree in subtrees(chunks.len()) {
                    let end = subtree.start.saturating_add(subtree.size);
                    let levels = Levels::of_chunks(chunks.get(subtree.start..end).unwrap_or(&[]));
                    roots.push(levels.root(subtree.depth));
                    parts.push(levels);
                }
                Tree {
                    form,
                    root: close_spine(&roots),
                    parts,
                    count: chunks.len(),
                }
            }
        }
    }

    /// The tree of `count` chunks from parts of it, in order, which `spans_for` gave for the
    /// form. Then it is the same as `of_chunks` with the chunks that the parts were made of.
    /// `None` if they don't fit, or if there are none.
    pub fn of_parts(form: Form, count: usize, parts: Vec<Part>) -> Option<Tree> {
        match form {
            Form::Binary(depth) => {
                let levels = join_parts(parts, 0, count)?;
                Some(Tree {
                    form,
                    root: levels.root(depth),
                    parts: vec![levels],
                    count,
                })
            }
            Form::Progressive => {
                let subtrees = subtrees(count);
                // Those of each subtree, which has one that starts where it does.
                let mut groups: Vec<Vec<Part>> = Vec::with_capacity(subtrees.len());
                for part in parts {
                    match subtrees.get(groups.len()) {
                        Some(next) if next.start == part.start => groups.push(vec![part]),
                        _ => groups.last_mut()?.push(part),
                    }
                }
                if groups.is_empty() || groups.len() != subtrees.len() {
                    return None;
                }
                let mut joined = Vec::new();
                let mut roots = Vec::new();
                for group in groups {
                    let subtree = subtrees.get(joined.len())?;
                    let levels = join_parts(group, subtree.start, subtree.size)?;
                    roots.push(levels.root(subtree.depth));
                    joined.push(levels);
                }
                Some(Tree {
                    form,
                    root: close_spine(&roots),
                    parts: joined,
                    count,
                })
            }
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
