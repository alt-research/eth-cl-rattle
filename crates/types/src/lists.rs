// Lists, vectors and bit fields, whose length or limit depends on the network
// and on the fork.

use crate::codec::{Level, Ssz, add_part, encode};
use crate::compare::{Difference, compare_bytes, compare_items, compare_lengths};
use crate::spec::Spec;
use hashes::{sha256_level, sha256_pair};
use ssz::Fault;
use ssz::merkle::{
    Root, ZERO_ROOT, chunks_of, depth_for, merkleize, merkleize_progressive, mix_in_length,
    number_chunk, roots_side_by_side,
};
use ssz::pages::Pages;
use ssz::parts::{patch_offset, reserve_offset, write_bit_list};
use ssz::tree::{Form, Nodes, Part, Span, Tree, binary, spans_for};
use ssz_read::{
    OFFSET, Offsets, check_bit_vector, list_count, list_offsets, read_bit_list, vector_offsets,
};
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

/// What kind of sequence something is, and how long it is or can be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    Vector(u64),
    List(u64),
    /// EIP-7916's lists, whose tree doesn't depend on the limit.
    Progressive(Option<u64>),
}

impl Shape {
    /// The most elements there can be.
    pub fn limit(&self) -> Option<u64> {
        match self {
            Shape::Vector(n) | Shape::List(n) => Some(*n),
            Shape::Progressive(limit) => *limit,
        }
    }
}

/// Gives the shape of one sequence.
pub trait Capacity {
    fn shape(s: &Spec) -> Shape;
}

/// Declares the shapes of sequences.
#[macro_export]
macro_rules! shapes {
    ($($(#[$about:meta])* $name:ident($s:ident) = $shape:expr;)*) => {
        $(
            $(#[$about])*
            #[derive(Clone, Copy, PartialEq)]
            pub struct $name;

            impl $crate::lists::Capacity for $name {
                fn shape($s: &$crate::spec::Spec) -> $crate::lists::Shape {
                    $shape
                }
            }
        )*
    };
}

/// A list or a vector.
pub struct Seq<T, C> {
    items: Vec<T>,
    shape: PhantomData<C>,
}

impl<T, C> Seq<T, C> {
    pub fn new(items: Vec<T>) -> Seq<T, C> {
        Seq {
            items,
            shape: PhantomData,
        }
    }

    pub fn push(&mut self, item: T) {
        self.items.push(item);
    }

    pub fn into_vec(self) -> Vec<T> {
        self.items
    }
}

impl<T: Clone, C> Clone for Seq<T, C> {
    fn clone(&self) -> Seq<T, C> {
        Seq::new(self.items.clone())
    }
}

impl<T: PartialEq, C> PartialEq for Seq<T, C> {
    fn eq(&self, other: &Seq<T, C>) -> bool {
        self.items == other.items
    }
}

impl<T, C> Deref for Seq<T, C> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

impl<T, C> DerefMut for Seq<T, C> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}

/// The elements of a list that comes in parts.
fn each<'a, T>(parts: &[&'a [T]]) -> Vec<&'a T> {
    let mut each = Vec::new();
    for part in parts {
        for item in part.iter() {
            each.push(item);
        }
    }
    each
}

fn zero_items<T: Ssz, C: Capacity>(s: &Spec) -> Vec<T> {
    let mut items = Vec::new();
    if let Shape::Vector(length) = C::shape(s) {
        let mut i = 0;
        while i < length {
            items.push(T::zero(s));
            i += 1;
        }
    }
    items
}

fn items_size<T: Ssz, C: Capacity>(s: &Spec) -> Option<usize> {
    let Shape::Vector(length) = C::shape(s) else {
        return None;
    };
    Some(T::fixed_size(s)?.saturating_mul(length as usize))
}

/// The most bytes that a list or a vector can have, if there is a limit.
fn most_of_items<T: Ssz, C: Capacity>(s: &Spec) -> Option<usize> {
    let count = C::shape(s).limit()? as usize;
    let each = match T::fixed_size(s) {
        Some(size) => size,
        None => T::most_bytes(s)?.saturating_add(OFFSET),
    };
    Some(count.saturating_mul(each))
}

/// Writes a list that comes in parts.
fn write_items<T: Ssz>(s: &Spec, parts: &[&[T]], out: &mut Vec<u8>) {
    if T::fixed_size(s).is_some() {
        for part in parts {
            T::write_all(part, s, out);
        }
        return;
    }
    let start = out.len();
    for part in parts {
        for _ in part.iter() {
            reserve_offset(out);
        }
    }
    let mut hole = start;
    for part in parts {
        for item in part.iter() {
            let offset = out.len().saturating_sub(start);
            patch_offset(out, hole, offset);
            hole = hole.saturating_add(OFFSET);
            item.write(s, out);
        }
    }
}

fn read_items<T: Ssz, C: Capacity>(s: &Spec, bytes: &[u8]) -> Result<Vec<T>, Fault> {
    let shape = C::shape(s);
    let size = T::fixed_size(s);
    if let Shape::Vector(length) = shape {
        let length = length as usize;
        return match size {
            Some(size) => {
                if size.checked_mul(length) != Some(bytes.len()) {
                    return Err(Fault::Scope);
                }
                read_fixed(s, bytes, size, length)
            }
            None => read_bodies(s, &vector_offsets(bytes, length)?),
        };
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    match size {
        Some(size) => {
            let count = list_count(bytes, size, shape.limit())?;
            read_fixed(s, bytes, size, count)
        }
        None => read_bodies(s, &list_offsets(bytes, shape.limit())?),
    }
}

fn read_fixed<T: Ssz>(s: &Spec, bytes: &[u8], size: usize, count: usize) -> Result<Vec<T>, Fault> {
    let mut items = Vec::with_capacity(count);
    let mut rest = bytes;
    let mut i = 0;
    while i < count {
        let Some((item, after)) = rest.split_at_checked(size) else {
            return Err(Fault::ScopeTooSmall);
        };
        items.push(T::read(s, item)?);
        rest = after;
        i += 1;
    }
    Ok(items)
}

/// As `read_fixed`, but page by page, so that a long list isn't in memory twice.
fn read_pages<T: Ssz + Clone>(
    s: &Spec,
    bytes: &[u8],
    size: usize,
    count: usize,
) -> Result<Pages<T>, Fault> {
    let shift = page_shift::<T>();
    let full = 1usize.wrapping_shl(shift);
    let mut items = Pages::new(Vec::new(), shift);
    let mut rest = bytes;
    let mut left = count;
    while left > full {
        let Some((page, after)) = rest.split_at_checked(size.saturating_mul(full)) else {
            return Err(Fault::ScopeTooSmall);
        };
        items.add_page(read_fixed(s, page, size, full)?);
        rest = after;
        left = left.saturating_sub(full.max(1));
    }
    items.add_page(read_fixed(s, rest, size, left)?);
    Ok(items)
}

fn read_bodies<T: Ssz>(s: &Spec, offsets: &Offsets) -> Result<Vec<T>, Fault> {
    let count = offsets.count();
    let mut items = Vec::with_capacity(count);
    let mut i = 0;
    while i < count {
        items.push(T::read(s, offsets.body(i)?)?);
        i += 1;
    }
    Ok(items)
}

/// How many elements share a chunk, at least one. Elements with a tree of their own
/// don't share any.
fn per_chunk<T: Ssz>() -> usize {
    let size = T::PACKED;
    if size == 0 || size > 32 { 1 } else { 32 / size }
}

/// Adds the roots of all items, in order.
fn roots_of<T: Ssz>(s: &Spec, items: &[T], roots: &mut Vec<Root>) {
    let mut rest = items;
    // So few at a time that their chunks stay in the processor's cache.
    while let Some((block, after)) = rest.split_first_chunk::<256>() {
        block_roots(s, block, roots);
        rest = after;
    }
    block_roots(s, rest, roots);
}

/// Adds the roots of a few items. If each is the top of a tree of the same depth, such
/// as containers of one type, then the trees are hashed side by side.
fn block_roots<T: Ssz>(s: &Spec, items: &[T], roots: &mut Vec<Root>) {
    if let Some(tops) = tops_of_trees(s, items) {
        roots.extend_from_slice(&tops);
        return;
    }
    if add_roots_of_vectors(s, items, roots) {
        return;
    }
    for item in items {
        roots.push(item.root(s));
    }
}

/// How many vectors are hashed side by side: as many as SHA-256 has lanes.
const VECTORS: usize = 8;

/// Adds the roots of vectors of numbers, such as signatures, whose trees all have the same
/// shape. For others, nothing is added and the answer is false.
fn add_roots_of_vectors<T: Ssz>(s: &Spec, items: &[T], roots: &mut Vec<Root>) -> bool {
    let before = roots.len();
    for some in items.chunks(VECTORS) {
        let Some(tops) = tops_of_vectors(s, some) else {
            roots.truncate(before);
            return false;
        };
        roots.extend_from_slice(&tops);
    }
    true
}

/// The roots of a few vectors of numbers with the same shape, and `None` for others.
fn tops_of_vectors<T: Ssz>(s: &Spec, items: &[T]) -> Option<Vec<Root>> {
    let mut chunks = Vec::new();
    let mut shape = None;
    let mut before = 0usize;
    for item in items {
        let depth = item.vector_into(s, &mut chunks)?;
        let found = (chunks.len().checked_sub(before)?, depth);
        if shape.is_some_and(|shape| shape != found) {
            return None;
        }
        shape = Some(found);
        before = chunks.len();
    }
    let (width, depth) = shape?;
    let tops = roots_side_by_side(chunks, width, depth);
    if tops.len() == items.len() {
        Some(tops)
    } else {
        None
    }
}

/// The roots of items whose trees all have the same depth, and `None` for others.
fn tops_of_trees<T: Ssz>(s: &Spec, items: &[T]) -> Option<Vec<Root>> {
    let mut level = Level::default();
    let mut depth = None;
    let mut width = 0usize;
    for item in items {
        let found = item.tree_into(s, &mut level)?;
        width = width.checked_add(1usize.checked_shl(found as u32)?)?;
        if depth.is_some_and(|depth| depth != found) || level.size() != width {
            return None;
        }
        depth = Some(found);
    }
    let depth = depth?;
    let mut level = level.into_chunks();
    let mut height = 0;
    while height < depth {
        let mut above = Vec::with_capacity(level.len() / 2);
        sha256_level(&level, &ZERO_ROOT, &mut above);
        level = above;
        height += 1;
    }
    if level.len() == items.len() {
        Some(level)
    } else {
        None
    }
}

/// How many chunks a number of elements takes up.
fn chunk_count<T: Ssz>(elements: u64) -> u64 {
    elements.div_ceil(per_chunk::<T>().max(1) as u64)
}

/// The chunk of the elements that share one, with zeros where there are none.
fn chunk<T: Ssz>(s: &Spec, items: &[T]) -> Root {
    let mut chunk = ZERO_ROOT;
    if T::PACKED == 0 {
        return match items.first() {
            Some(item) => item.root(s),
            None => chunk,
        };
    }
    let mut at = 0usize;
    for item in items {
        item.place(&mut chunk, at);
        at = at.saturating_add(T::PACKED);
    }
    chunk
}

/// Adds the chunks of some elements, the first of which starts one.
fn add_chunks<T: Ssz>(s: &Spec, items: &[T], chunks: &mut Vec<Root>) {
    if T::PACKED == 0 {
        roots_of(s, items, chunks);
        return;
    }
    let per = per_chunk::<T>().max(1);
    let mut rest = items;
    while let Some((some, after)) = rest.split_at_checked(per) {
        chunks.push(chunk(s, some));
        rest = after;
    }
    if !rest.is_empty() {
        chunks.push(chunk(s, rest));
    }
}

/// The root of a list that comes in parts, each of which starts a chunk.
fn items_root<T: Ssz>(s: &Spec, parts: &[&[T]], length: u64, shape: Shape) -> Root {
    let mut chunks = Vec::with_capacity(chunk_count::<T>(length) as usize);
    for part in parts {
        add_chunks(s, part, &mut chunks);
    }
    match shape {
        Shape::Vector(n) => merkleize(&chunks, chunk_count::<T>(n)),
        Shape::List(n) => mix_in_length(&merkleize(&chunks, chunk_count::<T>(n)), length),
        Shape::Progressive(_) => mix_in_length(&merkleize_progressive(&chunks), length),
    }
}

impl<T: Ssz, C: Capacity> Ssz for Seq<T, C> {
    fn zero(s: &Spec) -> Seq<T, C> {
        Seq::new(zero_items::<T, C>(s))
    }

    fn fixed_size(s: &Spec) -> Option<usize> {
        items_size::<T, C>(s)
    }

    fn most_bytes(s: &Spec) -> Option<usize> {
        most_of_items::<T, C>(s)
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        write_items(s, &[&self.items[..]], out);
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Seq<T, C>, Fault> {
        Ok(Seq::new(read_items::<T, C>(s, bytes)?))
    }

    fn root(&self, s: &Spec) -> Root {
        let length = self.items.len() as u64;
        items_root(s, &[&self.items[..]], length, C::shape(s))
    }

    fn vector_into(&self, s: &Spec, chunks: &mut Vec<Root>) -> Option<usize> {
        let Shape::Vector(n) = C::shape(s) else {
            return None;
        };
        let length = self.items.len() as u64;
        if T::PACKED == 0 || length == 0 || length > n {
            return None;
        }
        add_chunks(s, &self.items, chunks);
        Some(depth_for(chunk_count::<T>(n)))
    }

    fn compare(&self, other: &Self, s: &Spec, place: &str, found: &mut Vec<Difference>) {
        let (left, right) = (each(&[&self.items[..]]), each(&[&other.items[..]]));
        compare_items(&left, &right, s, place, found);
    }
}

/// How many elements are on a page, as a power of two. That is about a kilobyte, or more
/// for large elements, and always whole chunks.
fn page_shift<T: Ssz>() -> u32 {
    match T::PACKED {
        0 => 5,
        8 => 7,
        _ => 10,
    }
}

/// The height of the lowest nodes of the hash tree that a list keeps. All those above 32 chunks
/// would take as much memory as a page of numbers does, and a block changes most pages of what
/// validators took part in. So of these, only one is kept for each kilobyte. An element that has a
/// tree of its own takes longer to hash again, so all nodes above such elements are kept.
fn lowest<T: Ssz>() -> usize {
    if T::PACKED == 0 { 1 } else { 5 }
}

/// With fewer changes, a tree is always brought up to date, and never made anew.
const MANY_CHANGES: usize = 1024;

/// A long list or vector that remembers its hash tree. Copies share all pages of both that
/// are the same, so the states after two blocks take little more memory than one.
pub struct Tracked<T, C> {
    items: Pages<T>,
    tree: Tree,
    /// Chunks that have changed since the tree was brought up to date.
    stale: Vec<usize>,
    is_all_stale: bool,
    shape: PhantomData<C>,
}

/// The chunks of a list, for its tree.
struct Chunks<'a, T> {
    s: &'a Spec,
    items: &'a Pages<T>,
}

impl<T: Ssz> Nodes for Chunks<'_, T> {
    fn node(&self, place: usize) -> Root {
        let per = per_chunk::<T>();
        chunk(self.s, self.items.run(place.saturating_mul(per), per))
    }
}

impl<T, C> Tracked<T, C> {
    fn of(items: Pages<T>) -> Tracked<T, C> {
        Tracked {
            items,
            // `refresh` makes the right one.
            tree: Tree::new(Form::Binary(0), 1),
            stale: Vec::new(),
            is_all_stale: true,
            shape: PhantomData,
        }
    }

    /// A copy without the hash tree, for someone who only reads the items. The tree of `self`
    /// then stays its own, so that bringing it up to date copies no more of it.
    pub fn only_items(&self) -> Tracked<T, C> {
        Tracked::of(self.items.clone())
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn get(&self, i: usize) -> Option<&T> {
        self.items.get(i)
    }

    /// The elements in pages, one after the other. To go through all of them, this is
    /// faster than `get`.
    pub fn pages(&self) -> &[Arc<Vec<T>>] {
        self.items.pages()
    }

    fn parts(&self) -> Vec<&[T]> {
        let mut parts: Vec<&[T]> = Vec::with_capacity(self.pages().len());
        for page in self.pages() {
            parts.push(page);
        }
        parts
    }
}

impl<T: Ssz + Clone + PartialEq, C: Capacity> Tracked<T, C> {
    pub fn new(items: Vec<T>) -> Tracked<T, C> {
        Tracked::of(Pages::new(items, page_shift::<T>()))
    }

    /// The same element again and again, which takes hardly any memory.
    pub fn repeat(item: T, count: usize) -> Tracked<T, C> {
        Tracked::of(Pages::repeat(item, count, page_shift::<T>()))
    }

    pub fn to_vec(&self) -> Vec<T> {
        self.items.to_vec()
    }

    fn touch(&mut self, i: usize) {
        self.touch_chunk(i / per_chunk::<T>().max(1));
    }

    fn touch_chunk(&mut self, chunk: usize) {
        if !self.is_all_stale {
            let count = self.stale.len();
            if count == 0 || self.stale[count - 1] != chunk {
                self.stale.push(chunk);
            }
            if count > self.items.len() {
                self.is_all_stale = true;
                self.stale.clear();
            }
        }
    }

    /// Gives an element for changes.
    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.touch(i);
        self.items.get_mut(i)
    }

    /// Replaces the elements at some places. If they are in order, that is quicker than one by
    /// one, since each page is only asked once whether it is shared.
    pub fn put(&mut self, places: &[usize], items: &[T]) {
        for place in places {
            self.touch(*place);
        }
        self.items.put(places, items);
    }

    pub fn push(&mut self, item: T) {
        self.touch(self.items.len());
        self.items.push(item);
    }

    /// Takes out the last element.
    pub fn pop(&mut self) -> Option<T> {
        let last = self.items.pop();
        // The chunk that it was in may have to change.
        if let Some(end) = self.items.len().checked_sub(1) {
            self.touch(end);
        }
        last
    }

    /// Replaces all elements. Pages that stay the same are still shared.
    pub fn replace(&mut self, items: Vec<T>) {
        let mut items = Pages::new(items, page_shift::<T>());
        let same = items.share(&self.items);
        std::mem::swap(&mut self.items, &mut items);
        if self.is_all_stale {
            return;
        }
        let old = items;
        let per = per_chunk::<T>();
        let mut place = 0usize;
        for is_same in same {
            let first = place;
            place = place.saturating_add(1usize.wrapping_shl(page_shift::<T>()) / per.max(1));
            if is_same {
                continue;
            }
            for chunk in first..place {
                let i = chunk.saturating_mul(per);
                if self.items.run(i, per) != old.run(i, per) {
                    self.touch_chunk(chunk);
                }
            }
            // After an epoch most balances change. Once the whole tree will be rebuilt,
            // there is no need to compare the remaining pages chunk by chunk.
            if self.has_many_changes() {
                self.is_all_stale = true;
                self.stale.clear();
                return;
            }
        }
    }

    fn form(s: &Spec) -> Form {
        match C::shape(s) {
            Shape::Vector(n) | Shape::List(n) => binary(chunk_count::<T>(n)),
            Shape::Progressive(_) => Form::Progressive,
        }
    }

    fn is_fresh(&self, s: &Spec) -> bool {
        !self.is_all_stale
            && self.stale.is_empty()
            // A cut at the end of a chunk leaves the others as they were.
            && self.tree.count() == self.count_chunks()
            && self.tree.form() == Self::form(s)
    }

    /// How many chunks the elements take up.
    fn count_chunks(&self) -> usize {
        chunk_count::<T>(self.items.len() as u64) as usize
    }

    /// Whether `refresh` makes the tree anew.
    fn is_new_tree(&self, s: &Spec) -> bool {
        self.is_all_stale || self.has_many_changes() || self.tree.form() != Self::form(s)
    }

    /// Whether so many chunks changed that the paths to them are most of the tree. Then it takes
    /// no longer to hash all of it in one go, and that can be shared out in parts.
    fn has_many_changes(&self) -> bool {
        let count = self.stale.len();
        // If each change takes all nodes above 32 chunks, fewer are enough.
        let share = if T::PACKED == 0 { 4 } else { 16 };
        count >= MANY_CHANGES && count > self.count_chunks() / share
    }

    /// How many chunks `refresh` would hash to make the tree anew, and zero if it only has
    /// to bring the tree up to date.
    pub fn chunks_to_hash(&self, s: &Spec) -> usize {
        if self.is_new_tree(s) {
            self.count_chunks()
        } else {
            0
        }
    }

    /// About how many hashes a chunk takes to make the tree anew: one for the tree, and those
    /// of an element that has a tree of its own.
    pub fn hashes_per_chunk(&self, s: &Spec) -> usize {
        match T::fixed_size(s) {
            _ if T::PACKED != 0 => 1,
            Some(size) => (size.saturating_sub(32) / 16).saturating_add(1),
            None => 8,
        }
    }

    /// The chunks from `start` on, at most `count` of them.
    fn chunks_from(&self, s: &Spec, start: usize, count: usize) -> Vec<Root> {
        let end = start.saturating_add(count).min(self.count_chunks());
        let mut chunks = Vec::with_capacity(end.saturating_sub(start));
        if T::PACKED == 0 {
            // Each element is a chunk.
            let mut place = start;
            while place < end {
                let run = self.items.run(place, end - place);
                let next = place.saturating_add(run.len());
                if next <= place {
                    break;
                }
                roots_of(s, run, &mut chunks);
                place = next;
            }
            return chunks;
        }
        let per = per_chunk::<T>();
        for place in start..end {
            chunks.push(chunk(s, self.items.run(place.saturating_mul(per), per)));
        }
        chunks
    }

    /// The part of the tree above the chunks of a span, from those that `spans_to_hash` gives.
    /// This takes as long as hashing them, and leaves the list as it is.
    pub fn part(&self, s: &Spec, span: &Span) -> Part {
        Part::of(
            span,
            lowest::<T>(),
            &self.chunks_from(s, span.start, span.count),
        )
    }

    /// Up to about `wanted` spans of the chunks if the tree has to be made anew, and otherwise
    /// none. The part of each, as `part` gives it, can be worked out on another thread.
    /// `take_parts` makes the tree of them.
    pub fn spans_to_hash(&self, s: &Spec, wanted: usize) -> Vec<Span> {
        match self.chunks_to_hash(s) {
            0 => Vec::new(),
            count => spans_for(Self::form(s), lowest::<T>(), count, wanted),
        }
    }

    /// Makes the tree anew from the parts of all spans that `spans_to_hash` gave, in their
    /// order. If they don't fit the list, it stays as it was, and `refresh` makes the tree.
    pub fn take_parts(&mut self, s: &Spec, parts: Vec<Part>) {
        let count = self.count_chunks();
        if let Some(tree) = Tree::of_parts(Self::form(s), lowest::<T>(), count, parts) {
            self.tree = tree;
            self.stale.clear();
            self.is_all_stale = false;
        }
    }

    /// The places of the chunks that have to be hashed again, in order.
    fn changes(&mut self, count: usize) -> Vec<usize> {
        let mut changes = Vec::new();
        if self.is_all_stale {
            for place in 0..count {
                changes.push(place);
            }
            return changes;
        }
        self.stale.sort();
        for place in &self.stale {
            if *place < count && changes.last() != Some(place) {
                changes.push(*place);
            }
        }
        changes
    }
}

impl<T, C> Clone for Tracked<T, C> {
    fn clone(&self) -> Tracked<T, C> {
        Tracked {
            items: self.items.clone(),
            tree: self.tree.clone(),
            stale: self.stale.clone(),
            is_all_stale: self.is_all_stale,
            shape: PhantomData,
        }
    }
}

impl<T: PartialEq, C> PartialEq for Tracked<T, C> {
    fn eq(&self, other: &Tracked<T, C>) -> bool {
        self.items == other.items
    }
}

impl<T: Ssz + Clone + PartialEq, C: Capacity> Ssz for Tracked<T, C> {
    fn zero(s: &Spec) -> Tracked<T, C> {
        match C::shape(s) {
            Shape::Vector(length) => Tracked::repeat(T::zero(s), length as usize),
            _ => Tracked::new(Vec::new()),
        }
    }

    fn fixed_size(s: &Spec) -> Option<usize> {
        items_size::<T, C>(s)
    }

    fn most_bytes(s: &Spec) -> Option<usize> {
        most_of_items::<T, C>(s)
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        write_items(s, &self.parts(), out);
    }

    fn length(&self, s: &Spec) -> usize {
        match T::fixed_size(s) {
            Some(size) => self.len().saturating_mul(size),
            None => {
                let mut whole = Vec::new();
                self.write(s, &mut whole);
                whole.len()
            }
        }
    }

    fn write_part(&self, s: &Spec, start: usize, count: usize, out: &mut Vec<u8>) {
        let size = match T::fixed_size(s) {
            Some(size) if size > 0 => size,
            _ => {
                let mut whole = Vec::new();
                self.write(s, &mut whole);
                add_part(&whole, start, count, out);
                return;
            }
        };
        let end = start.saturating_add(count).min(self.length(s));
        let length = out.len().saturating_add(end.saturating_sub(start));
        let skipped = start % size;
        let mut place = start / size;
        if skipped > 0 {
            if let Some(item) = self.get(place) {
                add_part(&encode(s, item), skipped, count, out);
            }
            place = place.saturating_add(1);
        }
        let last = end.div_ceil(size);
        while place < last {
            let run = self.items.run(place, last - place);
            let next = place.saturating_add(run.len());
            if next <= place {
                break;
            }
            T::write_all(run, s, out);
            place = next;
        }
        // Of the last item, not all may be wanted.
        out.truncate(length);
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Tracked<T, C>, Fault> {
        let shape = C::shape(s);
        match (shape, T::fixed_size(s)) {
            (Shape::List(_) | Shape::Progressive(_), Some(size)) if !bytes.is_empty() => {
                let count = list_count(bytes, size, shape.limit())?;
                Ok(Tracked::of(read_pages(s, bytes, size, count)?))
            }
            _ => Ok(Tracked::new(read_items::<T, C>(s, bytes)?)),
        }
    }

    fn root(&self, s: &Spec) -> Root {
        let shape = C::shape(s);
        let length = self.items.len() as u64;
        if !self.is_fresh(s) {
            return items_root(s, &self.parts(), length, shape);
        }
        match shape {
            Shape::Vector(_) => self.tree.root(),
            _ => mix_in_length(&self.tree.root(), length),
        }
    }

    fn refresh(&mut self, s: &Spec) {
        if self.is_fresh(s) {
            return;
        }
        let form = Self::form(s);
        if self.is_new_tree(s) {
            self.is_all_stale = true;
        }
        let count = self.count_chunks();
        if self.is_all_stale {
            self.tree = Tree::of_chunks(form, lowest::<T>(), &self.chunks_from(s, 0, count));
            self.stale.clear();
            self.is_all_stale = false;
            return;
        }
        let changes = self.changes(count);
        let chunks = Chunks {
            s,
            items: &self.items,
        };
        self.tree.update(count, &changes, &chunks);
        self.stale.clear();
        self.is_all_stale = false;
    }

    fn compare(&self, other: &Self, s: &Spec, place: &str, found: &mut Vec<Difference>) {
        let (left, right) = (each(&self.parts()), each(&other.parts()));
        compare_items(&left, &right, s, place, found);
    }
}

/// A value that remembers its root, and that copies share.
pub struct Memo<T> {
    value: Arc<T>,
    root: Option<Root>,
}

impl<T> Memo<T> {
    pub fn new(value: T) -> Memo<T> {
        Memo {
            value: Arc::new(value),
            root: None,
        }
    }
}

impl<T> Clone for Memo<T> {
    fn clone(&self) -> Memo<T> {
        Memo {
            value: self.value.clone(),
            root: self.root,
        }
    }
}

impl<T: PartialEq> PartialEq for Memo<T> {
    fn eq(&self, other: &Memo<T>) -> bool {
        self.value == other.value
    }
}

impl<T> Deref for Memo<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T: Ssz> Ssz for Memo<T> {
    fn zero(s: &Spec) -> Memo<T> {
        Memo::new(T::zero(s))
    }

    fn fixed_size(s: &Spec) -> Option<usize> {
        T::fixed_size(s)
    }

    fn most_bytes(s: &Spec) -> Option<usize> {
        T::most_bytes(s)
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        self.value.write(s, out);
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Memo<T>, Fault> {
        Ok(Memo::new(T::read(s, bytes)?))
    }

    fn root(&self, s: &Spec) -> Root {
        match self.root {
            Some(root) => root,
            None => self.value.root(s),
        }
    }

    fn refresh(&mut self, s: &Spec) {
        if self.root.is_none() {
            self.root = Some(self.value.root(s));
        }
    }

    fn compare(&self, other: &Self, s: &Spec, place: &str, found: &mut Vec<Difference>) {
        self.value.compare(&other.value, s, place, found);
    }
}

/// A bit vector or a bit list.
pub struct Bits<C> {
    /// Eight bits to a byte, the lowest first, and zeros after the last one.
    data: Vec<u8>,
    length: usize,
    shape: PhantomData<C>,
}

impl<C> Bits<C> {
    pub fn zeros(length: usize) -> Bits<C> {
        let data = vec![0; length.div_ceil(8)];
        Bits {
            data,
            length,
            shape: PhantomData,
        }
    }

    pub fn len(&self) -> usize {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// A bit, or false past the end.
    pub fn get(&self, i: usize) -> bool {
        match self.data.get(i / 8) {
            Some(byte) => i < self.length && byte >> (i % 8) & 1 == 1,
            None => false,
        }
    }

    /// Changes a bit. Does nothing past the end.
    pub fn set(&mut self, i: usize, bit: bool) {
        if i < self.length {
            if let Some(byte) = self.data.get_mut(i / 8) {
                let mask = 1 << (i % 8);
                *byte = if bit { *byte | mask } else { *byte & !mask };
            }
        }
    }

    /// How many bits are set.
    pub fn count(&self) -> usize {
        let mut count = 0usize;
        for byte in &self.data {
            count = count.saturating_add(byte.count_ones() as usize);
        }
        count
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

impl<C> Clone for Bits<C> {
    fn clone(&self) -> Bits<C> {
        Bits {
            data: self.data.clone(),
            length: self.length,
            shape: PhantomData,
        }
    }
}

impl<C> PartialEq for Bits<C> {
    fn eq(&self, other: &Bits<C>) -> bool {
        self.length == other.length && self.data == other.data
    }
}

impl<C: Capacity> Ssz for Bits<C> {
    fn zero(s: &Spec) -> Bits<C> {
        match C::shape(s) {
            Shape::Vector(length) => Bits::zeros(length as usize),
            _ => Bits::zeros(0),
        }
    }

    fn fixed_size(s: &Spec) -> Option<usize> {
        match C::shape(s) {
            Shape::Vector(length) => Some(length.div_ceil(8) as usize),
            _ => None,
        }
    }

    fn most_bytes(s: &Spec) -> Option<usize> {
        match C::shape(s) {
            Shape::Vector(length) => Some(length.div_ceil(8) as usize),
            // One more bit says where the list ends.
            shape => Some((shape.limit()? / 8).saturating_add(1) as usize),
        }
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        match C::shape(s) {
            Shape::Vector(_) => out.extend_from_slice(&self.data),
            _ => write_bit_list(&self.data, self.length, out),
        }
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Bits<C>, Fault> {
        let shape = C::shape(s);
        if let Shape::Vector(length) = shape {
            check_bit_vector(bytes, length)?;
            return Ok(Bits {
                data: bytes.to_vec(),
                length: length as usize,
                shape: PhantomData,
            });
        }
        let (data, length) = read_bit_list(bytes, shape.limit())?;
        Ok(Bits {
            data,
            length,
            shape: PhantomData,
        })
    }

    fn root(&self, s: &Spec) -> Root {
        let chunks = chunks_of(&self.data);
        let word = number_chunk(self.length as u64);
        match C::shape(s) {
            Shape::Vector(n) => merkleize(&chunks, n.div_ceil(256)),
            Shape::List(n) => sha256_pair(&merkleize(&chunks, n.div_ceil(256)), &word),
            Shape::Progressive(_) => sha256_pair(&merkleize_progressive(&chunks), &word),
        }
    }

    fn compare(&self, other: &Self, _s: &Spec, place: &str, found: &mut Vec<Difference>) {
        compare_bytes(&self.data, &other.data, false, place, found);
        compare_lengths(self.length, other.length, place, found);
    }
}
