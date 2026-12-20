// Lists, vectors and bit fields, whose length or limit depends on the network
// and on the fork.

use crate::codec::Ssz;
use crate::compare::{Difference, compare_bytes, compare_items, compare_lengths};
use crate::spec::Spec;
use hashes::{sha256_level, sha256_pair};
use ssz::Fault;
use ssz::merkle::{
    Root, ZERO_ROOT, chunks_of, merkleize, merkleize_progressive, mix_in_length, number_chunk,
};
use ssz::parts::{patch_offset, reserve_offset, write_bit_list};
use ssz::tree::{Form, Tree, binary};
use ssz_read::{
    OFFSET, Offsets, check_bit_vector, list_count, list_offsets, read_bit_list, vector_offsets,
};
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};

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

fn write_items<T: Ssz>(s: &Spec, items: &[T], out: &mut Vec<u8>) {
    let start = out.len();
    let is_fixed = T::fixed_size(s).is_some();
    let mut i = 0;
    if !is_fixed {
        while i < items.len() {
            reserve_offset(out);
            i += 1;
        }
    }
    let mut hole = start;
    i = 0;
    while i < items.len() {
        if !is_fixed {
            let offset = out.len().saturating_sub(start);
            patch_offset(out, hole, offset);
            hole = hole.saturating_add(OFFSET);
        }
        items[i].write(s, out);
        i += 1;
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
    for item in items {
        roots.push(item.root(s));
    }
}

/// The roots of items whose trees all have the same depth, and `None` for others.
fn tops_of_trees<T: Ssz>(s: &Spec, items: &[T]) -> Option<Vec<Root>> {
    let mut level = Vec::new();
    let mut depth = None;
    let mut width = 0usize;
    for item in items {
        let found = item.tree_into(s, &mut level)?;
        width = width.checked_add(1usize.checked_shl(found as u32)?)?;
        if depth.is_some_and(|depth| depth != found) || level.len() != width {
            return None;
        }
        depth = Some(found);
    }
    let depth = depth?;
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

/// The chunk at place `i`, with zeros where there are no elements.
fn chunk<T: Ssz>(s: &Spec, items: &[T], i: usize) -> Root {
    let mut chunk = ZERO_ROOT;
    let per = per_chunk::<T>();
    let Some(items) = items.get(i.saturating_mul(per)..) else {
        return chunk;
    };
    if T::PACKED == 0 {
        return match items.first() {
            Some(item) => item.root(s),
            None => chunk,
        };
    }
    let mut at = 0usize;
    let mut k = 0;
    while k < per && k < items.len() {
        items[k].place(&mut chunk, at);
        at = at.saturating_add(T::PACKED);
        k += 1;
    }
    chunk
}

fn items_root<T: Ssz>(s: &Spec, items: &[T], shape: Shape) -> Root {
    let length = items.len() as u64;
    let count = chunk_count::<T>(length) as usize;
    let mut chunks = Vec::with_capacity(count);
    if T::PACKED == 0 {
        roots_of(s, items, &mut chunks);
    }
    // Packed elements. Roots can only be missing here if their fast way gave up.
    let mut i = chunks.len();
    while i < count {
        chunks.push(chunk(s, items, i));
        i += 1;
    }
    chunks.truncate(count);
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

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        write_items(s, &self.items, out);
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Seq<T, C>, Fault> {
        Ok(Seq::new(read_items::<T, C>(s, bytes)?))
    }

    fn root(&self, s: &Spec) -> Root {
        items_root(s, &self.items, C::shape(s))
    }

    fn compare(&self, other: &Self, s: &Spec, place: &str, found: &mut Vec<Difference>) {
        compare_items(&self.items, &other.items, s, place, found);
    }
}

/// A long list or vector that remembers its hash tree.
pub struct Tracked<T, C> {
    items: Vec<T>,
    tree: Tree,
    /// Chunks that have changed since the tree was brought up to date.
    stale: Vec<usize>,
    is_all_stale: bool,
    shape: PhantomData<C>,
}

impl<T: Ssz, C: Capacity> Tracked<T, C> {
    pub fn new(items: Vec<T>) -> Tracked<T, C> {
        Tracked {
            items,
            tree: Tree::new(Form::Binary(0)),
            stale: Vec::new(),
            is_all_stale: true,
            shape: PhantomData,
        }
    }

    fn touch(&mut self, i: usize) {
        if !self.is_all_stale {
            let chunk = i / per_chunk::<T>().max(1);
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

    /// Gives all elements, of which only the one at `i` may be changed.
    pub fn open(&mut self, i: usize) -> &mut [T] {
        self.touch(i);
        &mut self.items
    }

    pub fn push(&mut self, item: T) {
        self.touch(self.items.len());
        self.items.push(item);
    }

    /// Takes out the last element.
    pub fn pop(&mut self) -> Option<T> {
        let last = self.items.pop();
        // The chunk that it was in may have to change.
        if !self.items.is_empty() {
            self.touch(self.items.len() - 1);
        }
        last
    }

    /// Replaces all elements.
    pub fn replace(&mut self, items: Vec<T>) {
        self.items = items;
        self.is_all_stale = true;
        self.stale.clear();
    }

    /// Takes all elements out.
    pub fn take(&mut self) -> Vec<T> {
        let mut items = Vec::new();
        std::mem::swap(&mut items, &mut self.items);
        self.is_all_stale = true;
        self.stale.clear();
        items
    }

    fn form(s: &Spec) -> Form {
        match C::shape(s) {
            Shape::Vector(n) | Shape::List(n) => binary(chunk_count::<T>(n)),
            Shape::Progressive(_) => Form::Progressive,
        }
    }

    fn is_fresh(&self, s: &Spec) -> bool {
        !self.is_all_stale && self.stale.is_empty() && self.tree.form() == Self::form(s)
    }

    /// The chunks that have to be hashed again, in order.
    fn changes(&mut self, s: &Spec, count: usize) -> Vec<(usize, Root)> {
        let mut changes = Vec::new();
        if self.is_all_stale {
            let mut chunks = Vec::with_capacity(count);
            if T::PACKED == 0 {
                roots_of(s, &self.items, &mut chunks);
            }
            let mut i = chunks.len();
            while i < count {
                chunks.push(chunk(s, &self.items, i));
                i += 1;
            }
            chunks.truncate(count);
            for chunk in chunks {
                changes.push((changes.len(), chunk));
            }
            return changes;
        }
        self.stale.sort();
        let mut i = 0;
        while i < self.stale.len() {
            let place = self.stale[i];
            if place < count && (i == 0 || self.stale[i - 1] != place) {
                changes.push((place, chunk(s, &self.items, place)));
            }
            i += 1;
        }
        changes
    }
}

impl<T: Clone, C> Clone for Tracked<T, C> {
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

impl<T, C> Deref for Tracked<T, C> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

impl<T: Ssz, C: Capacity> Ssz for Tracked<T, C> {
    fn zero(s: &Spec) -> Tracked<T, C> {
        Tracked::new(zero_items::<T, C>(s))
    }

    fn fixed_size(s: &Spec) -> Option<usize> {
        items_size::<T, C>(s)
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        write_items(s, &self.items, out);
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Tracked<T, C>, Fault> {
        Ok(Tracked::new(read_items::<T, C>(s, bytes)?))
    }

    fn root(&self, s: &Spec) -> Root {
        let shape = C::shape(s);
        if !self.is_fresh(s) {
            return items_root(s, &self.items, shape);
        }
        match shape {
            Shape::Vector(_) => self.tree.root(),
            _ => mix_in_length(&self.tree.root(), self.items.len() as u64),
        }
    }

    fn refresh(&mut self, s: &Spec) {
        if self.is_fresh(s) {
            return;
        }
        let form = Self::form(s);
        if self.tree.form() != form {
            self.is_all_stale = true;
        }
        if self.is_all_stale {
            self.tree = Tree::new(form);
        }
        let count = chunk_count::<T>(self.items.len() as u64) as usize;
        let changes = self.changes(s, count);
        self.tree.update(count, &changes);
        self.stale.clear();
        self.is_all_stale = false;
    }

    fn compare(&self, other: &Self, s: &Spec, place: &str, found: &mut Vec<Difference>) {
        compare_items(&self.items, &other.items, s, place, found);
    }
}

/// A value that remembers its root.
#[derive(Clone)]
pub struct Memo<T> {
    value: T,
    root: Option<Root>,
}

impl<T> Memo<T> {
    pub fn new(value: T) -> Memo<T> {
        Memo { value, root: None }
    }

    pub fn into_inner(self) -> T {
        self.value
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
