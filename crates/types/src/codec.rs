// How values of the client's types are encoded and hashed.

use crate::compare::{Difference, compare_bytes};
use crate::spec::{Presence, Spec};
use hashes::{sha256_level, sha256_pair};
use ssz::merkle::{
    Root, ZERO_ROOT, chunks_of, depth_for, merkleize, merkleize_progressive, number_chunk,
};
use ssz::parts::{patch_offset, reserve_offset};
use ssz::proof::{branch_in_progressive, branch_of};
use ssz_read::{OFFSET, Offsets, split_offset};

pub use ssz::Fault;

/// A type of the consensus layer. What it looks like may depend on the network
/// and on the fork.
pub trait Ssz: Sized {
    /// How many bytes a value takes in a chunk that it shares with others, or
    /// zero if it has a tree of its own.
    const PACKED: usize = 0;

    /// The value with zeros everywhere and with empty lists.
    fn zero(s: &Spec) -> Self;

    /// The size of every value, if they all have the same.
    fn fixed_size(s: &Spec) -> Option<usize>;

    /// The most bytes that a value can have, if there is a limit.
    fn most_bytes(s: &Spec) -> Option<usize> {
        Self::fixed_size(s)
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>);

    /// Writes some values of the same size, one after the other.
    fn write_all(items: &[Self], s: &Spec, out: &mut Vec<u8>) {
        for item in items {
            item.write(s, out);
        }
    }

    /// How many bytes `write` adds.
    fn length(&self, s: &Spec) -> usize {
        match Self::fixed_size(s) {
            Some(size) => size,
            None => {
                let mut whole = Vec::new();
                self.write(s, &mut whole);
                whole.len()
            }
        }
    }

    /// Adds `count` of the bytes that `write` adds, from `start` on. For long lists this takes
    /// no longer than for short ones.
    fn write_part(&self, s: &Spec, start: usize, count: usize, out: &mut Vec<u8>) {
        let mut whole = Vec::new();
        self.write(s, &mut whole);
        add_part(&whole, start, count, out);
    }

    /// Reads a value that takes up all of `bytes`.
    fn read(s: &Spec, bytes: &[u8]) -> Result<Self, Fault>;

    /// The root of the value's hash tree.
    fn root(&self, s: &Spec) -> Root;

    /// Brings remembered roots up to date, which makes `root` cheap.
    fn refresh(&mut self, _s: &Spec) {}

    /// Adds the chunks of the tree whose top is the root, two to the power of its depth,
    /// and gives that depth. `None` if the root is found in another way. Then nothing may
    /// have been added.
    fn tree_into(&self, _s: &Spec, _level: &mut Level) -> Option<usize> {
        None
    }

    /// Adds the chunks of a vector of numbers, and gives the depth of its tree. `None` for all
    /// others. Then nothing was added.
    fn vector_into(&self, _s: &Spec, _chunks: &mut Vec<Root>) -> Option<usize> {
        None
    }

    /// The two chunks of a value that has just two, whose root is their hash.
    fn halves(&self) -> Option<(Root, Root)> {
        None
    }

    /// Puts a value that shares chunks into one.
    fn place(&self, _chunk: &mut Root, _at: usize) {}

    /// Adds where this value and another differ. `place` is the way to them.
    fn compare(&self, other: &Self, s: &Spec, place: &str, found: &mut Vec<Difference>);
}

/// The encoding of a value.
pub fn encode<T: Ssz>(s: &Spec, value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.write(s, &mut out);
    out
}

/// Adds `count` of some bytes, from `start` on, as far as they are there.
pub(crate) fn add_part(bytes: &[u8], start: usize, count: usize, out: &mut Vec<u8>) {
    let rest = bytes.get(start..).unwrap_or(&[]);
    out.extend_from_slice(rest.get(..count).unwrap_or(rest));
}

macro_rules! whole_number {
    ($kind:ty, $size:expr) => {
        impl Ssz for $kind {
            const PACKED: usize = $size;

            fn zero(_s: &Spec) -> $kind {
                0
            }

            fn fixed_size(_s: &Spec) -> Option<usize> {
                Some($size)
            }

            fn write(&self, _s: &Spec, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }

            fn write_all(items: &[$kind], s: &Spec, out: &mut Vec<u8>) {
                // Many at once, so that there are fewer looks at whether they have room.
                let (many, rest) = items.as_chunks::<32>();
                for numbers in many {
                    let mut bytes = [0u8; 32 * $size];
                    let places = bytes.as_chunks_mut::<{ $size }>().0;
                    for (place, number) in places.iter_mut().zip(numbers) {
                        *place = number.to_le_bytes();
                    }
                    out.extend_from_slice(&bytes);
                }
                for number in rest {
                    number.write(s, out);
                }
            }

            fn read(_s: &Spec, bytes: &[u8]) -> Result<$kind, Fault> {
                if bytes.len() != $size {
                    return Err(Fault::Scope);
                }
                let mut own = [0u8; $size];
                let mut i = 0;
                while i < $size {
                    own[i] = bytes[i];
                    i += 1;
                }
                Ok(<$kind>::from_le_bytes(own))
            }

            fn root(&self, _s: &Spec) -> Root {
                number_chunk(*self as u64)
            }

            fn place(&self, chunk: &mut Root, at: usize) {
                if at > 32 - $size {
                    return;
                }
                let bytes = self.to_le_bytes();
                let mut i = 0;
                while i < $size {
                    chunk[at + i] = bytes[i];
                    i += 1;
                }
            }

            fn compare(&self, other: &$kind, _s: &Spec, place: &str, found: &mut Vec<Difference>) {
                let (left, right) = (self.to_le_bytes(), other.to_le_bytes());
                compare_bytes(&left, &right, true, place, found);
            }
        }
    };
}

whole_number!(u8, 1);
whole_number!(u16, 2);
whole_number!(u64, 8);

impl Ssz for bool {
    const PACKED: usize = 1;

    fn zero(_s: &Spec) -> bool {
        false
    }

    fn fixed_size(_s: &Spec) -> Option<usize> {
        Some(1)
    }

    fn write(&self, _s: &Spec, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }

    fn read(_s: &Spec, bytes: &[u8]) -> Result<bool, Fault> {
        if bytes.len() != 1 {
            return Err(Fault::Scope);
        }
        if bytes[0] > 1 {
            return Err(Fault::NotABit);
        }
        Ok(bytes[0] == 1)
    }

    fn root(&self, _s: &Spec) -> Root {
        number_chunk(*self as u64)
    }

    fn place(&self, chunk: &mut Root, at: usize) {
        if at < 32 {
            chunk[at] = *self as u8;
        }
    }

    fn compare(&self, other: &bool, _s: &Spec, place: &str, found: &mut Vec<Difference>) {
        compare_bytes(&[*self as u8], &[*other as u8], true, place, found);
    }
}

/// Byte vectors. Numbers of 256 bits are kept as such, too, little-endian.
impl<const N: usize> Ssz for [u8; N] {
    fn zero(_s: &Spec) -> [u8; N] {
        [0; N]
    }

    fn fixed_size(_s: &Spec) -> Option<usize> {
        Some(N)
    }

    fn write(&self, _s: &Spec, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }

    fn read(_s: &Spec, bytes: &[u8]) -> Result<[u8; N], Fault> {
        if bytes.len() != N {
            return Err(Fault::Scope);
        }
        let mut own = [0; N];
        own.copy_from_slice(bytes);
        Ok(own)
    }

    fn root(&self, _s: &Spec) -> Root {
        let mut chunk = ZERO_ROOT;
        let mut i = 0;
        while i < 32 && i < N {
            chunk[i] = self[i];
            i += 1;
        }
        if N <= 32 {
            return chunk;
        }
        match self.halves() {
            Some((first, second)) => sha256_pair(&first, &second),
            None => merkleize(&chunks_of(self), N.div_ceil(32) as u64),
        }
    }

    fn halves(&self) -> Option<(Root, Root)> {
        if N <= 32 || N > 64 {
            return None;
        }
        let (mut first, mut second) = (ZERO_ROOT, ZERO_ROOT);
        let mut i = 0;
        while i < 32 && i < N {
            first[i] = self[i];
            i += 1;
        }
        while i < N && i < 64 {
            second[i - 32] = self[i];
            i += 1;
        }
        Some((first, second))
    }

    /// One that takes two chunks counts as a single chunk, which is their hash. So the hashes
    /// of many are worked out side by side.
    fn tree_into(&self, _s: &Spec, level: &mut Level) -> Option<usize> {
        let (first, second) = self.halves()?;
        level.add_halves(first, second);
        Some(0)
    }

    fn compare(&self, other: &[u8; N], _s: &Spec, place: &str, found: &mut Vec<Difference>) {
        compare_bytes(self, other, false, place, found);
    }
}

/// Adds up the size of a container.
pub struct Sizes {
    total: usize,
    is_fixed: bool,
}

impl Sizes {
    pub fn new() -> Sizes {
        Sizes {
            total: 0,
            is_fixed: true,
        }
    }

    pub fn add<T: Ssz>(&mut self, s: &Spec, presence: Presence) {
        if presence == Presence::Here {
            match T::fixed_size(s) {
                Some(size) => self.total = self.total.saturating_add(size),
                None => {
                    self.total = self.total.saturating_add(OFFSET);
                    self.is_fixed = false;
                }
            }
        }
    }

    /// The size of the container's heads.
    pub fn heads(&self) -> usize {
        self.total
    }

    pub fn fixed(&self) -> Option<usize> {
        if self.is_fixed {
            Some(self.total)
        } else {
            None
        }
    }
}

impl Default for Sizes {
    fn default() -> Sizes {
        Sizes::new()
    }
}

/// Adds the most bytes that a field has besides its head to those of a container.
pub fn add_most<T: Ssz>(s: &Spec, presence: Presence, most: Option<usize>) -> Option<usize> {
    if presence != Presence::Here || T::fixed_size(s).is_some() {
        return most;
    }
    Some(most?.saturating_add(T::most_bytes(s)?))
}

/// Writes a container: first each field's head, which is an offset for fields
/// without a fixed size, and then their bodies.
pub struct Writer {
    start: usize,
    holes: Vec<usize>,
    next: usize,
}

impl Writer {
    pub fn new(start: usize) -> Writer {
        Writer {
            start,
            holes: Vec::new(),
            next: 0,
        }
    }

    pub fn head<T: Ssz>(&mut self, s: &Spec, presence: Presence, value: &T, out: &mut Vec<u8>) {
        if presence == Presence::Here {
            if T::fixed_size(s).is_some() {
                value.write(s, out);
            } else {
                self.holes.push(out.len());
                reserve_offset(out);
            }
        }
    }

    pub fn body<T: Ssz>(&mut self, s: &Spec, presence: Presence, value: &T, out: &mut Vec<u8>) {
        if presence == Presence::Here && T::fixed_size(s).is_none() {
            if let Some(&hole) = self.holes.get(self.next) {
                let offset = out.len().saturating_sub(self.start);
                patch_offset(out, hole, offset);
                self.next += 1;
            }
            value.write(s, out);
        }
    }
}

/// Writes a part of what `Writer` does, without what comes before it.
pub struct Cut {
    /// Where the next field's head or body begins.
    at: usize,
    start: usize,
    end: usize,
    /// Where the next body begins that a head points to.
    offset: usize,
}

impl Cut {
    /// For the `count` bytes from `start` on, of a container whose heads have this size.
    pub fn new(heads: usize, start: usize, count: usize) -> Cut {
        Cut {
            at: 0,
            start,
            end: start.saturating_add(count),
            offset: heads,
        }
    }

    /// How long the whole container is, once all heads were passed.
    pub fn length(&self) -> usize {
        self.offset
    }

    /// Goes past the next `length` bytes. Gives where the wanted ones among them begin, and how
    /// many these are.
    fn pass(&mut self, length: usize) -> (usize, usize) {
        let first = self.start.saturating_sub(self.at).min(length);
        let last = self.end.saturating_sub(self.at).min(length);
        self.at = self.at.saturating_add(length);
        (first, last.saturating_sub(first))
    }

    pub fn head<T: Ssz>(&mut self, s: &Spec, presence: Presence, value: &T, out: &mut Vec<u8>) {
        if presence != Presence::Here {
            return;
        }
        if let Some(size) = T::fixed_size(s) {
            let (first, count) = self.pass(size);
            if count > 0 {
                value.write_part(s, first, count, out);
            }
            return;
        }
        let (first, count) = self.pass(OFFSET);
        add_part(&(self.offset as u32).to_le_bytes(), first, count, out);
        self.offset = self.offset.saturating_add(value.length(s));
    }

    pub fn body<T: Ssz>(&mut self, s: &Spec, presence: Presence, value: &T, out: &mut Vec<u8>) {
        if presence == Presence::Here && T::fixed_size(s).is_none() {
            let (first, count) = self.pass(value.length(s));
            if count > 0 {
                value.write_part(s, first, count, out);
            }
        }
    }
}

/// Reads a container in the same two passes.
pub struct Reader<'a> {
    bytes: &'a [u8],
    /// What comes after the heads that were read.
    rest: &'a [u8],
    offsets: Offsets<'a>,
    next: usize,
}

impl<'a> Reader<'a> {
    /// Checks the size of the input against that of the container's heads.
    pub fn new(bytes: &'a [u8], sizes: &Sizes) -> Result<Reader<'a>, Fault> {
        if sizes.is_fixed && bytes.len() != sizes.total {
            return Err(Fault::Scope);
        }
        if bytes.len() < sizes.total {
            return Err(Fault::ScopeTooSmall);
        }
        Ok(Reader {
            bytes,
            rest: bytes,
            offsets: Offsets::new(bytes),
            next: 0,
        })
    }

    pub fn head<T: Ssz>(
        &mut self,
        s: &Spec,
        presence: Presence,
        value: &mut T,
    ) -> Result<(), Fault> {
        if presence == Presence::Here {
            match T::fixed_size(s) {
                Some(size) => {
                    let Some((head, after)) = self.rest.split_at_checked(size) else {
                        return Err(Fault::ScopeTooSmall);
                    };
                    *value = T::read(s, head)?;
                    self.rest = after;
                }
                None => {
                    let (start, after) = split_offset(self.rest)?;
                    self.offsets.push(start);
                    self.rest = after;
                }
            }
        }
        Ok(())
    }

    /// Has to come between the heads and the bodies.
    pub fn check_offsets(&self) -> Result<(), Fault> {
        let heads = self.bytes.len().saturating_sub(self.rest.len());
        self.offsets.check(heads)
    }

    pub fn body<T: Ssz>(
        &mut self,
        s: &Spec,
        presence: Presence,
        value: &mut T,
    ) -> Result<(), Fault> {
        if presence == Presence::Here && T::fixed_size(s).is_none() {
            *value = T::read(s, self.offsets.body(self.next)?)?;
            self.next = self.next.saturating_add(1);
        }
        Ok(())
    }
}

/// Collects the roots of a container's fields.
pub struct Leaves {
    roots: Vec<Root>,
    /// One bit for each place of a progressive container that is in use.
    active: Root,
    is_progressive: bool,
}

impl Leaves {
    pub fn new(is_progressive: bool) -> Leaves {
        Leaves {
            roots: Vec::new(),
            active: ZERO_ROOT,
            is_progressive,
        }
    }

    pub fn add<T: Ssz>(&mut self, s: &Spec, presence: Presence, value: &T) {
        match presence {
            Presence::Never => {}
            Presence::Gone => {
                if self.is_progressive {
                    self.roots.push(ZERO_ROOT);
                }
            }
            Presence::Here => {
                let place = self.roots.len();
                if place < 256 {
                    self.active[place / 8] |= 1 << (place % 8);
                }
                self.roots.push(value.root(s));
            }
        }
    }

    pub fn root(&self) -> Root {
        if self.is_progressive {
            sha256_pair(&merkleize_progressive(&self.roots), &self.active)
        } else {
            merkleize(&self.roots, self.roots.len() as u64)
        }
    }

    /// The siblings on the way up from the field at a place.
    pub fn branch(&self, place: usize) -> Vec<Root> {
        if self.is_progressive {
            let mut branch = branch_in_progressive(&self.roots, place);
            branch.push(self.active);
            branch
        } else {
            branch_of(&self.roots, depth_for(self.roots.len() as u64), place)
        }
    }

    /// The roots themselves.
    pub fn into_roots(self) -> Vec<Root> {
        self.roots
    }

    pub fn active(&self) -> Root {
        self.active
    }
}

/// The lowest chunks of several trees that are hashed side by side.
#[derive(Default)]
pub struct Level {
    chunks: Vec<Root>,
    /// The two halves of each chunk that is itself a hash, and the places of these chunks.
    /// Many of them are hashed at once, which takes much less time than one after another.
    halves: Vec<Root>,
    places: Vec<usize>,
}

impl Level {
    /// How many chunks there are.
    pub fn size(&self) -> usize {
        self.chunks.len()
    }

    /// Adds a field of a container that isn't a progressive one.
    pub fn add<T: Ssz>(&mut self, s: &Spec, presence: Presence, value: &T) {
        if presence != Presence::Here {
            return;
        }
        match value.halves() {
            Some((first, second)) => self.add_halves(first, second),
            None => self.chunks.push(value.root(s)),
        }
    }

    /// Adds a chunk that is the hash of two others.
    fn add_halves(&mut self, first: Root, second: Root) {
        self.places.push(self.chunks.len());
        self.halves.push(first);
        self.halves.push(second);
        self.chunks.push(ZERO_ROOT);
    }

    /// Ends a container whose first field is at a place, and gives the depth of its tree.
    pub fn fill(&mut self, start: usize) -> Option<usize> {
        let count = self.chunks.len().saturating_sub(start);
        let depth = depth_for(count as u64);
        let width = 1usize.checked_shl(depth as u32)?;
        let mut i = count;
        while i < width {
            self.chunks.push(ZERO_ROOT);
            i += 1;
        }
        Some(depth)
    }

    /// The chunks, with the hashes of all halves.
    pub fn into_chunks(self) -> Vec<Root> {
        let mut chunks = self.chunks;
        let mut hashed = Vec::with_capacity(self.places.len());
        sha256_level(&self.halves, &ZERO_ROOT, &mut hashed);
        let mut i = 0;
        while i < hashed.len() && i < self.places.len() {
            let place = self.places[i];
            if place < chunks.len() {
                chunks[place] = hashed[i];
            }
            i += 1;
        }
        chunks
    }
}

/// When a field is there: always, or from one fork on, or until another.
#[macro_export]
macro_rules! presence {
    ($s:expr) => {
        $crate::spec::Presence::Here
    };
    ($s:expr, from $from:ident) => {
        $s.presence($crate::spec::Fork::$from, None)
    };
    ($s:expr, until $until:ident) => {
        $s.presence($crate::spec::Fork::Phase0, Some($crate::spec::Fork::$until))
    };
    ($s:expr, from $from:ident until $until:ident) => {
        $s.presence($crate::spec::Fork::$from, Some($crate::spec::Fork::$until))
    };
    ($s:expr, replaced in $until:ident) => {
        $s.presence_until_replaced($crate::spec::Fork::Phase0, $crate::spec::Fork::$until)
    };
}

/// Whether a container is a progressive one under the rules of a fork.
#[macro_export]
macro_rules! is_progressive {
    ($s:expr) => {
        false
    };
    ($s:expr, $from:ident) => {
        $s.has($crate::spec::Fork::$from)
    };
}

/// Gives a container that is declared `in parts` two more methods, with which its SSZ can be
/// written part by part. Each field has the forks that have it, after a comma.
#[macro_export]
macro_rules! in_parts {
    ([] $($rest:tt)*) => {};
    ([parts] $name:ident { $($field:ident [$($when:tt)*];)* }) => {
        impl $name {
            /// How many bytes its SSZ has.
            pub fn encoded_length(&self, s: &$crate::spec::Spec) -> usize {
                let mut cut = $crate::codec::Cut::new($name::sizes(s).heads(), 0, 0);
                let mut none = Vec::new();
                $(cut.head(s, $crate::presence!(s $($when)*), &self.$field, &mut none);)*
                cut.length()
            }

            /// Adds `count` bytes of its SSZ, from `start` on.
            pub fn encode_part(
                &self,
                s: &$crate::spec::Spec,
                start: usize,
                count: usize,
                out: &mut Vec<u8>,
            ) {
                let heads = $name::sizes(s).heads();
                let mut cut = $crate::codec::Cut::new(heads, start, count);
                $(cut.head(s, $crate::presence!(s $($when)*), &self.$field, out);)*
                $(cut.body(s, $crate::presence!(s $($when)*), &self.$field, out);)*
            }
        }
    };
}

/// Declares a container with all the fields that it has had in any fork, and
/// for each field the forks that have it. A very long one is declared `in parts`.
#[macro_export]
macro_rules! container {
    (
        $(#[$about:meta])*
        $name:ident $(progressive from $since:ident)? $(in $parts:ident)? {
            $($(#[$note:meta])* $field:ident: $kind:ty $([$($when:tt)*])?;)*
        }
    ) => {
        $(#[$about])*
        #[derive(Clone, PartialEq)]
        pub struct $name {
            $($(#[$note])* pub $field: $kind,)*
        }

        impl $name {
            fn sizes(s: &$crate::spec::Spec) -> $crate::codec::Sizes {
                let mut sizes = $crate::codec::Sizes::new();
                $(sizes.add::<$kind>(s, $crate::presence!(s $(, $($when)*)?));)*
                sizes
            }

            /// The roots of the fields, and which of them are there.
            pub fn leaves(&self, s: &$crate::spec::Spec) -> $crate::codec::Leaves {
                let mut leaves =
                    $crate::codec::Leaves::new($crate::is_progressive!(s $(, $since)?));
                $(leaves.add(s, $crate::presence!(s $(, $($when)*)?), &self.$field);)*
                leaves
            }
        }

        $crate::in_parts!([$($parts)?] $name {
            $($field [$(, $($when)*)?];)*
        });

        impl $crate::codec::Ssz for $name {
            fn zero(s: &$crate::spec::Spec) -> $name {
                $name {
                    $($field: <$kind as $crate::codec::Ssz>::zero(s),)*
                }
            }

            fn fixed_size(s: &$crate::spec::Spec) -> Option<usize> {
                $name::sizes(s).fixed()
            }

            fn most_bytes(s: &$crate::spec::Spec) -> Option<usize> {
                let mut most = Some($name::sizes(s).heads());
                $(most = $crate::codec::add_most::<$kind>(
                    s,
                    $crate::presence!(s $(, $($when)*)?),
                    most,
                );)*
                most
            }

            fn write(&self, s: &$crate::spec::Spec, out: &mut Vec<u8>) {
                let mut writer = $crate::codec::Writer::new(out.len());
                $(writer.head(s, $crate::presence!(s $(, $($when)*)?), &self.$field, out);)*
                $(writer.body(s, $crate::presence!(s $(, $($when)*)?), &self.$field, out);)*
            }

            fn read(
                s: &$crate::spec::Spec,
                bytes: &[u8],
            ) -> Result<$name, $crate::codec::Fault> {
                let mut reader = $crate::codec::Reader::new(bytes, &$name::sizes(s))?;
                let mut value = <$name as $crate::codec::Ssz>::zero(s);
                $(reader.head(s, $crate::presence!(s $(, $($when)*)?), &mut value.$field)?;)*
                reader.check_offsets()?;
                $(reader.body(s, $crate::presence!(s $(, $($when)*)?), &mut value.$field)?;)*
                Ok(value)
            }

            fn root(&self, s: &$crate::spec::Spec) -> [u8; 32] {
                self.leaves(s).root()
            }

            fn tree_into(
                &self,
                s: &$crate::spec::Spec,
                level: &mut $crate::codec::Level,
            ) -> Option<usize> {
                if $crate::is_progressive!(s $(, $since)?) {
                    return None;
                }
                let start = level.size();
                $(level.add(s, $crate::presence!(s $(, $($when)*)?), &self.$field);)*
                level.fill(start)
            }

            fn refresh(&mut self, s: &$crate::spec::Spec) {
                $(self.$field.refresh(s);)*
            }

            fn compare(
                &self,
                other: &$name,
                s: &$crate::spec::Spec,
                place: &str,
                found: &mut Vec<$crate::compare::Difference>,
            ) {
                let start = if place.is_empty() { String::new() } else { format!("{place}.") };
                $(if $crate::presence!(s $(, $($when)*)?) == $crate::spec::Presence::Here {
                    let place = format!("{start}{}", stringify!($field));
                    self.$field.compare(&other.$field, s, &place, found);
                })*
            }
        }
    };
}
