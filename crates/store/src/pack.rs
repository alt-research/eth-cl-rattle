// Old, final blocks and payloads in one file for each 64 slots. A disk gives each file whole
// blocks of 4 KiB, so a file of its own for a block of 1.4 KB takes three times as much as the
// block. And neighbours have a lot in common, which Snappy finds if they are compressed together.
// A pack is written about once, so it takes the time for a longer search. After the head that all
// records have come a table and the groups:
//
//      0  8  how many groups there are
//      8  8  how many records there are
//     16 56  for each group: the kind of its records, how many there are, how many bytes the
//            group has here, and their SHA-256
//        48  for each record, in the order of the groups: its slot, its root, and how many
//            bytes its content has
//            the groups, each of which is the contents of its records one after another, in
//            Snappy's raw format
//
// The checksum in the head is only that of the table. So the table alone says what is there,
// and one record can be read and checked with only the group that it is in. A record of more than
// 64 KiB has a group of its own: Snappy looks back no further, so with others it wouldn't get
// smaller.
//
// Packs have whole blocks and blinded envelopes since the first version of this format. Those of
// blinded blocks and of whole envelopes came later. A program that doesn't know a kind refuses the
// pack that has it, and all in it counts as missing there.

use crate::names::{Kind, Name, Root};
use crate::record::{
    Fault, HEAD, Record, blinded_block_parts, blinded_parts, block_place, check_head, number_at,
    root_at,
};
use hashes::sha256;
use snappy::{compress_well, decompress};

/// How many slots a pack is for.
pub const PACK_SLOTS: u64 = 64;

/// A larger record has a group of its own.
pub const MOST_SHARED: usize = 1 << 16;

/// A group of several records has at most so many bytes before it is compressed. All of it is
/// decompressed for one record, which takes about a millisecond at most.
pub const MOST_GROUP: usize = 1 << 20;

/// While a pack is made, it has at most so many bytes in memory: small records as they are, and
/// large ones compressed. What there is no room for stays in files of its own. The blocks of 64
/// slots of mainnet take 5 MB.
pub const MOST_HELD: usize = 1 << 25;

/// No table has more rows, even if there are many forks.
const MOST_ROWS: u64 = 1 << 12;

const COUNTS: usize = 16;
const GROUP_ROW: usize = 24 + 32;
const RECORD_ROW: usize = 48;

/// Which pack a slot belongs to.
pub(crate) fn window_of(slot: u64) -> u64 {
    slot / PACK_SLOTS
}

/// How long a table is.
fn table_size(groups: u64, records: u64) -> Option<usize> {
    if groups > MOST_ROWS || records > MOST_ROWS {
        return None;
    }
    let groups = (groups as usize).saturating_mul(GROUP_ROW);
    let records = (records as usize).saturating_mul(RECORD_ROW);
    Some(groups.saturating_add(records).saturating_add(COUNTS))
}

/// The part of the content that the checksum in the head is of.
pub(crate) fn pack_table(content: &[u8]) -> &[u8] {
    let (Some(groups), Some(records)) = (number_at(content, 0), number_at(content, 8)) else {
        return content;
    };
    match table_size(groups, records) {
        Some(size) => content.get(..size).unwrap_or(content),
        None => content,
    }
}

struct Group {
    /// Where it is in the file.
    offset: u64,
    size: u64,
    sum: Root,
    /// How many bytes it has once it is decompressed.
    whole: usize,
}

struct Entry {
    name: Name,
    /// Its group, and where it is in there.
    group: usize,
    start: usize,
    size: usize,
}

/// What is in a pack, as its table says.
pub struct Pack {
    groups: Vec<Group>,
    entries: Vec<Entry>,
}

fn pack_name(window: u64) -> Name {
    Name::numbered(Kind::Pack, window)
}

/// The kinds of records that packs have, by their numbers.
fn kind_of(number: u64) -> Option<Kind> {
    for kind in [
        Kind::Block,
        Kind::Blinded,
        Kind::Envelope,
        Kind::BlindedBlock,
    ] {
        if kind.number() as u64 == number {
            return Some(kind);
        }
    }
    None
}

impl Pack {
    /// How many bytes at the start of a file tell where its table ends.
    pub const START: u64 = (HEAD + COUNTS) as u64;

    /// Where the table ends, by those bytes. `None` if there can't be such a table.
    pub fn table_end(start: &[u8]) -> Option<u64> {
        let groups = number_at(start, HEAD)?;
        let records = number_at(start, HEAD.saturating_add(8))?;
        let size = table_size(groups, records)?;
        Some(size.saturating_add(HEAD) as u64)
    }

    /// Reads the table at the start of a file, up to its end.
    pub fn read(name: &Name, start: &[u8]) -> Result<Pack, Fault> {
        let Some((head, table)) = start.split_first_chunk::<HEAD>() else {
            return Err(Fault::Length);
        };
        check_head(name, head, table)?;
        Pack::parse(name.number, table)
    }

    fn parse(window: u64, table: &[u8]) -> Result<Pack, Fault> {
        let (Some(groups), Some(records)) = (number_at(table, 0), number_at(table, 8)) else {
            return Err(Fault::Length);
        };
        if table_size(groups, records) != Some(table.len()) {
            return Err(Fault::Length);
        }
        let mut pack = Pack {
            groups: Vec::new(),
            entries: Vec::new(),
        };
        let mut offset = table.len().saturating_add(HEAD) as u64;
        let mut place = COUNTS;
        let mut row = (groups as usize)
            .saturating_mul(GROUP_ROW)
            .saturating_add(COUNTS);
        for group in 0..groups as usize {
            let (Some(kind), Some(count), Some(size), Some(sum)) = (
                number_at(table, place),
                number_at(table, place.saturating_add(8)),
                number_at(table, place.saturating_add(16)),
                root_at(table, place.saturating_add(24)),
            ) else {
                return Err(Fault::Length);
            };
            place = place.saturating_add(GROUP_ROW);
            let Some(kind) = kind_of(kind) else {
                return Err(Fault::Format);
            };
            let mut start = 0usize;
            for _ in 0..count.min(records) {
                let (Some(slot), Some(root), Some(size)) = (
                    number_at(table, row),
                    root_at(table, row.saturating_add(8)),
                    number_at(table, row.saturating_add(40)),
                ) else {
                    return Err(Fault::Length);
                };
                row = row.saturating_add(RECORD_ROW);
                if window_of(slot) != window {
                    return Err(Fault::Name);
                }
                let size = size as usize;
                pack.entries.push(Entry {
                    name: Name::of_block(kind, slot, root),
                    group,
                    start,
                    size,
                });
                start = start.saturating_add(size);
            }
            pack.groups.push(Group {
                offset,
                size,
                sum,
                whole: start,
            });
            offset = offset.saturating_add(size);
        }
        if row == table.len() {
            Ok(pack)
        } else {
            Err(Fault::Length)
        }
    }

    /// The names of all records in it.
    pub fn names(&self) -> Vec<Name> {
        let mut names = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            names.push(entry.name);
        }
        names
    }

    fn entry(&self, name: &Name) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name == *name)
    }

    /// The number of the group that has a record.
    pub fn group_of(&self, name: &Name) -> Option<usize> {
        Some(self.entry(name)?.group)
    }

    /// Where a group begins in the file, and how many bytes it has there.
    pub fn place(&self, group: usize) -> Option<(u64, u64)> {
        let group = self.groups.get(group)?;
        Some((group.offset, group.size))
    }

    /// The contents of a group's records, from its bytes in the file.
    pub fn open(&self, group: usize, bytes: &[u8]) -> Result<Vec<u8>, Fault> {
        let Some(group) = self.groups.get(group) else {
            return Err(Fault::Name);
        };
        if bytes.len() as u64 != group.size {
            return Err(Fault::Length);
        }
        if sha256(bytes) != group.sum {
            return Err(Fault::Checksum);
        }
        match decompress(bytes, group.whole) {
            Ok(contents) if contents.len() == group.whole => Ok(contents),
            _ => Err(Fault::Format),
        }
    }

    /// A record, from the contents of its group.
    pub fn record(&self, name: &Name, contents: &[u8]) -> Option<Record> {
        let entry = self.entry(name)?;
        let end = entry.start.saturating_add(entry.size);
        let content = contents.get(entry.start..end)?.to_vec();
        // A block says itself what its parent is.
        let parent = match name.kind {
            Kind::Block => block_place(&content)?.1,
            Kind::BlindedBlock => block_place(blinded_block_parts(&content)?.ssz)?.1,
            _ => [0; 32],
        };
        Some(Record {
            name: *name,
            parent,
            content,
        })
    }

    /// The table of a pack that was read whole.
    pub fn of(pack: &Record) -> Result<Pack, Fault> {
        Pack::parse(pack.name.number, pack_table(&pack.content))
    }

    /// How many groups it has.
    pub fn groups(&self) -> usize {
        self.groups.len()
    }

    /// The records of a group, from the content of the whole pack.
    pub fn records_in(&self, group: usize, content: &[u8]) -> Result<Vec<Record>, Fault> {
        let contents = self.open(group, self.bytes_of(group, content)?)?;
        let mut records = Vec::new();
        for entry in &self.entries {
            if entry.group == group {
                match self.record(&entry.name, &contents) {
                    Some(record) => records.push(record),
                    None => return Err(Fault::Format),
                }
            }
        }
        Ok(records)
    }

    /// The bytes of a group in the content of the whole pack.
    fn bytes_of<'a>(&self, group: usize, content: &'a [u8]) -> Result<&'a [u8], Fault> {
        let Some((offset, size)) = self.place(group) else {
            return Err(Fault::Name);
        };
        // The offsets count from the start of the file.
        let first = offset.saturating_sub(HEAD as u64);
        let end = first.saturating_add(size);
        match content.get(first as usize..end as usize) {
            Some(bytes) => Ok(bytes),
            None => Err(Fault::Length),
        }
    }
}

/// What a record stands for in a pack that is being made.
#[derive(Clone, Copy)]
struct Noted {
    name: Name,
    /// The SHA-256 of its content.
    sum: Root,
    /// The same of the whole block or envelope in SSZ, which a blinded one says itself.
    whole: Root,
    parent: Root,
}

impl Noted {
    /// `None` for what doesn't belong into packs.
    fn of(record: &Record) -> Option<Noted> {
        let sum = sha256(&record.content);
        let whole = match record.name.kind {
            Kind::Block | Kind::Envelope => sum,
            Kind::Blinded => blinded_parts(&record.content)?.0,
            Kind::BlindedBlock => blinded_block_parts(&record.content)?.sum,
            _ => return None,
        };
        Some(Noted {
            name: record.name,
            sum,
            whole,
            parent: record.parent,
        })
    }

    /// Whether nothing is lost if another one is there in place of this one: it is the same, or
    /// the blinded one of this whole one.
    fn is_said_by(&self, other: &Noted) -> bool {
        if other.name == self.name {
            return other.sum == self.sum;
        }
        whole_name(&other.name) == self.name && other.whole == self.sum
    }
}

/// Whether a blinded block or envelope is that of a whole one.
pub fn stands_for(blinded: &Record, whole: &Record) -> bool {
    match (Noted::of(blinded), Noted::of(whole)) {
        (Some(blinded), Some(whole)) => blinded.name != whole.name && whole.is_said_by(&blinded),
        _ => false,
    }
}

/// The name that the whole block or envelope has, if this is a blinded one, and else its own.
fn whole_name(name: &Name) -> Name {
    match name.kind {
        Kind::Blinded => Name::of_block(Kind::Envelope, name.slot, name.root),
        Kind::BlindedBlock => Name::of_block(Kind::Block, name.slot, name.root),
        _ => *name,
    }
}

/// A large record, compressed.
struct Large {
    name: Name,
    size: usize,
    body: Vec<u8>,
}

/// A pack that is being made, record by record, so that not all of them have to be in memory at
/// once.
pub struct Maker {
    window: u64,
    noted: Vec<Noted>,
    small: Vec<Record>,
    large: Vec<Large>,
    /// How many bytes these two have.
    held: usize,
}

fn order(name: &Name) -> (u8, u64, Root) {
    (name.kind.number(), name.slot, name.root)
}

/// The table and the groups of a pack.
struct Parts {
    groups: Vec<u8>,
    rows: Vec<u8>,
    bodies: Vec<Vec<u8>>,
}

impl Parts {
    fn add_row(&mut self, name: &Name, size: usize) {
        self.rows.extend_from_slice(&name.slot.to_le_bytes());
        self.rows.extend_from_slice(&name.root);
        self.rows.extend_from_slice(&(size as u64).to_le_bytes());
    }

    fn add_group(&mut self, kind: Kind, records: u64, body: Vec<u8>) {
        self.groups
            .extend_from_slice(&(kind.number() as u64).to_le_bytes());
        self.groups.extend_from_slice(&records.to_le_bytes());
        self.groups
            .extend_from_slice(&(body.len() as u64).to_le_bytes());
        self.groups.extend_from_slice(&sha256(&body));
        self.bodies.push(body);
    }
}

impl Maker {
    pub fn new(window: u64) -> Maker {
        Maker {
            window,
            noted: Vec::new(),
            small: Vec::new(),
            large: Vec::new(),
            held: 0,
        }
    }

    /// The names of all records in it.
    pub fn names(&self) -> Vec<Name> {
        let mut names = Vec::with_capacity(self.noted.len());
        for noted in &self.noted {
            names.push(noted.name);
        }
        names
    }

    /// Whether it has this record, or a blinded one of it. `None` if it has neither, and
    /// `Some(false)` if it has another one by that name.
    pub fn has(&self, record: &Record) -> Option<bool> {
        let new = Noted::of(record)?;
        let mut is_other = None;
        for noted in &self.noted {
            if new.is_said_by(noted) {
                return Some(true);
            }
            if noted.name == new.name {
                is_other = Some(false);
            }
        }
        is_other
    }

    /// Adds a record. The whole block or envelope goes if a blinded one of it comes. `false` if
    /// it can't be in this pack, if there is one by that name, or if there is no room for it.
    /// Then nothing changes.
    pub fn add(&mut self, record: Record) -> bool {
        let Some(noted) = Noted::of(&record) else {
            return false;
        };
        let name = record.name;
        let is_there = self.noted.iter().any(|other| other.name == name);
        if name.pack() != Some(pack_name(self.window))
            || is_there
            || self.noted.len() as u64 >= MOST_ROWS
        {
            return false;
        }
        let size = record.content.len();
        let left = MOST_HELD.saturating_sub(self.held);
        if size <= MOST_SHARED {
            if size > left {
                return false;
            }
            self.held = self.held.saturating_add(size);
            self.small.push(record);
        } else {
            if left == 0 {
                return false;
            }
            let body = compress_well(&record.content);
            if body.len() > left {
                return false;
            }
            self.held = self.held.saturating_add(body.len());
            self.large.push(Large { name, size, body });
        }
        if whole_name(&name) != name {
            self.drop_whole(&noted);
        }
        self.noted.push(noted);
        true
    }

    /// Drops the whole block or envelope of a blinded one, if it is here and the same.
    fn drop_whole(&mut self, blinded: &Noted) {
        let name = whole_name(&blinded.name);
        let is_same = |other: &Noted| other.name == name && other.sum == blinded.whole;
        if !self.noted.iter().any(is_same) {
            return;
        }
        self.noted.retain(|other| other.name != name);
        self.small.retain(|record| record.name != name);
        self.large.retain(|large| large.name != name);
        let mut held = 0usize;
        for record in &self.small {
            held = held.saturating_add(record.content.len());
        }
        for large in &self.large {
            held = held.saturating_add(large.body.len());
        }
        self.held = held;
    }

    /// The pack. Whatever order the records came in, it is the same. `None` if there are none, or
    /// if they don't all come back from it as they are: then they have to stay where they are.
    pub fn finish(self) -> Option<Record> {
        let Maker {
            window,
            noted,
            mut small,
            mut large,
            held,
        } = self;
        small.sort_unstable_by_key(|record| order(&record.name));
        large.sort_unstable_by_key(|large| order(&large.name));
        let mut parts = Parts {
            groups: Vec::new(),
            rows: Vec::new(),
            bodies: Vec::new(),
        };
        let mut contents = Vec::new();
        let mut count = 0u64;
        let mut last = None;
        for record in small {
            let (kind, size) = (record.name.kind, record.content.len());
            if let Some(last) = last
                && (last != kind || contents.len().saturating_add(size) > MOST_GROUP)
            {
                parts.add_group(last, count, compress_well(&contents));
                contents.clear();
                count = 0;
            }
            parts.add_row(&record.name, size);
            contents.extend_from_slice(&record.content);
            count = count.saturating_add(1);
            last = Some(kind);
        }
        if let Some(last) = last {
            parts.add_group(last, count, compress_well(&contents));
        }
        for large in large {
            parts.add_row(&large.name, large.size);
            parts.add_group(large.name.kind, 1, large.body);
        }
        let mut content = Vec::with_capacity(held.saturating_add(1 << 14));
        content.extend_from_slice(&(parts.bodies.len() as u64).to_le_bytes());
        content.extend_from_slice(&(noted.len() as u64).to_le_bytes());
        content.extend_from_slice(&parts.groups);
        content.extend_from_slice(&parts.rows);
        for body in parts.bodies {
            content.extend_from_slice(&body);
        }
        let pack = Record::plain(pack_name(window), content);
        // Their own files go once the pack is on the disk, so this is looked at before.
        gives_back(&pack, &noted).then_some(pack)
    }
}

/// Whether a pack has just these records, by the SHA-256 of their contents. It has one group in
/// memory at a time.
fn gives_back(pack: &Record, noted: &[Noted]) -> bool {
    let Ok(table) = Pack::of(pack) else {
        return false;
    };
    let mut found = 0usize;
    for group in 0..table.groups.len() {
        let Ok(records) = table.records_in(group, &pack.content) else {
            return false;
        };
        for record in &records {
            let sum = sha256(&record.content);
            let mut is_same = false;
            for noted in noted {
                if noted.name == record.name {
                    is_same = noted.sum == sum && noted.parent == record.parent;
                }
            }
            if !is_same {
                return false;
            }
            found = found.saturating_add(1);
        }
    }
    found > 0 && found == noted.len()
}

/// Checks the groups in the content of a file whose table is right.
pub(crate) fn check_groups(name: &Name, content: &[u8]) -> Result<(), Fault> {
    let table = pack_table(content);
    let pack = Pack::parse(name.number, table)?;
    let mut end = table.len();
    for (place, group) in pack.groups.iter().enumerate() {
        let bytes = pack.bytes_of(place, content)?;
        if sha256(bytes) != group.sum {
            return Err(Fault::Checksum);
        }
        end = end.saturating_add(bytes.len());
    }
    if end == content.len() {
        Ok(())
    } else {
        Err(Fault::Length)
    }
}
