// Old, final blocks and blinded payloads in one file for each 64 slots. A disk gives each file
// whole blocks of 4 KiB, so a file of its own for a block of 1.4 KB takes three times as much
// as the block. And neighbours have a lot in common, which Snappy finds if they are compressed
// together. A pack is written about once, so it takes the time for a longer search. After the
// head that all records have come a table and the groups:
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
// and one record can be read and checked with only the group that it is in.

use crate::names::{Kind, Name, Root};
use crate::record::{Fault, HEAD, Record, block_place, check_head, number_at, root_at};
use hashes::sha256;
use snappy::{compress_well, decompress};

/// How many slots a pack is for.
pub const PACK_SLOTS: u64 = 64;

/// A larger record stays in a file of its own, where the last 4 KiB matter less.
pub const MOST_PACKED: usize = 1 << 16;

/// A group has at most so many bytes before it is compressed. All of it is decompressed for
/// one record, which takes about a millisecond at most.
pub const MOST_GROUP: usize = 1 << 20;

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

/// The rows of a group while a pack is made, and its bytes.
struct Packing {
    rows: Vec<u8>,
    groups: u64,
    bodies: Vec<u8>,
}

impl Packing {
    fn close(&mut self, kind: Kind, count: u64, contents: &[u8]) {
        let body = compress_well(contents);
        self.rows
            .extend_from_slice(&(kind.number() as u64).to_le_bytes());
        self.rows.extend_from_slice(&count.to_le_bytes());
        self.rows
            .extend_from_slice(&(body.len() as u64).to_le_bytes());
        self.rows.extend_from_slice(&sha256(&body));
        self.groups = self.groups.saturating_add(1);
        self.bodies.extend_from_slice(&body);
    }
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
            let kind = if kind == Kind::Block.number() as u64 {
                Kind::Block
            } else if kind == Kind::Blinded.number() as u64 {
                Kind::Blinded
            } else {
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
            _ => [0; 32],
        };
        Some(Record {
            name: *name,
            parent,
            content,
        })
    }

    /// All records of a pack that was read whole.
    pub fn records(pack: &Record) -> Result<Vec<Record>, Fault> {
        let table = Pack::parse(pack.name.number, pack_table(&pack.content))?;
        let mut records = Vec::with_capacity(table.entries.len());
        let mut opened = usize::MAX;
        let mut contents = Vec::new();
        for entry in &table.entries {
            if entry.group != opened {
                contents = table.open(entry.group, table.bytes_of(entry.group, &pack.content)?)?;
                opened = entry.group;
            }
            match table.record(&entry.name, &contents) {
                Some(record) => records.push(record),
                None => return Err(Fault::Format),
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

    /// Puts records of a window into a pack. `None` if one of them can't be in it, or is there
    /// twice, or if they don't all come back from the pack as they are: then they have to stay
    /// where they are.
    pub fn make(window: u64, mut records: Vec<Record>) -> Option<Record> {
        records.sort_unstable_by_key(|record| {
            (
                record.name.kind.number(),
                record.name.slot,
                record.name.root,
            )
        });
        let mut packing = Packing {
            rows: Vec::new(),
            groups: 0,
            bodies: Vec::new(),
        };
        let mut rows = Vec::new();
        let mut contents = Vec::new();
        let mut count = 0u64;
        let mut last: Option<Name> = None;
        for record in &records {
            let name = record.name;
            let size = record.content.len();
            let is_right =
                name.pack() == Some(pack_name(window)) && size <= MOST_PACKED && last != Some(name);
            if !is_right {
                return None;
            }
            if let Some(last) = last
                && (last.kind != name.kind || contents.len().saturating_add(size) > MOST_GROUP)
            {
                packing.close(last.kind, count, &contents);
                contents.clear();
                count = 0;
            }
            rows.extend_from_slice(&name.slot.to_le_bytes());
            rows.extend_from_slice(&name.root);
            rows.extend_from_slice(&(size as u64).to_le_bytes());
            contents.extend_from_slice(&record.content);
            count = count.saturating_add(1);
            last = Some(name);
        }
        packing.close(last?.kind, count, &contents);
        let mut content = Vec::new();
        content.extend_from_slice(&packing.groups.to_le_bytes());
        content.extend_from_slice(&(records.len() as u64).to_le_bytes());
        content.extend_from_slice(&packing.rows);
        content.extend_from_slice(&rows);
        content.extend_from_slice(&packing.bodies);
        let pack = Record::plain(pack_name(window), content);
        // Their own files go once the pack is on the disk, so this is looked at before.
        let is_whole = Pack::records(&pack).is_ok_and(|others| others == records);
        is_whole.then_some(pack)
    }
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
