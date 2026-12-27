// Old data columns in one file for each 64 slots, as `pack.rs` has old blocks. Each column is
// compressed by itself, in Snappy's raw format: most of it is the data of rollups, and those of
// one block have little in common. So one column can be read and checked alone. After the head
// that all records have come a table and a part for each block:
//
//      0  8  how many blocks there are
//      8 64  for each: its slot, its root, which columns there are, with a bit for each, and how
//            many bytes its part has
//            the parts, which are like the content of a file with the columns of one block, as
//            `columns.rs` has it, but with compressed columns
//
// The checksum in the head is only that of the table, and each part has those of its columns.

use crate::columns::{
    Part, bit_of, check_columns, mask_of, parts, slices, table_size as rows_size,
};
use crate::names::{Kind, Name, Root};
use crate::pack::window_of;
use crate::record::{Fault, HEAD, Record, check_head, number_at, root_at};
use snappy::{compress, decompress};

/// No table has more rows, even if there are many forks.
const MOST_ROWS: u64 = 1 << 12;

const COUNT: usize = 8;
const ROW: usize = 8 + 32 + 16 + 8;

/// No column is longer: one has 2 KiB for each blob, and no block has more than 4,096 of them.
const MOST_COLUMN: usize = 1 << 24;

fn table_size(blocks: u64) -> Option<usize> {
    if blocks > MOST_ROWS {
        return None;
    }
    Some((blocks as usize).saturating_mul(ROW).saturating_add(COUNT))
}

/// The part of the content that the checksum in the head is of.
pub(crate) fn column_pack_table(content: &[u8]) -> &[u8] {
    let size = match number_at(content, 0) {
        Some(blocks) => table_size(blocks),
        None => None,
    };
    match size {
        Some(size) => content.get(..size).unwrap_or(content),
        None => content,
    }
}

/// The columns of a block in a pack.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Section {
    /// The block, and which columns there are, as in the name of a file with several columns.
    name: Name,
    /// Where they are in the pack, and how many bytes they have there.
    offset: u64,
    size: u64,
}

impl Section {
    /// Where the rows for its columns are, and how many bytes they have.
    pub fn rows(&self) -> (u64, u64) {
        (self.offset, rows_size(self.name.columns) as u64)
    }

    /// Where a column is in the pack, by those rows.
    pub fn find(&self, rows: &[u8], column: u64) -> Option<Part> {
        let (_, part) = parts(self.name.columns, rows)
            .ok()?
            .into_iter()
            .find(|(number, _)| *number == column)?;
        Some(part.moved(self.offset.saturating_sub(HEAD as u64)))
    }
}

/// The columns of a block in SSZ that have no file yet, in the order of their numbers.
#[derive(Clone, PartialEq, Debug)]
pub struct Loose {
    slot: u64,
    block: Root,
    columns: Vec<(u64, Vec<u8>)>,
}

impl Loose {
    /// `None` if there are none, if one is there twice, or if there can't be such a column.
    pub fn new(slot: u64, block: Root, mut columns: Vec<(u64, Vec<u8>)>) -> Option<Loose> {
        columns.sort_by_key(|(column, _)| *column);
        if mask_of(&columns)? == 0 {
            return None;
        }
        Some(Loose {
            slot,
            block,
            columns,
        })
    }

    /// The pack that they belong into.
    pub fn pack(&self) -> Name {
        Name::numbered(Kind::ColumnPack, window_of(self.slot))
    }

    /// A file of their own for them.
    pub fn record(self) -> Option<Record> {
        Record::columns(self.slot, self.block, self.columns)
    }
}

/// The compressed columns of a block, in the order of their numbers.
#[derive(Clone, PartialEq, Debug)]
pub struct Packed {
    pub slot: u64,
    pub block: Root,
    pub columns: Vec<(u64, Vec<u8>)>,
}

impl Packed {
    /// The name that a file with these columns would have.
    pub fn name(&self) -> Name {
        let mut columns = 0;
        for (column, _) in &self.columns {
            columns |= bit_of(*column);
        }
        Name::of_columns(self.slot, self.block, columns)
    }
}

/// What is in a pack of columns, as its table says.
pub struct ColumnPack {
    sections: Vec<Section>,
}

/// A column in SSZ, from its bytes in a pack, which were checked.
pub fn unpack_column(packed: &[u8]) -> Option<Vec<u8>> {
    decompress(packed, MOST_COLUMN).ok()
}

/// Compresses a column. `None` if it wouldn't come back as it is.
fn pack_column(ssz: &[u8]) -> Option<Vec<u8>> {
    if ssz.len() > MOST_COLUMN {
        return None;
    }
    let packed = compress(ssz);
    let is_right = unpack_column(&packed).is_some_and(|other| other[..] == *ssz);
    is_right.then_some(packed)
}

impl ColumnPack {
    /// How many bytes at the start of a file tell where its table ends.
    pub const START: u64 = (HEAD + COUNT) as u64;

    /// Where the table ends, by those bytes. `None` if there can't be such a table.
    pub fn table_end(start: &[u8]) -> Option<u64> {
        let size = table_size(number_at(start, HEAD)?)?;
        Some(size.saturating_add(HEAD) as u64)
    }

    /// Reads the table at the start of a file, up to its end.
    pub fn read(name: &Name, start: &[u8]) -> Result<ColumnPack, Fault> {
        let Some((head, table)) = start.split_first_chunk::<HEAD>() else {
            return Err(Fault::Length);
        };
        check_head(name, head, table)?;
        ColumnPack::parse(name.number, table)
    }

    fn parse(window: u64, table: &[u8]) -> Result<ColumnPack, Fault> {
        let Some(blocks) = number_at(table, 0) else {
            return Err(Fault::Length);
        };
        if table_size(blocks) != Some(table.len()) {
            return Err(Fault::Length);
        }
        let mut sections = Vec::new();
        let mut offset = table.len().saturating_add(HEAD) as u64;
        let mut row = COUNT;
        for _ in 0..blocks as usize {
            let (Some(slot), Some(root), Some(low), Some(high), Some(size)) = (
                number_at(table, row),
                root_at(table, row.saturating_add(8)),
                number_at(table, row.saturating_add(40)),
                number_at(table, row.saturating_add(48)),
                number_at(table, row.saturating_add(56)),
            ) else {
                return Err(Fault::Length);
            };
            if window_of(slot) != window {
                return Err(Fault::Name);
            }
            let columns = (high as u128).wrapping_shl(64) | low as u128;
            sections.push(Section {
                name: Name::of_columns(slot, root, columns),
                offset,
                size,
            });
            offset = offset.saturating_add(size);
            row = row.saturating_add(ROW);
        }
        Ok(ColumnPack { sections })
    }

    /// Which columns of which blocks are in it, as the names of files with those columns.
    pub fn names(&self) -> Vec<Name> {
        let mut names = Vec::with_capacity(self.sections.len());
        for section in &self.sections {
            names.push(section.name);
        }
        names
    }

    pub fn section(&self, block: &Root) -> Option<Section> {
        self.sections
            .iter()
            .find(|section| section.name.root == *block)
            .copied()
    }

    /// All that is in a pack that was read whole, and so was checked.
    pub fn blocks(pack: &Record) -> Result<Vec<Packed>, Fault> {
        let mut blocks = Vec::new();
        for (name, columns) in contents(pack.name.number, &pack.content)? {
            let mut own = Vec::with_capacity(columns.len());
            for (column, bytes) in columns {
                own.push((column, bytes.to_vec()));
            }
            blocks.push(Packed {
                slot: name.slot,
                block: name.root,
                columns: own,
            });
        }
        Ok(blocks)
    }

    /// Adds the columns of a file to those that go into a pack, and says whether any of them is
    /// new. `None` if one isn't what the pack has of it already, or if they can't be in a pack:
    /// then the file has to stay.
    pub fn add(blocks: &mut Vec<Packed>, record: &Record) -> Option<bool> {
        let columns = record.all_columns()?;
        ColumnPack::add_columns(blocks, record.name.slot, record.name.root, columns)
    }

    /// The same for columns that have no file.
    pub fn add_loose(blocks: &mut Vec<Packed>, loose: &Loose) -> Option<bool> {
        let mut columns = Vec::with_capacity(loose.columns.len());
        for (column, ssz) in &loose.columns {
            columns.push((*column, &ssz[..]));
        }
        ColumnPack::add_columns(blocks, loose.slot, loose.block, columns)
    }

    fn add_columns(
        blocks: &mut Vec<Packed>,
        slot: u64,
        root: Root,
        columns: Vec<(u64, &[u8])>,
    ) -> Option<bool> {
        let mut place = blocks.len();
        for (index, block) in blocks.iter().enumerate() {
            if block.block == root {
                place = index;
            }
        }
        let mut new = Vec::new();
        for (column, ssz) in columns {
            let there = match blocks.get(place) {
                Some(block) => block.columns.iter().find(|(other, _)| *other == column),
                None => None,
            };
            match there {
                // Another file had it too, or a crash came before this one was gone.
                Some((_, packed)) => {
                    if unpack_column(packed)?[..] != *ssz {
                        return None;
                    }
                }
                None => new.push((column, pack_column(ssz)?)),
            }
        }
        let has_new = !new.is_empty();
        match blocks.get_mut(place) {
            Some(block) => {
                block.columns.append(&mut new);
                block.columns.sort_by_key(|(column, _)| *column);
            }
            None => blocks.push(Packed {
                slot,
                block: root,
                columns: new,
            }),
        }
        Some(has_new)
    }

    /// Makes the pack of a window. `None` if there is nothing to put into it, if a block isn't
    /// of the window or is there twice, or if not all would come back from the pack as it is:
    /// then all has to stay where it is.
    pub fn make(window: u64, mut blocks: Vec<Packed>) -> Option<Record> {
        blocks.sort_unstable_by_key(|block| (block.slot, block.block));
        if blocks.is_empty() || blocks.len() as u64 > MOST_ROWS {
            return None;
        }
        let mut content = Vec::new();
        content.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
        let mut sections = Vec::new();
        let mut last: Option<Root> = None;
        for block in &blocks {
            if window_of(block.slot) != window || last == Some(block.block) {
                return None;
            }
            last = Some(block.block);
            let section = Record::columns(block.slot, block.block, block.columns.clone())?;
            content.extend_from_slice(&block.slot.to_le_bytes());
            content.extend_from_slice(&block.block);
            content.extend_from_slice(&section.name.columns.to_le_bytes());
            content.extend_from_slice(&(section.content.len() as u64).to_le_bytes());
            sections.extend_from_slice(&section.content);
        }
        content.extend_from_slice(&sections);
        let pack = Record::plain(Name::numbered(Kind::ColumnPack, window), content);
        // The files go once the pack is on the disk, so this is looked at before.
        let is_right = check_sections(&pack.name, &pack.content).is_ok();
        (is_right && is_all_of(&pack, &blocks)).then_some(pack)
    }
}

/// Whether these are the blocks of a pack.
fn is_all_of(pack: &Record, blocks: &[Packed]) -> bool {
    let Ok(found) = contents(pack.name.number, &pack.content) else {
        return false;
    };
    if found.len() != blocks.len() {
        return false;
    }
    for ((name, columns), block) in found.iter().zip(blocks) {
        if name.slot != block.slot
            || name.root != block.block
            || columns.len() != block.columns.len()
        {
            return false;
        }
        for ((column, bytes), (other, wanted)) in columns.iter().zip(&block.columns) {
            if column != other || **bytes != wanted[..] {
                return false;
            }
        }
    }
    true
}

/// The blocks in the content of a pack and their columns.
#[allow(clippy::type_complexity)]
fn contents(window: u64, content: &[u8]) -> Result<Vec<(Name, Vec<(u64, &[u8])>)>, Fault> {
    let mut blocks = Vec::new();
    for (name, bytes) in sections(window, content)? {
        blocks.push((name, slices(&name, bytes)?));
    }
    Ok(blocks)
}

/// The blocks in the content of a pack, each with its part, which is like the content of a
/// file with its columns.
fn sections(window: u64, content: &[u8]) -> Result<Vec<(Name, &[u8])>, Fault> {
    let table = column_pack_table(content);
    let pack = ColumnPack::parse(window, table)?;
    let mut blocks = Vec::with_capacity(pack.sections.len());
    let mut end = table.len();
    for section in &pack.sections {
        let first = end;
        end = first.saturating_add(section.size as usize);
        let Some(bytes) = content.get(first..end) else {
            return Err(Fault::Length);
        };
        blocks.push((section.name, bytes));
    }
    if end == content.len() {
        Ok(blocks)
    } else {
        Err(Fault::Length)
    }
}

/// Checks the columns in the content of a file whose table is right.
pub(crate) fn check_sections(name: &Name, content: &[u8]) -> Result<(), Fault> {
    for (name, bytes) in sections(name.number, content)? {
        check_columns(&name, bytes)?;
    }
    Ok(())
}
