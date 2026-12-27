// The columns of one block that were saved together. They are in one file, since a disk takes
// about as long to bring a small file to an end as a large one: 128 files take thirty times
// as long. After the head that all records have come a table and the columns, in the order of
// their numbers:
//
//      0 16  which columns there are, with a bit for each
//     16 40  for each, how many bytes it has and their SHA-256
//            the columns, which are SSZ
//
// The checksum in the head is only that of the table. So one column can be read and checked
// without the others.

use crate::names::{Kind, Name, Root};
use crate::record::{Fault, HEAD, Record, check_head, number_at, root_at};
use hashes::sha256;

/// A name has room for the numbers below this one.
const MOST: u64 = 128;

const MASK: usize = 16;
const ROW: usize = 8 + 32;

/// The bit that stands for a column, or none if there can't be such a column.
pub(crate) fn bit_of(column: u64) -> u128 {
    if column < MOST {
        1u128.wrapping_shl(column as u32)
    } else {
        0
    }
}

/// Which columns these are, with a bit for each. `None` if one is there twice, or if there can't
/// be such a column.
pub(crate) fn mask_of(columns: &[(u64, Vec<u8>)]) -> Option<u128> {
    let mut mask = 0;
    for (column, _) in columns {
        let bit = bit_of(*column);
        if bit == 0 || mask & bit != 0 {
            return None;
        }
        mask |= bit;
    }
    Some(mask)
}

/// How long the table for some columns is.
pub(crate) fn table_size(columns: u128) -> usize {
    let count = columns.count_ones() as usize;
    count.saturating_mul(ROW).saturating_add(MASK)
}

/// The part of the content that the checksum in the head is of.
pub(crate) fn table(content: &[u8]) -> &[u8] {
    match content.split_first_chunk::<MASK>() {
        Some((mask, _)) => {
            let size = table_size(u128::from_le_bytes(*mask));
            content.get(..size).unwrap_or(content)
        }
        None => content,
    }
}

/// Where a column is in its file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Part {
    pub offset: u64,
    pub size: u64,
    sum: [u8; 32],
}

impl Part {
    /// How many bytes at the start of a file with columns `Part::find` needs.
    pub fn start(name: &Name) -> u64 {
        table_size(name.columns).saturating_add(HEAD) as u64
    }

    /// Looks for a column in the first bytes of the file that has it.
    pub fn find(name: &Name, start: &[u8], column: u64) -> Result<Part, Fault> {
        let Some((head, table)) = start.split_first_chunk::<HEAD>() else {
            return Err(Fault::Length);
        };
        check_head(name, head, table)?;
        match parts(name.columns, table)?
            .into_iter()
            .find(|(number, _)| *number == column)
        {
            Some((_, part)) => Ok(part),
            None => Err(Fault::Name),
        }
    }

    /// The same column in a file where all is so many bytes later.
    pub(crate) fn moved(mut self, later: u64) -> Part {
        self.offset = self.offset.saturating_add(later);
        self
    }

    /// Whether these are the bytes of the column.
    pub fn is_whole(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && sha256(bytes) == self.sum
    }
}

/// Where each column is, by a table that has to be that of these columns.
pub(crate) fn parts(columns: u128, table: &[u8]) -> Result<Vec<(u64, Part)>, Fault> {
    let Some((mask, mut rows)) = table.split_first_chunk::<MASK>() else {
        return Err(Fault::Length);
    };
    if u128::from_le_bytes(*mask) != columns {
        return Err(Fault::Name);
    }
    let mut parts = Vec::new();
    let mut offset = table_size(columns).saturating_add(HEAD) as u64;
    for column in 0..MOST {
        if columns & bit_of(column) == 0 {
            continue;
        }
        let Some((row, after)) = rows.split_first_chunk::<ROW>() else {
            return Err(Fault::Length);
        };
        let (Some(size), Some(sum)) = (number_at(row, 0), root_at(row, 8)) else {
            return Err(Fault::Length);
        };
        parts.push((column, Part { offset, size, sum }));
        offset = offset.saturating_add(size);
        rows = after;
    }
    Ok(parts)
}

/// The columns in the content of a record, which was checked when it was read.
pub(crate) fn slices<'a>(name: &Name, content: &'a [u8]) -> Result<Vec<(u64, &'a [u8])>, Fault> {
    let mut slices = Vec::new();
    let mut end = table_size(name.columns) as u64;
    for (column, part) in parts(name.columns, content)? {
        // The offsets count from the start of the file.
        let first = part.offset.saturating_sub(HEAD as u64);
        end = first.saturating_add(part.size);
        match content.get(first as usize..end as usize) {
            Some(bytes) => slices.push((column, bytes)),
            None => return Err(Fault::Checksum),
        }
    }
    if end == content.len() as u64 {
        Ok(slices)
    } else {
        Err(Fault::Length)
    }
}

/// Checks all columns in the content of a file whose table is right.
pub(crate) fn check_columns(name: &Name, content: &[u8]) -> Result<(), Fault> {
    let slices = slices(name, content)?;
    for ((_, part), (_, bytes)) in parts(name.columns, content)?.iter().zip(&slices) {
        if !part.is_whole(bytes) {
            return Err(Fault::Checksum);
        }
    }
    Ok(())
}

impl Record {
    /// One of the columns in a record of several.
    pub fn one_column(&self, column: u64) -> Option<&[u8]> {
        let (_, part) = parts(self.name.columns, &self.content)
            .ok()?
            .into_iter()
            .find(|(number, _)| *number == column)?;
        // The offsets count from the start of the file.
        let first = part.offset.saturating_sub(HEAD as u64);
        let end = first.saturating_add(part.size);
        self.content.get(first as usize..end as usize)
    }

    /// All columns in a record of one or several, with their numbers. `None` if it has none.
    pub fn all_columns(&self) -> Option<Vec<(u64, &[u8])>> {
        match self.name.kind {
            Kind::Columns => slices(&self.name, &self.content).ok(),
            Kind::Column => Some(vec![(self.name.number, &self.content[..])]),
            _ => None,
        }
    }

    /// Data columns in SSZ with their numbers, all of one block, with its slot and root.
    /// `None` if there are none, if one is there twice, or if there can't be such a column.
    pub fn columns(slot: u64, block: Root, mut columns: Vec<(u64, Vec<u8>)>) -> Option<Record> {
        columns.sort_by_key(|(column, _)| *column);
        let mask = mask_of(&columns)?;
        if mask == 0 {
            return None;
        }
        let mut size = 0usize;
        for (_, ssz) in &columns {
            size = size.saturating_add(ssz.len());
        }
        let mut content = Vec::with_capacity(size.saturating_add(table_size(mask)));
        content.extend_from_slice(&mask.to_le_bytes());
        for (_, ssz) in &columns {
            content.extend_from_slice(&(ssz.len() as u64).to_le_bytes());
            content.extend_from_slice(&sha256(ssz));
        }
        for (_, ssz) in &columns {
            content.extend_from_slice(ssz);
        }
        let mut name = Name::of_block(Kind::Columns, slot, block);
        name.columns = mask;
        Some(Record::plain(name, content))
    }
}
