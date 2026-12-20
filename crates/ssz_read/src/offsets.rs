// Offsets, which say where the parts with no fixed size start.

use crate::fault::Fault;

/// The width of an offset.
pub const OFFSET: usize = 4;

/// Reads the offset that the input starts with, and gives the rest.
pub fn split_offset(bytes: &[u8]) -> Result<(usize, &[u8]), Fault> {
    match bytes.split_first_chunk::<OFFSET>() {
        Some((offset, rest)) => Ok((u32::from_le_bytes(*offset) as usize, rest)),
        None => Err(Fault::ScopeTooSmall),
    }
}

/// The offsets in an encoding.
pub struct Offsets<'a> {
    bytes: &'a [u8],
    starts: Vec<usize>,
}

impl<'a> Offsets<'a> {
    pub fn new(bytes: &'a [u8]) -> Offsets<'a> {
        Offsets {
            bytes,
            starts: Vec::new(),
        }
    }

    pub fn push(&mut self, start: usize) {
        self.starts.push(start);
    }

    pub fn count(&self) -> usize {
        self.starts.len()
    }

    /// Checks that the bodies follow each other from the end of the fixed part on,
    /// up to the end of the input.
    pub fn check(&self, fixed: usize) -> Result<(), Fault> {
        let Some((&first, after)) = self.starts.split_first() else {
            return Ok(());
        };
        if first != fixed {
            return Err(Fault::FirstOffset);
        }
        let mut last = first;
        for &start in after {
            if last > start {
                return Err(Fault::OffsetUnordered);
            }
            last = start;
        }
        if last > self.bytes.len() {
            return Err(Fault::OffsetPastScope);
        }
        Ok(())
    }

    /// A body. After `check`, each one is there.
    pub fn body(&self, i: usize) -> Result<&'a [u8], Fault> {
        let Some(&start) = self.starts.get(i) else {
            return Err(Fault::OffsetPastScope);
        };
        let end = match self.starts.get(i + 1) {
            Some(&end) => end,
            None => self.bytes.len(),
        };
        match self.bytes.get(start..end) {
            Some(body) => Ok(body),
            None => Err(Fault::OffsetPastScope),
        }
    }
}

/// Reads the table at the start of a list of elements with no fixed size. Its first
/// offset says how many there are. The input isn't empty.
pub fn list_offsets(bytes: &[u8], limit: Option<u64>) -> Result<Offsets<'_>, Fault> {
    let (first, _) = split_offset(bytes)?;
    if first < OFFSET {
        return Err(Fault::OffsetBelowTable);
    }
    if first % OFFSET != 0 {
        return Err(Fault::OffsetUnaligned);
    }
    if first > bytes.len() {
        return Err(Fault::OffsetPastScope);
    }
    let count = first / OFFSET;
    if over(count, limit) {
        return Err(Fault::Limit);
    }
    vector_offsets(bytes, count)
}

/// Reads the table of a vector of `count` elements with no fixed size.
pub fn vector_offsets(bytes: &[u8], count: usize) -> Result<Offsets<'_>, Fault> {
    if bytes.len() / OFFSET < count {
        return Err(Fault::ScopeTooSmall);
    }
    let mut offsets = Offsets::new(bytes);
    let mut rest = bytes;
    let mut i = 0;
    while i < count {
        let (start, after) = split_offset(rest)?;
        offsets.push(start);
        rest = after;
        i += 1;
    }
    offsets.check(OFFSET * count)?;
    Ok(offsets)
}

/// How many elements of `width` bytes the input of a list holds.
pub fn list_count(bytes: &[u8], width: usize, limit: Option<u64>) -> Result<usize, Fault> {
    if width == 0 || bytes.len() % width != 0 {
        return Err(Fault::ScopeUndivided);
    }
    let count = bytes.len() / width;
    if over(count, limit) {
        return Err(Fault::Limit);
    }
    Ok(count)
}

pub(crate) fn over(count: usize, limit: Option<u64>) -> bool {
    match limit {
        Some(limit) => count as u64 > limit,
        None => false,
    }
}
