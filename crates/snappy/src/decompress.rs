// Decompressing.

/// Why something can't be decompressed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnappyError {
    /// The length that it starts with is no 32-bit number.
    BadLength,
    /// It would be longer than the caller allows.
    TooLong,
    /// It ends within an element.
    Truncated,
    /// A copy starts before the output does.
    BadOffset,
    /// There is more output, or less, than the length says.
    WrongLength,
}

/// The length that the output is going to have, and the elements.
fn read_length(input: &[u8]) -> Result<(usize, &[u8]), SnappyError> {
    let mut length: u64 = 0;
    let mut i = 0;
    while i < 5 {
        if i >= input.len() {
            return Err(SnappyError::Truncated);
        }
        length |= ((input[i] & 0x7f) as u64) << (7 * i);
        if input[i] < 0x80 {
            if length > u32::MAX as u64 {
                return Err(SnappyError::BadLength);
            }
            return Ok((length as usize, &input[i + 1..]));
        }
        i += 1;
    }
    Err(SnappyError::BadLength)
}

/// The length of the output that a message claims to have.
pub fn decompressed_length(input: &[u8]) -> Result<usize, SnappyError> {
    let (length, _) = read_length(input)?;
    Ok(length)
}

/// A little-endian number.
fn number(bytes: &[u8]) -> usize {
    let mut number = 0;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        number = number << 8 | bytes[i] as usize;
    }
    number
}

/// Decompresses a message of at most `limit` bytes.
pub fn decompress(input: &[u8], limit: usize) -> Result<Vec<u8>, SnappyError> {
    let (length, mut rest) = read_length(input)?;
    if length > limit {
        return Err(SnappyError::TooLong);
    }
    // Each byte of input gives at most 64 of output.
    let mut out: Vec<u8> = Vec::with_capacity(length.min(input.len().saturating_mul(64)));
    while let Some((&tag, after)) = rest.split_first() {
        let tag = tag as usize;
        let width = match tag & 3 {
            0 => (tag >> 2).saturating_sub(59),
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let Some((bytes, after)) = after.split_at_checked(width) else {
            return Err(SnappyError::Truncated);
        };
        rest = after;
        if tag & 3 == 0 {
            // One less than the number of bytes that follow.
            let last = if width == 0 { tag >> 2 } else { number(bytes) };
            if last >= rest.len() {
                return Err(SnappyError::Truncated);
            }
            let size = last + 1;
            if length - out.len() < size {
                return Err(SnappyError::WrongLength);
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size..];
            continue;
        }
        let (size, offset) = if tag & 3 == 1 {
            ((tag >> 2 & 7) + 4, (tag >> 5) << 8 | number(bytes))
        } else {
            ((tag >> 2) + 1, number(bytes))
        };
        if offset == 0 || offset > out.len() {
            return Err(SnappyError::BadOffset);
        }
        if length - out.len() < size {
            return Err(SnappyError::WrongLength);
        }
        let start = out.len() - offset;
        if offset >= size {
            out.extend_from_within(start..start + size);
        } else {
            // The copy overlaps what it writes.
            let mut i = 0;
            while i < size {
                out.push(out[start + i]);
                i += 1;
            }
        }
    }
    if out.len() != length {
        return Err(SnappyError::WrongLength);
    }
    Ok(out)
}
