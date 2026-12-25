// Compressing.

/// Matches are looked for within blocks of this size.
const BLOCK: usize = 1 << 16;

const TABLE_BITS: u32 = 14;

/// The four bytes from `at` on, if there are as many.
pub(crate) fn word_at(input: &[u8], at: usize) -> Option<u32> {
    let (word, _) = input.get(at..)?.split_first_chunk::<4>()?;
    Some(u32::from_le_bytes(*word))
}

pub(crate) fn put_literal(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let last = bytes.len() - 1;
    if last < 60 {
        out.push((last << 2) as u8);
    } else if last < 1 << 8 {
        out.push(60 << 2);
        out.push(last as u8);
    } else {
        // Nobody has a longer one than 2 to the 16.
        out.push(61 << 2);
        out.push(last as u8);
        out.push((last >> 8) as u8);
    }
    out.extend_from_slice(bytes);
}

pub(crate) fn put_copy(out: &mut Vec<u8>, offset: usize, size: usize) {
    let mut left = size;
    while left > 0 {
        let part = left.min(64);
        let more = part.saturating_sub(4);
        if part >= 4 && more < 8 && offset < 1 << 11 {
            // A short one from near takes two bytes.
            out.push((offset >> 8 << 5) as u8 | (more << 2) as u8 | 1);
            out.push(offset as u8);
            left -= part;
            continue;
        }
        out.push(((part - 1) << 2) as u8 | 2);
        out.push(offset as u8);
        out.push((offset >> 8) as u8);
        left -= part;
    }
}

/// What a message starts with.
pub(crate) fn put_length(out: &mut Vec<u8>, length: usize) {
    let mut length = length as u32;
    while length >= 0x80 {
        out.push(length as u8 | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
}

/// Compresses a message, which has to be shorter than 2 to the 32 bytes.
pub fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_length(&mut out, input.len());
    let mut start = 0;
    while start < input.len() {
        let end = input.len().min(start + BLOCK);
        compress_block(&input[start..end], &mut out);
        start = end;
    }
    out
}

fn compress_block(block: &[u8], out: &mut Vec<u8>) {
    // Where a word with each hash was last seen, plus one.
    let mut seen = vec![0usize; 1 << TABLE_BITS];
    let mut written = 0;
    let mut at = 0;
    while let Some((word, _)) = block[at..].split_first_chunk::<4>() {
        let word = u32::from_le_bytes(*word);
        let place = (word.wrapping_mul(0x1e35_a7bd) >> (32 - TABLE_BITS)) as usize;
        let before = seen[place];
        seen[place] = at + 1;
        if before == 0 || word_at(block, before - 1) != Some(word) {
            at += 1;
            continue;
        }
        let from = before - 1;
        let mut size = 4;
        while at + size < block.len() && block[from + size] == block[at + size] {
            size += 1;
        }
        put_literal(out, &block[written..at]);
        put_copy(out, at - from, size);
        at += size;
        written = at;
    }
    put_literal(out, &block[written..]);
}
