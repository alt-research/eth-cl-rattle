// Compressing with a longer search, for what is written once and then stays.

use crate::compress::{put_copy, put_length, put_literal, word_at};

/// A copy's offset has two bytes, so it reaches back so far.
const FAR: usize = (1 << 16) - 1;

const TABLE_BITS: u32 = 16;

/// So many earlier places are looked at, the newest first.
const TRIES: usize = 32;

/// No literal is longer.
const MOST_LITERAL: usize = 1 << 16;

/// Where words were seen, each place plus one.
struct Places {
    /// The last place of a word with each hash.
    last: Vec<usize>,
    /// For each of the last `FAR + 1` places, the one before it with the same hash. A later place
    /// takes the entry of the one that no copy reaches any more, so it takes no more memory for a
    /// large message.
    before: Vec<usize>,
}

fn slot_of(word: u32) -> usize {
    (word.wrapping_mul(0x1e35_a7bd) >> (32 - TABLE_BITS)) as usize
}

/// A copy, which takes two bytes instead of three if it is short and from near.
fn put_short_copy(out: &mut Vec<u8>, offset: usize, size: usize) {
    let more = size.saturating_sub(4);
    if size >= 4 && more < 8 && offset < 1 << 11 {
        out.push((offset >> 8 << 5) as u8 | (more << 2) as u8 | 1);
        out.push(offset as u8);
    } else {
        put_copy(out, offset, size);
    }
}

/// How many bytes from two places on are the same.
fn common(input: &[u8], from: usize, at: usize) -> usize {
    let Some(rest) = input.get(at..) else {
        return 0;
    };
    let mut size = 0usize;
    for byte in rest {
        if input.get(from.saturating_add(size)) != Some(byte) {
            return size;
        }
        size = size.saturating_add(1);
    }
    size
}

impl Places {
    fn new() -> Places {
        Places {
            last: vec![0usize; 1 << TABLE_BITS],
            before: vec![0usize; FAR + 1],
        }
    }

    /// Notes the next place.
    fn add(&mut self, input: &[u8], at: usize) {
        let mut before = 0;
        if let Some(word) = word_at(input, at)
            && let Some(last) = self.last.get_mut(slot_of(word))
        {
            before = *last;
            *last = at.saturating_add(1);
        }
        if let Some(entry) = self.before.get_mut(at & FAR) {
            *entry = before;
        }
    }

    /// The longest repeat of what begins at a place: where it was before, and its size.
    fn longest(&self, input: &[u8], at: usize) -> (usize, usize) {
        let mut best = (0, 0);
        let Some(word) = word_at(input, at) else {
            return best;
        };
        let mut next = self.last.get(slot_of(word)).copied().unwrap_or(0);
        for _ in 0..TRIES {
            let from = next.saturating_sub(1);
            if next == 0 || at.saturating_sub(from) > FAR {
                break;
            }
            let size = common(input, from, at);
            if size > best.1 {
                best = (from, size);
            }
            next = self.before.get(from & FAR).copied().unwrap_or(0);
        }
        best
    }
}

/// Compresses a message as `compress` does, only slower and smaller. It has to be shorter than
/// 2 to the 32 bytes.
pub fn compress_well(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_length(&mut out, input.len());
    let mut places = Places::new();
    let mut literal = Vec::new();
    let mut at = 0usize;
    while let Some(byte) = input.get(at) {
        let (from, size) = places.longest(input, at);
        places.add(input, at);
        let offset = at.saturating_sub(from);
        // A copy takes two or three bytes, and one more if it splits a literal.
        let is_worth = size >= 5 || size == 4 && offset < 1 << 11;
        // If a longer one begins at the next byte, that is better.
        if !is_worth || places.longest(input, at.saturating_add(1)).1 > size.saturating_add(1) {
            if literal.len() >= MOST_LITERAL {
                put_literal(&mut out, &literal);
                literal.clear();
            }
            literal.push(*byte);
            at = at.saturating_add(1);
            continue;
        }
        put_literal(&mut out, &literal);
        literal.clear();
        put_short_copy(&mut out, offset, size);
        for next in at.saturating_add(1)..at.saturating_add(size) {
            places.add(input, next);
        }
        at = at.saturating_add(size);
    }
    put_literal(&mut out, &literal);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A long message goes through the entries for the places before many times.
    #[test]
    fn a_longer_repeat_is_found_behind_a_newer_one() {
        let mut state = 1u64;
        for newer in [65_535, 65_536, 65_537, 196_606, 196_607, 196_608, 300_000] {
            let mut input = Vec::new();
            while input.len() < newer {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                input.push((state >> 56) as u8);
            }
            let older = newer - 5_000;
            input.extend_from_within(older..older + 8);
            input.extend_from_within(..50);
            let at = input.len();
            input.extend_from_within(older..older + 100);
            let mut places = Places::new();
            for place in 0..at {
                places.add(&input, place);
            }
            assert_eq!(places.longest(&input, at), (older, 100), "{newer}");
        }
    }
}
