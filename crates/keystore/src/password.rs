// The form in which EIP-2335 wants a password: NFKD, then without control
// codes, then in UTF-8.

use crate::nfkd_tables::{MARKS, PARTS, ROWS};

/// In a row of `ROWS`, the bits of the character. The others are a place in
/// `PARTS`.
const CODE_BITS: u32 = 18;
const CODE_MASK: u32 = (1 << CODE_BITS) - 1;

/// Korean syllables decompose by a rule (the Unicode Standard, section 3.12).
const SYLLABLES: u32 = 0xac00;
const SYLLABLES_END: u32 = 0xd7a4;
const LEADS: u32 = 0x1100;
const VOWELS: u32 = 0x1161;
/// One before the first of them, since there may be none.
const TAILS: u32 = 0x11a7;
const VOWEL_COUNT: u32 = 21;
const TAIL_COUNT: u32 = 28;

/// The bytes of a password that count.
pub fn normalize(password: &str) -> Vec<u8> {
    let mut letters = Vec::new();
    for letter in password.chars() {
        decompose(&mut letters, letter as u32);
    }
    order_marks(&mut letters);
    let mut out = String::new();
    for (code, _) in letters {
        if let Some(letter) = char::from_u32(code) {
            if !is_control(code) {
                out.push(letter);
            }
        }
    }
    out.into_bytes()
}

/// The control codes that ASCII and Latin-1 have, and "delete".
fn is_control(code: u32) -> bool {
    code < 0x20 || code >= 0x7f && code < 0xa0
}

/// Adds the parts of a character, each with its class.
fn decompose(letters: &mut Vec<(u32, u8)>, code: u32) {
    if code >= SYLLABLES && code < SYLLABLES_END {
        let place = code - SYLLABLES;
        let tail = place % TAIL_COUNT;
        let vowel = place / TAIL_COUNT % VOWEL_COUNT;
        let lead = place / (TAIL_COUNT * VOWEL_COUNT);
        // These come out in this order whatever is before them.
        letters.push((LEADS + lead, 0));
        letters.push((VOWELS + vowel, 0));
        if tail > 0 {
            letters.push((TAILS + tail, 0));
        }
        return;
    }
    match parts_of(code) {
        Some(parts) => {
            for part in parts {
                letters.push((*part, class_of(*part)));
            }
        }
        None => letters.push((code, class_of(code))),
    }
}

/// What a character decomposes into, if it does.
fn parts_of(code: u32) -> Option<&'static [u32]> {
    // The place of the first row that isn't before the character.
    let mut low = 0;
    let mut left = ROWS.len();
    while left > 0 {
        let half = left / 2;
        let middle = half.saturating_add(low);
        match ROWS.get(middle) {
            Some(row) if *row & CODE_MASK < code => {
                low = middle.saturating_add(1);
                left = left.saturating_sub(half).saturating_sub(1);
            }
            _ => left = half,
        }
    }
    let row = *ROWS.get(low)?;
    let next = *ROWS.get(low.saturating_add(1))?;
    if row & CODE_MASK != code {
        return None;
    }
    PARTS.get((row >> CODE_BITS) as usize..(next >> CODE_BITS) as usize)
}

/// Puts each run of marks in the order of their classes, and those of one class in the order
/// in which they came: the canonical ordering of the Unicode Standard, section 3.11. The sort
/// keeps that order, and takes time `n log n` for a run of `n`, where moving each mark to its
/// place by itself would take `n^2`.
fn order_marks(letters: &mut [(u32, u8)]) {
    let mut start = 0;
    for i in 0..letters.len() {
        if let Some((_, 0)) = letters.get(i) {
            sort_run(letters, start, i);
            start = i.saturating_add(1);
        }
    }
    sort_run(letters, start, letters.len());
}

/// Sorts the marks from `start` to `end` by their class.
fn sort_run(letters: &mut [(u32, u8)], start: usize, end: usize) {
    if let Some(run) = letters.get_mut(start..end)
        && run.len() > 1
    {
        run.sort_by_key(|(_, class)| *class);
    }
}

/// The combining class of a character, which is zero for all but marks.
fn class_of(code: u32) -> u8 {
    for (first, last, class) in MARKS {
        if code < *first {
            return 0;
        }
        if code <= *last {
            return *class;
        }
    }
    0
}
