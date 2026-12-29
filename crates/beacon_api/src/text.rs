// Writing JSON straight into bytes, without a tree of values in between.

use types::{Pubkey, key_in};

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The digit of a number below 16.
fn digit(value: u8) -> u8 {
    match DIGITS.get((value & 15) as usize) {
        Some(digit) => *digit,
        None => b'0',
    }
}

/// The two hexadecimal digits of a byte.
pub(crate) fn put_byte(out: &mut Vec<u8>, byte: u8) {
    out.push(digit(byte >> 4));
    out.push(digit(byte));
}

pub(crate) fn put(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(text.as_bytes());
}

/// A text in quotation marks, with escapes where JSON needs them.
pub(crate) fn put_text(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for byte in text.as_bytes() {
        match *byte {
            b'"' | b'\\' => {
                out.push(b'\\');
                out.push(*byte);
            }
            0..0x20 => {
                put(out, "\\u00");
                put_byte(out, *byte);
            }
            _ => out.push(*byte),
        }
    }
    out.push(b'"');
}

/// Bytes that should be text, in quotation marks. Those that aren't UTF-8 become U+FFFD.
pub(crate) fn put_text_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_text(out, &String::from_utf8_lossy(bytes));
}

/// The digits of four bytes, two for each, worked out side by side in one word.
fn eight_hex(bytes: [u8; 4]) -> [u8; 8] {
    let mut word = u32::from_le_bytes(bytes) as u64;
    // Each byte gets the room of two, and then each half of it the room of one.
    word = (word | word << 16) & 0x0000_ffff_0000_ffff;
    word = (word | word << 8) & 0x00ff_00ff_00ff_00ff;
    word = (word >> 4 | word << 8) & 0x0f0f_0f0f_0f0f_0f0f;
    // From 10 on, letters follow, which are 39 places after the digits.
    let letters = (word.wrapping_add(0x0606_0606_0606_0606) >> 4) & 0x0101_0101_0101_0101;
    word.wrapping_add(0x3030_3030_3030_3030)
        .wrapping_add(letters.wrapping_mul(39))
        .to_le_bytes()
}

/// Two digits for each byte.
fn put_hex_digits(out: &mut Vec<u8>, bytes: &[u8]) {
    // Keys and roots have several times 16 bytes.
    let (many, rest) = bytes.as_chunks::<16>();
    for bytes in many {
        let mut digits = [0; 32];
        let places = digits.as_chunks_mut::<8>().0;
        for (place, four) in places.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *place = eight_hex(*four);
        }
        out.extend_from_slice(&digits);
    }
    let (fours, rest) = rest.as_chunks::<4>();
    for four in fours {
        out.extend_from_slice(&eight_hex(*four));
    }
    for byte in rest {
        put_byte(out, *byte);
    }
}

/// `"0x"` with two digits for each byte.
pub(crate) fn put_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    put(out, "\"0x");
    put_hex_digits(out, bytes);
    out.push(b'"');
}

/// The eight digits of a number below 100,000,000, the first in the lowest byte. The number is
/// split into halves, these again, and so on, all side by side in one word. Dividing such small
/// numbers by 100 or 10 is a multiplication and a shift.
fn eight_digits(number: u64) -> u64 {
    let fours = (number / 10_000) | ((number % 10_000) << 32);
    let hundreds = (fours.wrapping_mul(5243) >> 19) & 0x0000_007f_0000_007f;
    let twos = hundreds | fours.wrapping_sub(hundreds.wrapping_mul(100)) << 16;
    let tens = (twos.wrapping_mul(103) >> 10) & 0x000f_000f_000f_000f;
    tens | twos.wrapping_sub(tens.wrapping_mul(10)) << 8
}

const EIGHT: u64 = 100_000_000;
const ZEROS: u64 = 0x3030_3030_3030_3030;

/// All eight digits of a number that has at most so many.
fn put_eight(out: &mut Vec<u8>, number: u64) {
    out.extend_from_slice(&(eight_digits(number) | ZEROS).to_le_bytes());
}

/// The same without the zeros at the front.
fn put_first(out: &mut Vec<u8>, number: u64) {
    let digits = eight_digits(number);
    // The last digit stays, even if it is a zero.
    let zeros = (digits | 1 << 56).trailing_zeros() / 8;
    let length = out.len().saturating_add(8).saturating_sub(zeros as usize);
    // Eight bytes at once are quicker than as many as there are digits.
    let shown = (digits | ZEROS).wrapping_shr(zeros.wrapping_mul(8));
    out.extend_from_slice(&shown.to_le_bytes());
    out.truncate(length);
}

/// The decimal digits of a number, without quotation marks.
pub(crate) fn put_digits(out: &mut Vec<u8>, value: u64) {
    if value < EIGHT {
        put_first(out, value);
        return;
    }
    if value == u64::MAX {
        // Most validators have it for epochs that are far away.
        put(out, "18446744073709551615");
        return;
    }
    let (high, low) = (value / EIGHT, value % EIGHT);
    let (top, middle) = (high / EIGHT, high % EIGHT);
    if top > 0 {
        put_first(out, top);
        put_eight(out, middle);
    } else {
        put_first(out, middle);
    }
    put_eight(out, low);
}

/// The powers of ten that a number can have.
const POWERS: [u64; 20] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
];

/// How many decimal digits a number has.
fn count_digits(value: u64) -> usize {
    // 1233 / 4096 is about the logarithm of 2 to the base 10. This is right or one too low.
    let bits = 64u32.saturating_sub(value.leading_zeros());
    let least = (bits.wrapping_mul(1233) >> 12) as usize;
    match POWERS.get(least) {
        Some(power) if value >= *power => least.saturating_add(1),
        _ => least.max(1),
    }
}

/// Where something is written: into bytes, or nowhere if only its length is of interest. So the
/// length of an answer comes from the same lines as the answer.
pub(crate) trait Out {
    fn bytes(&mut self, bytes: &[u8]);

    fn put(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    /// The decimal digits of a number.
    fn digits(&mut self, value: u64);

    /// Two digits for each byte.
    fn hex(&mut self, bytes: &[u8]);

    /// Whatever `write` adds.
    fn with(&mut self, write: impl FnOnce(&mut Vec<u8>));
}

impl Out for Vec<u8> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn digits(&mut self, value: u64) {
        put_digits(self, value);
    }

    fn hex(&mut self, bytes: &[u8]) {
        put_hex_digits(self, bytes);
    }

    fn with(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        write(self);
    }
}

/// Only counts bytes.
#[derive(Default)]
pub(crate) struct Count {
    pub length: usize,
}

impl Count {
    fn add(&mut self, count: usize) {
        self.length = self.length.saturating_add(count);
    }
}

impl Out for Count {
    fn bytes(&mut self, bytes: &[u8]) {
        self.add(bytes.len());
    }

    fn digits(&mut self, value: u64) {
        self.add(count_digits(value));
    }

    fn hex(&mut self, bytes: &[u8]) {
        self.add(bytes.len().saturating_mul(2));
    }

    fn with(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        let mut written = Vec::new();
        write(&mut written);
        self.add(written.len());
    }
}

/// Numbers are in quotation marks, since many readers of JSON have only 53 bits.
pub(crate) fn put_number(out: &mut Vec<u8>, value: u64) {
    out.push(b'"');
    put_digits(out, value);
    out.push(b'"');
}

/// The same for a number that can be negative.
pub(crate) fn put_signed(out: &mut Vec<u8>, value: i64) {
    out.push(b'"');
    if value < 0 {
        out.push(b'-');
    }
    put_digits(out, value.unsigned_abs());
    out.push(b'"');
}

/// A number of 256 bits, which is stored little-endian.
pub(crate) fn put_wide_number(out: &mut Vec<u8>, value: &[u8; 32]) {
    out.push(b'"');
    put_wide_digits(out, value);
    out.push(b'"');
}

/// The same without quotation marks.
pub(crate) fn put_wide_digits(out: &mut Vec<u8>, value: &[u8; 32]) {
    let mut rest = *value;
    let mut digits = Vec::new();
    // 2 to the 256 has 78 digits.
    for _ in 0..78 {
        let mut carry = 0u32;
        let mut is_zero = true;
        for byte in rest.iter_mut().rev() {
            let part = (carry & 15) * 256 + *byte as u32;
            *byte = (part / 10) as u8;
            carry = part % 10;
            if *byte != 0 {
                is_zero = false;
            }
        }
        digits.push(digit(carry as u8));
        if is_zero {
            break;
        }
    }
    digits.reverse();
    out.extend_from_slice(&digits);
}

pub(crate) fn put_bool(out: &mut Vec<u8>, value: bool) {
    put(out, if value { "true" } else { "false" });
}

/// Writes the members of an object, with commas between them.
pub(crate) struct Object {
    is_empty: bool,
}

impl Object {
    pub(crate) fn open(out: &mut Vec<u8>) -> Object {
        out.push(b'{');
        Object { is_empty: true }
    }

    /// Starts a member, whose value has to follow.
    pub(crate) fn name(&mut self, out: &mut Vec<u8>, name: &str) {
        if !self.is_empty {
            out.push(b',');
        }
        self.is_empty = false;
        put_text(out, name);
        out.push(b':');
    }

    pub(crate) fn text(&mut self, out: &mut Vec<u8>, name: &str, value: &str) {
        self.name(out, name);
        put_text(out, value);
    }

    pub(crate) fn number(&mut self, out: &mut Vec<u8>, name: &str, value: u64) {
        self.name(out, name);
        put_number(out, value);
    }

    pub(crate) fn signed(&mut self, out: &mut Vec<u8>, name: &str, value: i64) {
        self.name(out, name);
        put_signed(out, value);
    }

    pub(crate) fn hex(&mut self, out: &mut Vec<u8>, name: &str, value: &[u8]) {
        self.name(out, name);
        put_hex(out, value);
    }

    /// A public key of either kind.
    pub(crate) fn key(&mut self, out: &mut Vec<u8>, key: &Pubkey) {
        match key_in(key) {
            Some(key) => self.hex(out, "pubkey", &key),
            None => self.hex(out, "pubkey", key),
        }
    }

    pub(crate) fn bool(&mut self, out: &mut Vec<u8>, name: &str, value: bool) {
        self.name(out, name);
        put_bool(out, value);
    }

    pub(crate) fn close(self, out: &mut Vec<u8>) {
        out.push(b'}');
    }
}
