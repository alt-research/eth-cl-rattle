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

/// `"0x"` with two digits for each byte.
pub(crate) fn put_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    put(out, "\"0x");
    for byte in bytes {
        put_byte(out, *byte);
    }
    out.push(b'"');
}

/// The decimal digits of a number, without quotation marks.
pub(crate) fn put_digits(out: &mut Vec<u8>, value: u64) {
    // The last digit is found first. No number has more than 20.
    let mut digits = [b'0'; 20];
    let mut rest = value;
    let mut count = 0usize;
    for place in &mut digits {
        *place = digit((rest % 10) as u8);
        rest /= 10;
        count = count.saturating_add(1);
        if rest == 0 {
            break;
        }
    }
    for at in 0..count {
        let last = count.saturating_sub(1);
        if let Some(digit) = digits.get(last.saturating_sub(at)) {
            out.push(*digit);
        }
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
