// Bytes as hexadecimal digits.

const DIGITS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Writes the two digits of a byte.
pub(crate) fn put_digits(out: &mut String, byte: u8) {
    out.push(DIGITS[(byte >> 4) as usize]);
    out.push(DIGITS[(byte & 15) as usize]);
}

/// `0x` and two digits for each byte.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2).saturating_add(2));
    out.push_str("0x");
    for byte in bytes {
        put_digits(&mut out, *byte);
    }
    out
}

/// Reads hexadecimal digits, with or without `0x`. An odd number of them counts
/// as if a zero came first.
pub fn hex(text: &str) -> Option<Vec<u8>> {
    let digits = match text.as_bytes() {
        [b'0', b'x' | b'X', digits @ ..] => digits,
        digits => digits,
    };
    let mut out = Vec::with_capacity(digits.len() / 2 + 1);
    let mut high = 0;
    let mut is_low = digits.len() % 2 == 1;
    for byte in digits {
        let value = digit(*byte)?;
        if is_low {
            out.push(high << 4 | value);
        }
        high = value;
        is_low = !is_low;
    }
    Some(out)
}

pub(crate) fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte & 15),
        b'a'..=b'f' | b'A'..=b'F' => Some((byte & 15).wrapping_add(9)),
        _ => None,
    }
}
