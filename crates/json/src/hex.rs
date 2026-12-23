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

/// Stands for a byte that isn't a digit. It has bits that no digit has.
const NOT: u8 = 0xff;

/// Reads hexadecimal digits, with or without `0x`. An odd number of them counts
/// as if a zero came first.
pub fn hex(text: &str) -> Option<Vec<u8>> {
    let digits = match text.as_bytes() {
        [b'0', b'x' | b'X', digits @ ..] => digits,
        digits => digits,
    };
    let (first, pairs) = match digits.split_first() {
        Some((first, rest)) if digits.len() % 2 == 1 => (Some(*first), rest),
        _ => (None, digits),
    };
    // Blobs have megabytes of digits. With no return in the loop and pairs of an exact size,
    // the compiler reads many at once, which took a fortieth of the time.
    let mut bytes = vec![0; pairs.len() / 2];
    let mut wrong = 0;
    let (pairs, _) = pairs.as_chunks::<2>();
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        let (high, low) = (value(*high), value(*low));
        wrong |= high | low;
        *byte = (high & 15) << 4 | (low & 15);
    }
    if wrong > 15 {
        return None;
    }
    let Some(first) = first else {
        return Some(bytes);
    };
    let mut out = Vec::with_capacity(bytes.len().saturating_add(1));
    out.push(digit(first)?);
    out.extend_from_slice(&bytes);
    Some(out)
}

pub(crate) fn digit(byte: u8) -> Option<u8> {
    match value(byte) {
        NOT => None,
        value => Some(value),
    }
}

/// What a digit stands for, or `NOT`.
fn value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte & 15,
        b'a'..=b'f' | b'A'..=b'F' => (byte & 15).wrapping_add(9),
        _ => NOT,
    }
}
