// RLP, the encoding of the execution layer. An item is a string of bytes or a
// list of items, with its length in front.

/// The bytes of a number, the highest first and without zeros in front.
fn short_bytes(number: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    for byte in number.to_be_bytes() {
        if byte != 0 || !bytes.is_empty() {
            bytes.push(byte);
        }
    }
    bytes
}

/// `base` is 0x80 for strings and 0xc0 for lists, so no sum here is above 0xff.
fn put_length(length: usize, base: u8, out: &mut Vec<u8>) {
    if length < 56 {
        out.push(base.wrapping_add(length as u8));
    } else {
        let bytes = short_bytes(length as u64);
        out.push(base.wrapping_add(55).wrapping_add(bytes.len() as u8));
        out.extend_from_slice(&bytes);
    }
}

pub(crate) fn put_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    // A small byte stands for itself.
    if bytes.len() != 1 || bytes[0] >= 0x80 {
        put_length(bytes.len(), 0x80, out);
    }
    out.extend_from_slice(bytes);
}

pub(crate) fn put_number(number: u64, out: &mut Vec<u8>) {
    put_bytes(&short_bytes(number), out);
}

/// Puts a little-endian number of 256 bits.
pub(crate) fn put_wide_number(number: &[u8; 32], out: &mut Vec<u8>) {
    let mut bytes = Vec::new();
    let mut i = 32;
    while i > 0 {
        i -= 1;
        if number[i] != 0 || !bytes.is_empty() {
            bytes.push(number[i]);
        }
    }
    put_bytes(&bytes, out);
}

/// Puts a list whose items are encoded already.
pub(crate) fn put_list(items: &[u8], out: &mut Vec<u8>) {
    put_length(items.len(), 0xc0, out);
    out.extend_from_slice(items);
}
