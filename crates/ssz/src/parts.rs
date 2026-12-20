// What every encoder needs: offsets and bit lists. `ssz_read` reads them.

/// Leaves room for an offset, which `patch_offset` fills in later.
pub fn reserve_offset(out: &mut Vec<u8>) {
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);
}

/// Writes an offset at a place that has four bytes.
pub fn patch_offset(out: &mut [u8], at: usize, offset: usize) {
    if at < out.len() && out.len() - at >= 4 {
        let bytes = (offset as u32).to_le_bytes();
        out[at] = bytes[0];
        out[at + 1] = bytes[1];
        out[at + 2] = bytes[2];
        out[at + 3] = bytes[3];
    }
}

/// Writes a bit list, whose bytes hold just `length` bits and zeros after them.
pub fn write_bit_list(data: &[u8], length: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(data);
    let rest = length % 8;
    if rest == 0 {
        out.push(1);
    } else if let Some(last) = out.last_mut() {
        *last |= 1 << rest;
    }
}
