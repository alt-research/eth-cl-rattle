// Bit vectors and bit lists.

use crate::fault::Fault;
use crate::offsets::over;

/// Checks a bit vector of `length` bits.
pub fn check_bit_vector(bytes: &[u8], length: u64) -> Result<(), Fault> {
    let rest = length % 8;
    let size = length / 8 + if rest == 0 { 0 } else { 1 };
    if bytes.len() as u64 != size {
        return Err(Fault::Scope);
    }
    match bytes.last() {
        Some(&last) if rest != 0 && last >> rest != 0 => Err(Fault::PaddingBits),
        _ => Ok(()),
    }
}

/// Takes the delimiter off a bit list, which is its last bit that is set. Gives its
/// bytes and its length.
pub fn read_bit_list(bytes: &[u8], limit: Option<u64>) -> Result<(Vec<u8>, usize), Fault> {
    let Some((&last, before)) = bytes.split_last() else {
        return Err(Fault::EmptyEncoding);
    };
    if last == 0 {
        for &byte in before {
            if byte != 0 {
                return Err(Fault::TrailingZeros);
            }
        }
        return Err(Fault::NoDelimiter);
    }
    let mut top = 0;
    while top < 7 && last >> (top + 1) != 0 {
        top += 1;
    }
    let Some(length) = before.len().checked_mul(8) else {
        return Err(Fault::Limit);
    };
    let length = length | top;
    if over(length, limit) {
        return Err(Fault::Limit);
    }
    let mut data = before.to_vec();
    if top > 0 {
        data.push(last ^ (1 << top));
    }
    Ok((data, length))
}
