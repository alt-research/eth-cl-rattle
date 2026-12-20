// Where two values of a type differ, to find out what went wrong.

use crate::codec::{Ssz, encode};
use crate::spec::Spec;

/// The most elements of one list that are told apart.
pub const MOST: usize = 10;

pub struct Difference {
    /// The way to it, such as `validators[3].exit_epoch`.
    pub place: String,
    pub left: String,
    pub right: String,
}

/// A number in decimal digits, and anything else in hexadecimal ones.
fn text(bytes: &[u8], is_number: bool) -> String {
    if is_number {
        let mut number = 0u64;
        for byte in bytes.iter().rev() {
            number = number << 8 | *byte as u64;
        }
        return number.to_string();
    }
    let mut text = "0x".to_string();
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Compares values that have no parts, by their encoding.
pub fn compare_bytes(
    left: &[u8],
    right: &[u8],
    is_number: bool,
    place: &str,
    found: &mut Vec<Difference>,
) {
    if left != right {
        found.push(Difference {
            place: place.to_string(),
            left: text(left, is_number),
            right: text(right, is_number),
        });
    }
}

/// Compares the elements that both lists have, and then their lengths.
pub fn compare_items<T: Ssz>(
    left: &[T],
    right: &[T],
    s: &Spec,
    place: &str,
    found: &mut Vec<Difference>,
) {
    let mut count = 0;
    let mut i = 0;
    while i < left.len() && i < right.len() {
        if encode(s, &left[i]) != encode(s, &right[i]) {
            count += 1;
            if count <= MOST {
                left[i].compare(&right[i], s, &format!("{place}[{i}]"), found);
            }
        }
        i += 1;
    }
    if count > MOST {
        found.push(Difference {
            place: format!("{place}, elements that differ"),
            left: count.to_string(),
            right: count.to_string(),
        });
    }
    compare_lengths(left.len(), right.len(), place, found);
}

pub fn compare_lengths(left: usize, right: usize, place: &str, found: &mut Vec<Difference>) {
    if left != right {
        found.push(Difference {
            place: format!("{place}, length"),
            left: left.to_string(),
            right: right.to_string(),
        });
    }
}
