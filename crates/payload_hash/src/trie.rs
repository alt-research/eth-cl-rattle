// The root of a Merkle Patricia trie that has a list's items under their
// numbers.

use crate::rlp::{put_bytes, put_list, put_number};
use hashes::keccak256;

/// An item, under the digits of its key in base 16.
struct Item<'a> {
    digits: Vec<u8>,
    value: &'a [u8],
}

/// The most digits that a key has: its number has 8 bytes at most, and one for
/// their length.
const MOST_DIGITS: usize = 18;

/// Digits as bytes, with a mark for whether they end at a value.
fn pack(digits: &[u8], is_end: bool) -> Vec<u8> {
    let mark: u8 = if is_end { 0x20 } else { 0 };
    let mut bytes = Vec::with_capacity(digits.len() / 2 + 1);
    let mut i = 0;
    if digits.len() % 2 == 1 {
        bytes.push(mark | 0x10 | digits[0]);
        i = 1;
    } else {
        bytes.push(mark);
    }
    while i + 1 < digits.len() {
        bytes.push(digits[i] << 4 | digits[i + 1]);
        i += 2;
    }
    bytes
}

/// How a node names another one: by its hash, unless it's shorter itself.
fn put_link(node: &[u8], out: &mut Vec<u8>) {
    if node.len() < 32 {
        out.extend_from_slice(node);
    } else {
        put_bytes(&keccak256(node), out);
    }
}

/// The node for items that have their first `depth` digits in common. They are
/// in the order of their digits. There is at least one, and no depth is above
/// `MOST_DIGITS`.
fn node(items: &[Item], depth: usize) -> Vec<u8> {
    let mut fields = Vec::new();
    if items.is_empty() || depth > MOST_DIGITS {
        return fields;
    }
    let first = &items[0].digits[..];
    if items.len() == 1 {
        let rest = match first.get(depth..) {
            Some(rest) => rest,
            None => &[],
        };
        put_bytes(&pack(rest, true), &mut fields);
        put_bytes(items[0].value, &mut fields);
    } else {
        // What the first and the last one share, all between them do as well.
        let last = &items[items.len() - 1].digits[..];
        let mut shared = depth;
        while shared < first.len() && shared < last.len() && first[shared] == last[shared] {
            shared += 1;
        }
        if shared > depth {
            let common = match first.get(depth..shared) {
                Some(common) => common,
                None => &[],
            };
            put_bytes(&pack(common, false), &mut fields);
            put_link(&node(items, shared), &mut fields);
        } else {
            let mut value: &[u8] = &[];
            let mut start = 0;
            if first.len() <= depth {
                value = items[0].value;
                start = 1;
            }
            let mut digit = 0;
            while digit < 16 {
                let mut end = start;
                while end < items.len()
                    && depth < items[end].digits.len()
                    && items[end].digits[depth] == digit
                {
                    end += 1;
                }
                if end > start {
                    put_link(&node(&items[start..end], depth + 1), &mut fields);
                } else {
                    put_bytes(&[], &mut fields);
                }
                start = end;
                digit += 1;
            }
            put_bytes(value, &mut fields);
        }
    }
    let mut out = Vec::new();
    put_list(&fields, &mut out);
    out
}

/// The root for a list of values.
pub fn ordered_root(values: &[&[u8]]) -> [u8; 32] {
    let mut items = Vec::with_capacity(values.len());
    let mut i = 0;
    while i < values.len() {
        let mut key = Vec::new();
        put_number(i as u64, &mut key);
        let mut digits = Vec::with_capacity(2 * key.len());
        for byte in key {
            digits.push(byte >> 4);
            digits.push(byte & 15);
        }
        items.push(Item {
            digits,
            value: values[i],
        });
        i += 1;
    }
    if items.is_empty() {
        return keccak256(&[0x80]);
    }
    // Only the number 0, which has the key 0x80, isn't in its place: it goes
    // after 127.
    let zero = items.remove(0);
    let place = items.len().min(127);
    items.insert(place, zero);
    keccak256(&node(&items, 0))
}
