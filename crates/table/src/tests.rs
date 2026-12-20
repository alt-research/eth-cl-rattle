// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::{Key, Table};
use std::collections::HashMap;

/// Compares the table with the standard library's map, for keys that a simple generator
/// gives.
fn compare<K: Key + Eq + std::hash::Hash>(key: impl Fn(u64) -> K) {
    let mut table = Table::new();
    let mut map = HashMap::new();
    let mut x = 1u64;
    for i in 0..5000u64 {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        let name = key(x >> 52);
        assert_eq!(table.get(&name), map.get(&name));
        if x >> 40 & 3 != 0 {
            table.insert(name, i);
            map.insert(name, i);
        }
        assert_eq!(table.len(), map.len());
    }
    for i in 0..5000 {
        assert_eq!(table.get(&key(i)), map.get(&key(i)));
    }
    for i in 0..5000 {
        if let (Some(a), Some(b)) = (table.get_mut(&key(i)), map.get_mut(&key(i))) {
            *a += i;
            *b += i;
        }
    }
    table.retain(|_, value| value % 3 == 0);
    map.retain(|_, value| *value % 3 == 0);
    assert_eq!(table.len(), map.len());
    for i in 0..5000 {
        assert_eq!(table.get(&key(i)), map.get(&key(i)));
    }
    table.clear();
    assert!(table.is_empty() && !table.contains(&key(1)));
    table.insert(key(1), 5);
    assert_eq!(table.get(&key(1)), Some(&5));
}

#[test]
fn same_as_the_standard_map() {
    compare(|i| {
        let mut bytes = [0u8; 48];
        bytes[40..].copy_from_slice(&i.to_be_bytes());
        bytes
    });
    compare(|i| i.to_le_bytes());
    compare(|i| i);
    compare(|i| (i % 7, i));
    compare(|i| (i, i / 2, (i % 3, i.to_le_bytes())));
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Same(u64);

impl Key for Same {
    fn mix(&self) -> u64 {
        7
    }
}

/// All keys want the same slot.
#[test]
fn keys_that_collide() {
    compare(|i| Same(i % 300));
}
