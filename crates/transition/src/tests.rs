// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::math::*;
use crate::shuffle::Shuffle;

#[test]
fn square_roots() {
    for (n, root) in [
        (0, 0),
        (1, 1),
        (3, 1),
        (4, 2),
        (99, 9),
        (100, 10),
        (u64::MAX, u32::MAX as u64),
        ((1 << 62) - 1, (1 << 31) - 1),
    ] {
        assert_eq!(square_root(n), root);
    }
}

#[test]
fn limits() {
    assert!(add(u64::MAX, 1).is_err());
    assert!(subtract(0, 1).is_err());
    assert!(multiply(1 << 32, 1 << 32).is_err());
    assert_eq!(scale(u64::MAX, 6, 10), Ok(u64::MAX / 5 * 3));
    assert!(scale(u64::MAX, 2, 1).is_err());
}

#[test]
fn both_ways_agree() {
    for count in [1, 2, 3, 100, 255, 256, 257, 513, 1000] {
        for rounds in [0, 1, 10, 90] {
            let shuffle = Shuffle::new([count as u8; 32], count, rounds);
            let mut items: Vec<u64> = (0..count).collect();
            shuffle.apply(&mut items);
            for i in 0..count {
                assert_eq!(items[i as usize], shuffle.at(i));
            }
        }
    }
}
