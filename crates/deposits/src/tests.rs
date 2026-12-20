// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::{DEPTH, DepositTree};
use ssz::is_valid_branch;
use ssz::merkle::Root;

fn leaf(i: u64) -> Root {
    hashes::sha256(&i.to_le_bytes())
}

fn is_proved(tree: &DepositTree, index: u64) -> bool {
    match tree.branch(index) {
        Some(branch) => is_valid_branch(&leaf(index), &branch, DEPTH + 1, index, &tree.root()),
        None => false,
    }
}

/// Trees that forget their first deposits stay equal to one that doesn't.
#[test]
fn forgetting() {
    let mut whole = DepositTree::new();
    let mut short = DepositTree::new();
    for i in 0..70 {
        assert!(whole.push(leaf(i)) && short.push(leaf(i)));
        if i % 7 == 3 {
            assert!(short.finalize(i - 2, [1; 32], i));
            let copy = DepositTree::from_snapshot(&short.snapshot());
            let mut copy = copy.expect("a good snapshot");
            for k in i - 2..=i {
                assert!(copy.push(leaf(k)));
            }
            assert_eq!(copy, short);
        }
        assert_eq!(whole.root(), short.root());
        for k in 0..=i {
            assert!(is_proved(&whole, k));
            assert_eq!(is_proved(&short, k), k >= short.finalized_count);
        }
    }
    assert!(!short.finalize(71, [0; 32], 0) && !short.finalize(0, [0; 32], 0));
}

#[test]
fn bad_snapshots() {
    let mut tree = DepositTree::new();
    assert_eq!(tree.snapshot().deposit_root, tree.root());
    for i in 0..5 {
        tree.push(leaf(i));
    }
    tree.finalize(5, [0; 32], 0);
    let good = tree.snapshot();
    assert_eq!(good.finalized.len(), 2);
    let mut bad = good.clone();
    bad.finalized[0][0] ^= 1;
    assert!(DepositTree::from_snapshot(&bad).is_none());
    let mut bad = good.clone();
    bad.deposit_count = 4;
    assert!(DepositTree::from_snapshot(&bad).is_none());
    bad.deposit_count = u64::MAX;
    assert!(DepositTree::from_snapshot(&bad).is_none());
    assert!(DepositTree::from_snapshot(&good).is_some());
}
