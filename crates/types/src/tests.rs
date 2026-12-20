// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::compare::{Difference, MOST, compare_items};
use crate::{Checkpoint, Fork, Spec, Ssz, Validator};

fn places(found: &[Difference]) -> Vec<String> {
    found
        .iter()
        .map(|d| format!("{}: {} {}", d.place, d.left, d.right))
        .collect()
}

#[test]
fn says_where_values_differ() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut found = Vec::new();
    let left = Checkpoint::zero(&s);
    let mut right = left;
    left.compare(&right, &s, "", &mut found);
    assert!(found.is_empty());
    right.epoch = 258;
    right.root[31] = 0xab;
    left.compare(&right, &s, "finalized", &mut found);
    let root = format!("0x{}", "0".repeat(64));
    let other = format!("0x{}ab", "0".repeat(62));
    assert_eq!(
        places(&found),
        [
            "finalized.epoch: 0 258".to_string(),
            format!("finalized.root: {root} {other}")
        ]
    );
}

#[test]
fn stops_after_a_few_elements() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut found = Vec::new();
    let left = vec![Validator::zero(&s); 30];
    let mut right = left.clone();
    right.pop();
    for validator in &mut right {
        validator.slashed = true;
    }
    compare_items(&left, &right, &s, "validators", &mut found);
    let places = places(&found);
    assert_eq!(places.len(), MOST + 2);
    assert_eq!(places[1], "validators[1].slashed: 0 1");
    assert_eq!(places[MOST], "validators, elements that differ: 29 29");
    assert_eq!(places[MOST + 1], "validators, length: 30 29");
}
