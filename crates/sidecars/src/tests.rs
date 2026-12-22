// How many custody groups validators need.

use crate::{Custody, validators_custody_requirement};
use types::{Fork, Spec};

const ETH: u64 = 1_000_000_000;

#[test]
fn more_balance_needs_more_groups() {
    let s = Spec::mainnet(Fork::Fulu);
    // One validator, and up to eight with 32 ETH each, need the least.
    assert_eq!(validators_custody_requirement(&s, &[32 * ETH]), 8);
    assert_eq!(validators_custody_requirement(&s, &[32 * ETH; 8]), 8);
    // Then each 32 ETH more need one group more, and balances below don't count.
    assert_eq!(validators_custody_requirement(&s, &[32 * ETH; 9]), 9);
    assert_eq!(
        validators_custody_requirement(&s, &[2048 * ETH, 31 * ETH]),
        64
    );
    assert_eq!(
        validators_custody_requirement(&s, &[2048 * ETH, 33 * ETH]),
        65
    );
    // No node keeps more than all.
    assert_eq!(validators_custody_requirement(&s, &[2048 * ETH; 3]), 128);
    assert_eq!(validators_custody_requirement(&s, &[u64::MAX; 3]), 128);
    assert_eq!(validators_custody_requirement(&s, &[]), 8);
}

#[test]
fn the_number_of_groups_only_grows() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut custody = Custody::new(4);
    // Without validators, nothing changes.
    assert_eq!(custody.update(&s, &[]), None);
    custody.attach(7, 10);
    custody.attach(8, 12);
    custody.attach(7, 11);
    assert_eq!(custody.validators(9), [7, 8]);
    assert_eq!(custody.update(&s, &[32 * ETH, 32 * ETH]), Some(8));
    assert_eq!(custody.update(&s, &[32 * ETH; 8]), None);
    assert_eq!(custody.update(&s, &[2048 * ETH; 2]), Some(128));
    // Once a validator is gone, its groups are still kept.
    assert_eq!(custody.validators(11), [8]);
    assert_eq!(custody.update(&s, &[32 * ETH]), None);
    assert_eq!(custody.groups(), 128);
    assert!(custody.validators(12).is_empty());
}
