// The desk's small tests, apart from the code as in the crates.

use crate::desk::Desk;
use beacon_api::SyncWish;
use types::{Fork, Spec};

#[test]
fn subnets_are_joined_in_time_and_left_after_their_slot() {
    let mut desk = Desk::new();
    desk.open();
    assert_eq!(desk.new_subnets(10, 1), None);
    desk.need_votes(12, 0);
    desk.need_votes(12, 63);
    desk.need_votes(13, 5);
    // The one of slot 13 can wait.
    assert_eq!(desk.new_subnets(10, 1), Some((1 | 1 << 63, 0)));
    // What was said once isn't said again.
    assert_eq!(desk.new_subnets(10, 1), None);
    assert_eq!(desk.new_subnets(11, 1), Some((1 | 1 << 63 | 1 << 5, 0)));
    // They are still needed in the slot itself, and not after it.
    assert_eq!(desk.new_subnets(12, 1), None);
    assert_eq!(desk.new_subnets(13, 1), Some((1 << 5, 0)));
    assert_eq!(desk.new_subnets(14, 1), Some((0, 0)));
}

#[test]
fn wishes_have_a_limit() {
    let mut desk = Desk::new();
    for slot in 0..10_000 {
        desk.need_votes(slot, 1);
        desk.need_votes(slot, 1);
    }
    // The first 4096 were kept, and no more.
    assert_eq!(desk.new_subnets(4095, 0), Some((2, 0)));
    assert_eq!(desk.new_subnets(4096, 0), Some((0, 0)));
}

#[test]
fn a_subnet_of_the_sync_committee_is_kept_until_its_epoch() {
    for (s, size) in [
        (Spec::minimal(Fork::Fulu), 8),
        (Spec::mainnet(Fork::Fulu), 128),
    ] {
        let mut desk = Desk::new();
        let wish = |positions: &[u64], until_epoch| SyncWish {
            validator_index: 7,
            positions: positions.to_vec(),
            until_epoch,
        };
        desk.need_sync(&s, &wish(&[size - 1, 3 * size], 5));
        desk.need_sync(&s, &wish(&[0], 3));
        // Nobody is at that position.
        desk.need_sync(&s, &wish(&[4 * size], 9));
        assert_eq!(desk.new_subnets(0, 2), Some((0, 0b1001)));
        assert_eq!(desk.new_subnets(0, 4), None);
        assert_eq!(desk.new_subnets(0, 5), Some((0, 0)));
    }
}
