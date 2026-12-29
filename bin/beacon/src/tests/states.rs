// However many ask for a state, it is there once, and only so many states are there at a time.

use super::explorer::spec;
use crate::states::States;
use std::sync::Arc;
use types::{BeaconState, Fork, Ssz};

#[test]
fn states_are_shared_and_have_a_limit() {
    let new = || Arc::new(BeaconState::zero(&spec(Fork::Electra)));
    let mut states = States::default();
    let (mut first, mut second, mut third) = (new(), new(), new());
    // The first one has room even if it is larger than the limit.
    assert!(states.take([1; 32], &mut first, 100, 1));
    assert_eq!(states.size(), 100);
    // The same state needs no room, and its other copy goes.
    let copy = Arc::downgrade(&second);
    assert!(states.take([1; 32], &mut second, 100, 1));
    assert!(Arc::ptr_eq(&first, &second) && copy.upgrade().is_none());
    assert_eq!(states.size(), 100);
    // Another one does.
    let copy = Arc::downgrade(&third);
    assert!(!states.take([2; 32], &mut third, 20, 100));
    assert_eq!(states.size(), 100);
    assert!(states.take([2; 32], &mut third, 20, 101));
    assert_eq!(states.size(), 120);
    assert!(!Arc::ptr_eq(&first, &third) && copy.upgrade().is_some());
    // Nobody knows whether those without a root are the same.
    let (mut fourth, mut fifth) = (new(), new());
    assert!(states.take([0; 32], &mut fourth, 3, usize::MAX));
    assert!(states.take([0; 32], &mut fifth, 4, usize::MAX));
    assert!(!Arc::ptr_eq(&fourth, &fifth));
    assert_eq!(states.size(), 127);
    // But one that is looked at again counts once.
    assert!(states.take([0; 32], &mut fourth, 3, 1));
    assert_eq!(states.size(), 127);
    // They go with the last answer that needs them.
    drop((fourth, fifth, third));
    assert_eq!(states.size(), 100);
    drop(first);
    assert_eq!(states.size(), 100);
    drop(second);
    assert_eq!(states.size(), 0);
}
