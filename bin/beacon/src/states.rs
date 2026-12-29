// The states that large answers are made from while they are sent. A copy of a state shares its
// memory with the node's own, but the node moves on, and a client that reads slowly keeps its
// copy as it was. So there is a limit for all of these together.

use std::sync::{Arc, Weak};
use types::{BeaconState, Root};

/// A state that somebody is sent something of.
struct Held {
    root: Root,
    state: Weak<BeaconState>,
    /// About how many bytes it takes, if it shares nothing with the node's own states.
    size: usize,
}

/// All of these. However many clients ask for one state, it is in memory once.
#[derive(Default)]
pub struct States {
    held: Vec<Held>,
}

impl States {
    /// Forgets the states that no answer needs any more, and gives about how many bytes the
    /// others take.
    pub fn size(&mut self) -> usize {
        self.held.retain(|held| held.state.strong_count() > 0);
        let mut size = 0usize;
        for held in &self.held {
            size = size.saturating_add(held.size);
        }
        size
    }

    /// Takes in the state of one more answer, which takes about `size` bytes, unless there is no
    /// room: the others may take less than `most`. If one of them is the same state, `state`
    /// becomes that one, and there is always room.
    pub fn take(
        &mut self,
        root: Root,
        state: &mut Arc<BeaconState>,
        size: usize,
        most: usize,
    ) -> bool {
        let taken = self.size();
        for held in &self.held {
            let Some(other) = held.state.upgrade() else {
                continue;
            };
            // Without a root, nobody knows whether another copy is the same.
            let is_same = held.root == root && root != [0; 32];
            if is_same || Arc::ptr_eq(&other, state) {
                *state = other;
                return true;
            }
        }
        if taken >= most {
            return false;
        }
        self.held.push(Held {
            root,
            state: Arc::downgrade(state),
            size,
        });
        true
    }
}
