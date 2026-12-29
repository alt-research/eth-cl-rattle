// Turns for work that keeps a core busy. The threads that send large answers also make them, and
// there can be as many as there are clients. With turns, only a few make something at the same
// time, so that the chain's threads always find a core. A thread that waits for its client to
// read has no turn.

use crate::locks::Mutex;
use std::sync::Arc;
use std::thread::{self, Thread};
use std::time::Duration;

struct Kept {
    /// How many more threads may have a turn now.
    free: usize,
    /// Those that wait for one, the first to come first.
    waiting: Vec<Thread>,
}

#[derive(Clone)]
pub struct Turns {
    kept: Arc<Mutex<Kept>>,
}

/// It ends when this is dropped.
pub struct Turn {
    kept: Arc<Mutex<Kept>>,
}

impl Turns {
    /// `count` threads have a turn at the same time at most.
    pub fn new(count: usize) -> Turns {
        Turns {
            kept: Arc::new(Mutex::new(Kept {
                free: count,
                waiting: Vec::new(),
            })),
        }
    }

    /// Waits for a turn, for at most `ms` milliseconds. It may give up sooner, so call it in a
    /// loop.
    pub fn wait(&self, ms: u64) -> Option<Turn> {
        let me = thread::current();
        let id = me.id();
        {
            let mut kept = self.kept.lock();
            if kept.free > 0 {
                return Some(self.take(&mut kept));
            }
            kept.waiting.push(me);
        }
        thread::park_timeout(Duration::from_millis(ms));
        let mut kept = self.kept.lock();
        kept.waiting.retain(|other| other.id() != id);
        if kept.free > 0 {
            return Some(self.take(&mut kept));
        }
        None
    }

    fn take(&self, kept: &mut Kept) -> Turn {
        kept.free = kept.free.saturating_sub(1);
        Turn {
            kept: Arc::clone(&self.kept),
        }
    }

    /// How many threads wait for a turn.
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.kept.lock().waiting.len()
    }
}

/// The one that has waited for longest is next.
impl Drop for Turn {
    fn drop(&mut self) {
        let next = {
            let mut kept = self.kept.lock();
            kept.free = kept.free.saturating_add(1);
            if kept.waiting.is_empty() {
                None
            } else {
                Some(kept.waiting.remove(0))
            }
        };
        if let Some(next) = next {
            next.unpark();
        }
    }
}
