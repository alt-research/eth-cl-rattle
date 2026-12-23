// A queue between threads. Its ends look in from time to time, instead of being woken.

use crate::locks::Mutex;
use std::sync::Arc;

/// One end of a queue. All ends are the same: what one puts in, another takes out.
pub struct Queue<T> {
    items: Arc<Mutex<Vec<T>>>,
}

impl<T> Queue<T> {
    pub fn new() -> Queue<T> {
        Queue {
            items: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Another end of this queue.
    pub fn other_end(&self) -> Queue<T> {
        Queue {
            items: Arc::clone(&self.items),
        }
    }

    /// Whether all other ends are gone. What they have put in may still be there.
    pub fn is_alone(&self) -> bool {
        Arc::strong_count(&self.items) < 2
    }

    pub fn put(&self, item: T) {
        self.items.lock().push(item);
    }

    /// Puts in as many as fit below `most` items in the queue, and drops the others.
    pub fn put_below(&self, items: Vec<T>, most: usize) {
        let mut kept = self.items.lock();
        for item in items {
            if kept.len() >= most {
                break;
            }
            kept.push(item);
        }
    }

    /// Takes out the oldest item, if there is one, so that several ends share the work.
    pub fn take_one(&self) -> Option<T> {
        let mut kept = self.items.lock();
        if kept.is_empty() {
            return None;
        }
        Some(kept.remove(0))
    }

    /// Takes out all that is in the queue, the oldest first.
    pub fn take(&self) -> Vec<T> {
        std::mem::take(&mut *self.items.lock())
    }
}
