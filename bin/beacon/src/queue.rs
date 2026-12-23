// A queue between threads. An end that waits for items sleeps until another end puts one in or
// goes away, instead of looking from time to time. Queues can share a bell, so that one thread
// sleeps until any of them has something.

use crate::locks::Mutex;
use std::sync::Arc;
use std::thread::{self, Thread};
use std::time::Duration;

/// How often a bell rang, and who sleeps until it rings again.
struct Ringing {
    /// How often it rang, wrapping around.
    rings: u64,
    /// How often it had rung when the thread that listens last heard it.
    heard: u64,
    sleepers: Vec<Thread>,
}

/// Wakes the threads that wait for the queues that ring it.
#[derive(Clone)]
pub struct Bell {
    ringing: Arc<Mutex<Ringing>>,
}

impl Bell {
    pub fn new() -> Bell {
        Bell {
            ringing: Arc::new(Mutex::new(Ringing {
                rings: 0,
                heard: 0,
                sleepers: Vec::new(),
            })),
        }
    }

    /// Wakes all that sleep on it.
    pub fn ring(&self) {
        let sleepers = {
            let mut ringing = self.ringing.lock();
            ringing.rings = ringing.rings.wrapping_add(1);
            std::mem::take(&mut ringing.sleepers)
        };
        for sleeper in sleepers {
            sleeper.unpark();
        }
    }

    /// How often it has rung.
    fn rings(&self) -> u64 {
        self.ringing.lock().rings
    }

    /// Sleeps for at most `ms` milliseconds, unless it has rung since it had rung `seen` times.
    /// It may wake sooner.
    fn sleep(&self, seen: u64, ms: u64) {
        let me = thread::current();
        {
            let mut ringing = self.ringing.lock();
            if ringing.rings != seen {
                return;
            }
            // A ring from now on unparks this thread, even before it parks.
            if !ringing
                .sleepers
                .iter()
                .any(|sleeper| sleeper.id() == me.id())
            {
                ringing.sleepers.push(me);
            }
        }
        thread::park_timeout(Duration::from_millis(ms));
    }

    /// For the one thread that takes from all queues of this bell: sleeps until it rings, for
    /// at most `ms` milliseconds, unless it has rung since this last returned. That thread looks
    /// at its queues afterwards, so it misses nothing that came before. It may wake sooner.
    pub fn listen(&self, ms: u64) {
        let me = thread::current();
        {
            let mut ringing = self.ringing.lock();
            if ringing.rings != ringing.heard {
                ringing.heard = ringing.rings;
                return;
            }
            if !ringing
                .sleepers
                .iter()
                .any(|sleeper| sleeper.id() == me.id())
            {
                ringing.sleepers.push(me);
            }
        }
        thread::park_timeout(Duration::from_millis(ms));
        let mut ringing = self.ringing.lock();
        ringing.heard = ringing.rings;
    }
}

struct Kept<T> {
    items: Vec<T>,
    /// How many ends each side has.
    ends: [usize; 2],
    bell: Bell,
    /// Whether an end waits until there is room.
    is_room_awaited: bool,
}

impl<T> Kept<T> {
    /// Whether the side that an end isn't on has no end left.
    fn is_gone(&self, is_second: bool) -> bool {
        let [first, second] = self.ends;
        if is_second { first == 0 } else { second == 0 }
    }
}

/// One end of a queue. What one end puts in, any end takes out. Ends are on one of two sides:
/// `other_end` gives an end of the other side, and `is_alone` says whether that side has none
/// left, so that several threads can share one side.
pub struct Queue<T> {
    kept: Arc<Mutex<Kept<T>>>,
    /// What an end that takes rings for an end that waits until there is room.
    room: Bell,
    is_second: bool,
}

impl<T> Queue<T> {
    pub fn new() -> Queue<T> {
        Queue {
            kept: Arc::new(Mutex::new(Kept {
                items: Vec::new(),
                ends: [1, 0],
                bell: Bell::new(),
                is_room_awaited: false,
            })),
            room: Bell::new(),
            is_second: false,
        }
    }

    /// The bell that this queue rings.
    pub fn bell(&self) -> Bell {
        self.kept.lock().bell.clone()
    }

    /// From now on the queue rings this bell instead, which other queues may ring too. Before
    /// any thread waits for it.
    pub fn ring(&self, bell: &Bell) {
        self.kept.lock().bell = bell.clone();
    }

    /// An end on the other side of this queue.
    pub fn other_end(&self) -> Queue<T> {
        let is_second = !self.is_second;
        {
            let mut kept = self.kept.lock();
            let [first, second] = kept.ends;
            kept.ends = if is_second {
                [first, second.saturating_add(1)]
            } else {
                [first.saturating_add(1), second]
            };
        }
        Queue {
            kept: Arc::clone(&self.kept),
            room: self.room.clone(),
            is_second,
        }
    }

    /// Whether the other side has no end left. What its ends put in may still be there.
    pub fn is_alone(&self) -> bool {
        self.kept.lock().is_gone(self.is_second)
    }

    pub fn put(&self, item: T) {
        let bell = {
            let mut kept = self.kept.lock();
            kept.items.push(item);
            kept.bell.clone()
        };
        bell.ring();
    }

    /// Puts in as many as fit below `most` items in the queue, and drops the others.
    pub fn put_below(&self, items: Vec<T>, most: usize) {
        let mut any = false;
        let bell = {
            let mut kept = self.kept.lock();
            for item in items {
                if kept.items.len() >= most {
                    break;
                }
                kept.items.push(item);
                any = true;
            }
            kept.bell.clone()
        };
        if any {
            bell.ring();
        }
    }

    /// Puts an item in unless the queue has `most` already. Gives whether it did.
    pub fn offer(&self, item: T, most: usize) -> bool {
        let bell = {
            let mut kept = self.kept.lock();
            if kept.items.len() >= most {
                return false;
            }
            kept.items.push(item);
            kept.bell.clone()
        };
        bell.ring();
        true
    }

    /// How many items are in the queue.
    pub fn len(&self) -> usize {
        self.kept.lock().items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.lock().items.is_empty()
    }

    /// Takes out the oldest item, if there is one, so that several ends share the work.
    pub fn take_one(&self) -> Option<T> {
        let (item, is_awaited) = {
            let mut kept = self.kept.lock();
            if kept.items.is_empty() {
                return None;
            }
            let item = kept.items.remove(0);
            (item, std::mem::take(&mut kept.is_room_awaited))
        };
        if is_awaited {
            self.room.ring();
        }
        Some(item)
    }

    /// Takes out all that is in the queue, the oldest first.
    pub fn take(&self) -> Vec<T> {
        let (items, is_awaited) = {
            let mut kept = self.kept.lock();
            let items = std::mem::take(&mut kept.items);
            (items, std::mem::take(&mut kept.is_room_awaited))
        };
        if is_awaited {
            self.room.ring();
        }
        items
    }

    /// Sleeps until an item is there or the other side has no end left, for at most `ms`
    /// milliseconds. It may wake sooner, so call it in a loop.
    pub fn wait(&self, ms: u64) {
        let bell = self.bell();
        // A ring after this wakes the sleep, so nothing that comes after the look is missed.
        let seen = bell.rings();
        {
            let kept = self.kept.lock();
            if !kept.items.is_empty() || kept.is_gone(self.is_second) {
                return;
            }
        }
        bell.sleep(seen, ms);
    }

    /// Sleeps until the queue has fewer than `most` items or the other side has no end left,
    /// for at most `ms` milliseconds. It may wake sooner, so call it in a loop.
    pub fn wait_for_room(&self, most: usize, ms: u64) {
        // A take after this wakes the sleep.
        let seen = self.room.rings();
        {
            let mut kept = self.kept.lock();
            if kept.items.len() < most || kept.is_gone(self.is_second) {
                return;
            }
            kept.is_room_awaited = true;
        }
        self.room.sleep(seen, ms);
    }
}

/// An end that goes wakes those that wait, for items or for room, since the other side may
/// have no end left now.
impl<T> Drop for Queue<T> {
    fn drop(&mut self) {
        let bell = {
            let mut kept = self.kept.lock();
            let [first, second] = kept.ends;
            kept.ends = if self.is_second {
                [first, second.saturating_sub(1)]
            } else {
                [first.saturating_sub(1), second]
            };
            kept.bell.clone()
        };
        bell.ring();
        self.room.ring();
    }
}
