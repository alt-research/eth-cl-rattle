// When to look for nodes of certain subnets. A search is a few lookups of random nodes at
// once, whose records are kept if they are in a subnet that lacks nodes. That is how all
// clients do it, as discv5 can't look for a subnet itself. Small networks never have nodes
// in every subnet, so a search that finds none waits longer each time.

const SECOND: u64 = 1000;

/// How many lookups a search keeps going. Lighthouse has up to four of them, too.
pub const LOOKUPS: usize = 4;

/// How long a search goes on.
const SEARCH_TIME: u64 = 30 * SECOND;

/// How long to wait after a search that didn't find all, at first and at most.
const FIRST_PAUSE: u64 = 30 * SECOND;
const LONGEST_PAUSE: u64 = 480 * SECOND;

/// Subnets with one bit for each: those of votes, of the sync committee and of columns.
pub type Bits = (u64, u8, u128);

const NONE: Bits = (0, 0, 0);

fn has_new(now: Bits, before: Bits) -> bool {
    now.0 & !before.0 != 0 || now.1 & !before.1 != 0 || now.2 & !before.2 != 0
}

pub struct Search {
    /// The subnets that were missing nodes last time.
    missing: Bits,
    /// Until when the search goes on, and when the next one may begin.
    until: u64,
    next: u64,
    pause: u64,
}

impl Search {
    pub fn new() -> Search {
        Search {
            missing: NONE,
            until: 0,
            next: 0,
            pause: FIRST_PAUSE,
        }
    }

    /// How many lookups there should be now, if these subnets lack nodes that could be
    /// dialed.
    pub fn lookups(&mut self, now: u64, missing: Bits) -> usize {
        let is_new = has_new(missing, self.missing);
        self.missing = missing;
        if missing == NONE {
            self.until = 0;
            self.next = 0;
            self.pause = FIRST_PAUSE;
            return 0;
        }
        if now < self.until {
            return LOOKUPS;
        }
        if is_new || now >= self.next {
            if !is_new && self.until != 0 {
                self.pause = self.pause.saturating_mul(2).min(LONGEST_PAUSE);
            }
            self.until = now.saturating_add(SEARCH_TIME);
            self.next = self.until.saturating_add(self.pause);
            return LOOKUPS;
        }
        0
    }

    /// Whether a search is going on.
    pub fn is_on(&self, now: u64) -> bool {
        now < self.until
    }
}

impl Default for Search {
    fn default() -> Search {
        Search::new()
    }
}
