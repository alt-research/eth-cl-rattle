// The other nodes that this one has heard of. Each has a score, which starts at zero,
// falls with each fault, and halves with time. A node whose score is too low has to go,
// and one that is far too low is kept out for a while.

use p2p_address::PeerId;

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;

/// The time in which a score halves.
const HALF_LIFE: u64 = 10 * MINUTE;

/// With such a score a node has to go.
const TOO_LOW: i64 = -20;

/// With such a score it is kept out.
const FAR_TOO_LOW: i64 = -50;
const LOWEST: i64 = -100;

/// How long it is kept out.
const BAN: u64 = 30 * MINUTE;

/// How long to wait before a node is dialed again that couldn't be reached. It doubles
/// with each failure.
const FIRST_WAIT: u64 = 10 * SECOND;
const LONGEST_WAIT: u64 = 60 * MINUTE;

/// A node that stays for less than this is dialed later each time, but after no more than
/// this.
const SHORT_VISIT: u64 = 5 * MINUTE;

/// A node that couldn't be reached so often is forgotten.
const MOST_FAILURES: u32 = 8;

const MOST_CONTACTS: usize = 2000;

/// What a node has done wrong.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// It was slow, or didn't have what it said that it had.
    Slow,
    /// It sent what isn't of use.
    Useless,
    /// It sent something that no honest node sends, but that may be somebody else's fault.
    Wrong,
    /// No honest node does this.
    Fatal,
}

impl Fault {
    fn points(self) -> i64 {
        match self {
            Fault::Slow => 1,
            Fault::Useless => 5,
            Fault::Wrong => 10,
            Fault::Fatal => 100,
        }
    }
}

/// Where else a node can be reached: in the other family of addresses, with its ports there.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Elsewhere {
    pub ip: Vec<u8>,
    pub port: u16,
    /// Its UDP port for QUIC there, or 0 if it has none.
    pub quic: u16,
}

/// A node, and where it can be reached.
#[derive(Clone, PartialEq, Eq)]
pub struct Contact {
    pub name: PeerId,
    /// The bytes of its address. There are none if only it has ever called.
    pub ip: Vec<u8>,
    pub port: u16,
    /// Its UDP port for QUIC, or 0 if it has none.
    pub quic: u16,
    /// Its address of the other family, if it has both: to dial if the first fails.
    pub elsewhere: Option<Elsewhere>,
    /// The subnets that it says to be in, with one bit for each: those of votes, those of
    /// the sync committee, and those of the columns that it keeps.
    pub votes: u64,
    pub sync: u8,
    pub columns: u128,
}

struct Entry {
    contact: Contact,
    score: i64,
    /// When the score was last halved.
    since: u64,
    /// It isn't dialed before this time.
    wait_until: u64,
    /// It isn't let in before this time.
    banned_until: u64,
    failures: u32,
    is_here: bool,
    arrived_at: u64,
    /// How often in a row it was gone again soon.
    short_visits: u32,
}

pub struct Book {
    entries: Vec<Entry>,
}

impl Book {
    pub fn new() -> Book {
        Book {
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn find(&mut self, name: &PeerId) -> Option<&mut Entry> {
        for entry in self.entries.iter_mut() {
            if entry.contact.name == *name {
                return Some(entry);
            }
        }
        None
    }

    fn add(&mut self, contact: Contact, now: u64) {
        if self.entries.len() >= MOST_CONTACTS {
            self.forget_one(now);
        }
        self.entries.push(Entry {
            contact,
            score: 0,
            since: now,
            wait_until: 0,
            banned_until: 0,
            failures: 0,
            is_here: false,
            arrived_at: 0,
            short_visits: 0,
        });
    }

    /// Makes room, but never lets a banned node start anew.
    fn forget_one(&mut self, now: u64) {
        let mut found = false;
        let entries = std::mem::take(&mut self.entries);
        for entry in entries {
            if found || entry.is_here || entry.banned_until > now {
                self.entries.push(entry);
            } else {
                found = true;
            }
        }
    }

    /// Notes where a node can be reached.
    pub fn meet(&mut self, contact: Contact, now: u64) {
        match self.find(&contact.name) {
            Some(entry) => {
                if entry.contact.ip != contact.ip || entry.contact.port != contact.port {
                    entry.failures = 0;
                }
                entry.contact = contact;
            }
            None => self.add(contact, now),
        }
    }

    /// Whether a node could be dialed now.
    fn is_free(entry: &Entry, now: u64) -> bool {
        !entry.is_here
            && !entry.contact.ip.is_empty()
            && entry.wait_until <= now
            && entry.banned_until <= now
    }

    /// How many nodes that suit could be dialed now, up to `most`.
    pub fn free(&self, now: u64, most: usize, suits: &impl Fn(&Contact) -> bool) -> usize {
        let mut count = 0usize;
        for entry in &self.entries {
            if count >= most {
                break;
            }
            if Book::is_free(entry, now) && suits(&entry.contact) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Up to `count` nodes to dial now that suit. Whoever wasn't tried for longest comes
    /// first.
    pub fn to_dial(
        &mut self,
        now: u64,
        count: usize,
        suits: &impl Fn(&Contact) -> bool,
    ) -> Vec<Contact> {
        let mut chosen = Vec::new();
        for _ in 0..count {
            let mut best: Option<&mut Entry> = None;
            for entry in self.entries.iter_mut() {
                let is_free = Book::is_free(entry, now) && suits(&entry.contact);
                let is_better = match &best {
                    Some(best) => entry.wait_until < best.wait_until,
                    None => true,
                };
                if is_free && is_better {
                    best = Some(entry);
                }
            }
            let Some(entry) = best else {
                break;
            };
            entry.wait_until = now.saturating_add(FIRST_WAIT);
            chosen.push(entry.contact.clone());
        }
        chosen
    }

    /// A node couldn't be reached.
    pub fn miss(&mut self, name: &PeerId, now: u64) {
        let mut is_lost = false;
        if let Some(entry) = self.find(name) {
            entry.failures = entry.failures.saturating_add(1);
            let mut wait = FIRST_WAIT;
            for _ in 0..entry.failures.min(MOST_FAILURES) {
                wait = wait.saturating_mul(2);
            }
            entry.wait_until = now.saturating_add(wait.min(LONGEST_WAIT));
            is_lost = entry.failures >= MOST_FAILURES
                && entry.banned_until <= now
                && !entry.is_here
                && entry.score >= 0;
        }
        if is_lost {
            self.remove(name);
        }
    }

    fn remove(&mut self, name: &PeerId) {
        let entries = std::mem::take(&mut self.entries);
        for entry in entries {
            if entry.contact.name != *name {
                self.entries.push(entry);
            }
        }
    }

    /// Whether a node would be let in now: it isn't here already, and isn't banned.
    pub fn lets_in(&self, name: &PeerId, now: u64) -> bool {
        for entry in &self.entries {
            if entry.contact.name == *name {
                return !entry.is_here && entry.banned_until <= now;
            }
        }
        true
    }

    /// A node has proved its name on a new connection. Gives whether it may stay.
    pub fn arrive(&mut self, name: &PeerId, now: u64) -> bool {
        if !self.lets_in(name, now) {
            return false;
        }
        if self.find(name).is_none() {
            let contact = Contact {
                name: *name,
                ip: Vec::new(),
                port: 0,
                quic: 0,
                elsewhere: None,
                votes: 0,
                sync: 0,
                columns: 0,
            };
            self.add(contact, now);
        }
        match self.find(name) {
            Some(entry) => {
                entry.is_here = true;
                entry.arrived_at = now;
                true
            }
            None => false,
        }
    }

    /// A node that had arrived has said that it is on the same chain.
    pub fn stay(&mut self, name: &PeerId) {
        if let Some(entry) = self.find(name) {
            entry.failures = 0;
        }
    }

    /// A node that had arrived is gone before it said what it has. Each time, it is left
    /// alone for longer, but for `wait` at least.
    pub fn lose(&mut self, name: &PeerId, now: u64, wait: u64) {
        if let Some(entry) = self.find(name) {
            entry.is_here = false;
        }
        self.miss(name, now);
        if let Some(entry) = self.find(name) {
            entry.wait_until = entry.wait_until.max(now.saturating_add(wait));
        }
    }

    /// A node that had arrived is gone. It isn't dialed for the next `wait`, and for longer
    /// each time if it goes soon after it came: it may be full without saying so.
    pub fn leave(&mut self, name: &PeerId, now: u64, wait: u64) {
        if let Some(entry) = self.find(name) {
            entry.is_here = false;
            let mut rest = FIRST_WAIT;
            if now.saturating_sub(entry.arrived_at) < SHORT_VISIT {
                for _ in 0..entry.short_visits.min(MOST_FAILURES) {
                    rest = rest.saturating_mul(2);
                }
                entry.short_visits = entry.short_visits.saturating_add(1);
            } else {
                entry.short_visits = 0;
            }
            entry.wait_until = now.saturating_add(rest.min(SHORT_VISIT).max(wait));
        }
    }

    pub fn score(&mut self, name: &PeerId, now: u64) -> i64 {
        match self.find(name) {
            Some(entry) => {
                settle(entry, now);
                entry.score
            }
            None => 0,
        }
    }

    /// Notes a fault. Gives whether the node has to go.
    pub fn blame(&mut self, name: &PeerId, fault: Fault, now: u64) -> bool {
        let Some(entry) = self.find(name) else {
            return false;
        };
        settle(entry, now);
        entry.score = entry.score.saturating_sub(fault.points()).max(LOWEST);
        if entry.score <= FAR_TOO_LOW {
            entry.banned_until = now.saturating_add(BAN);
        }
        entry.score <= TOO_LOW
    }
}

impl Default for Book {
    fn default() -> Book {
        Book::new()
    }
}

/// Halves a score for each time that has passed.
fn settle(entry: &mut Entry, now: u64) {
    let times = now.saturating_sub(entry.since) / HALF_LIFE;
    if times == 0 {
        return;
    }
    entry.since = entry.since.saturating_add(times.saturating_mul(HALF_LIFE));
    for _ in 0..times.min(8) {
        entry.score /= 2;
    }
}
