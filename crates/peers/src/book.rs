// The other nodes that this one has heard of. Each has a score, which starts at zero,
// falls with each fault, and halves with time. A node whose score is too low has to go,
// and one that is far too low is kept out for a while.
//
// Anybody can make up records, with any address, and names cost nothing. So the book tells
// apart who was only named by others, who has answered from the address in its record, and who
// was there when this node dialed it. Of the many that are only named, none pushes out one of
// the others, and every second one that is dialed is one that is surely there.

use crate::area::{Area, is_of_internet};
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

/// How many nodes are remembered. The network has some thousands, and a node needs about a
/// hundred of them.
const MOST_CONTACTS: usize = 2000;

/// How many of them may be at one address of the internet, or in one /64 of IPv6, and how many
/// in a /24, or a /48. discv5 has at most ten of a /24 in its table, and one address can have
/// no more than eight connections here.
const MOST_AT_ONE: usize = 8;
const MOST_NEAR: usize = 64;

/// How many banned nodes are remembered. Then those go first whose ban ends first.
const MOST_BANNED: usize = 500;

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

/// How sure it is that a node is there.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Standing {
    /// Somebody has named it, or it has called.
    Named,
    /// It has answered from an address in its record.
    Answered,
    /// This node has dialed it, and it is on the same chain.
    Met,
}

/// A node, and where it can be reached.
#[derive(Clone, PartialEq, Eq)]
pub struct Contact {
    pub name: PeerId,
    /// The number of its record, or 0 if there is none. A later one is newer.
    pub sequence: u64,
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
    /// The address of its record in each family, and the network that this is in.
    areas: Vec<(Area, Area)>,
    standing: Standing,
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
    /// Whether the next one that is dialed has to be one that is surely there.
    is_sure_next: bool,
}

/// The addresses of the internet at which a node is, as those may be shared out.
fn areas_of(contact: &Contact) -> Vec<(Area, Area)> {
    let mut areas = Vec::new();
    if is_of_internet(&contact.ip) {
        areas.push((Area::one(&contact.ip), Area::network(&contact.ip)));
    }
    if let Some(other) = &contact.elsewhere
        && is_of_internet(&other.ip)
    {
        areas.push((Area::one(&other.ip), Area::network(&other.ip)));
    }
    areas
}

impl Entry {
    fn new(contact: Contact, standing: Standing, now: u64) -> Entry {
        Entry {
            areas: areas_of(&contact),
            contact,
            standing,
            score: 0,
            since: now,
            wait_until: 0,
            banned_until: 0,
            failures: 0,
            is_here: false,
            arrived_at: 0,
            short_visits: 0,
        }
    }

    /// Whether it is at an address of an area, or in a network.
    fn is_in(&self, area: &Area) -> bool {
        for (one, network) in &self.areas {
            if one == area || network == area {
                return true;
            }
        }
        false
    }

    /// Whether this one is forgotten before another one: first those that this node can't dial,
    /// then those that it's less sure of, and then those that were away more often.
    fn goes_before(&self, other: &Entry) -> bool {
        let has_address = !self.contact.ip.is_empty();
        if has_address == other.contact.ip.is_empty() {
            return !has_address;
        }
        if self.standing != other.standing {
            return self.standing < other.standing;
        }
        self.failures > other.failures
    }
}

impl Book {
    pub fn new() -> Book {
        Book {
            entries: Vec::new(),
            is_sure_next: true,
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

    /// Forgets a node of an area, or of all, that is no surer than `standing`. If they are all
    /// alike, it is the one that was heard of first. Those that are here stay, and those that
    /// are banned, so that none of them starts anew. Gives whether there was one.
    fn forget_one(&mut self, area: Option<&Area>, standing: Standing, now: u64) -> bool {
        let mut worst: Option<&Entry> = None;
        for entry in &self.entries {
            let is_out = entry.is_here
                || entry.banned_until > now
                || entry.standing > standing
                || area.is_some_and(|area| !entry.is_in(area));
            if !is_out && worst.is_none_or(|worst| entry.goes_before(worst)) {
                worst = Some(entry);
            }
        }
        let Some(name) = worst.map(|worst| worst.contact.name) else {
            return false;
        };
        self.remove(&name);
        true
    }

    fn count_in(&self, area: &Area) -> usize {
        let mut count = 0usize;
        for entry in &self.entries {
            if entry.is_in(area) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Makes room for a node at its addresses, and in their networks, if there is some for it.
    fn has_room_near(&mut self, contact: &Contact, standing: Standing, now: u64) -> bool {
        for (one, network) in areas_of(contact) {
            for (area, most) in [(one, MOST_AT_ONE), (network, MOST_NEAR)] {
                if self.count_in(&area) >= most && !self.forget_one(Some(&area), standing, now) {
                    return false;
                }
            }
        }
        true
    }

    /// Forgets some if there are too many, as those that call are let in all the same.
    fn trim(&mut self, now: u64) {
        let mut banned = 0usize;
        let mut first: Option<(u64, PeerId)> = None;
        for entry in &self.entries {
            if entry.banned_until > now && !entry.is_here {
                banned = banned.saturating_add(1);
                if first.is_none_or(|(until, _)| entry.banned_until < until) {
                    first = Some((entry.banned_until, entry.contact.name));
                }
            }
        }
        if banned > MOST_BANNED
            && let Some((_, name)) = first
        {
            self.remove(&name);
        }
        if self.entries.len() > MOST_CONTACTS {
            self.forget_one(None, Standing::Met, now);
        }
    }

    /// Notes where a node can be reached, as its record says. `has_answered` says whether it
    /// was there. Otherwise it may be made up.
    pub fn meet(&mut self, contact: Contact, has_answered: bool, now: u64) {
        let standing = if has_answered {
            Standing::Answered
        } else {
            Standing::Named
        };
        let mut is_known = false;
        let mut has_moved = true;
        if let Some(entry) = self.find(&contact.name) {
            // Anybody can still have an old record.
            if contact.sequence < entry.contact.sequence {
                return;
            }
            is_known = true;
            has_moved = entry.areas != areas_of(&contact);
        }
        if has_moved && !self.has_room_near(&contact, standing, now) {
            return;
        }
        let is_full = self.entries.len() >= MOST_CONTACTS;
        if !is_known && is_full && !self.forget_one(None, standing, now) {
            return;
        }
        match self.find(&contact.name) {
            Some(entry) => {
                if entry.contact.ip != contact.ip || entry.contact.port != contact.port {
                    entry.failures = 0;
                    entry.standing = Standing::Named;
                }
                entry.standing = entry.standing.max(standing);
                entry.areas = areas_of(&contact);
                entry.contact = contact;
            }
            None => {
                self.entries.push(Entry::new(contact, standing, now));
            }
        }
    }

    /// Whether a node could be dialed now.
    fn is_free(entry: &Entry, now: u64) -> bool {
        !entry.is_here
            && !entry.contact.ip.is_empty()
            && entry.wait_until <= now
            && entry.banned_until <= now
    }

    /// How many nodes that suit could be dialed now, up to `most`. Those that were only named
    /// don't count, as they may not exist.
    pub fn free(&self, now: u64, most: usize, suits: &impl Fn(&Contact) -> bool) -> usize {
        let mut count = 0usize;
        for entry in &self.entries {
            if count >= most {
                break;
            }
            if entry.standing > Standing::Named
                && Book::is_free(entry, now)
                && suits(&entry.contact)
            {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Up to `count` nodes to dial now that suit. Every second one is one that is surely
    /// there, as long as there are some. Whoever wasn't tried for longest comes first.
    pub fn to_dial(
        &mut self,
        now: u64,
        count: usize,
        suits: &impl Fn(&Contact) -> bool,
    ) -> Vec<Contact> {
        let mut chosen = Vec::new();
        for _ in 0..count {
            let is_sure_next = self.is_sure_next;
            let mut best: Option<&mut Entry> = None;
            for entry in self.entries.iter_mut() {
                if !Book::is_free(entry, now) || !suits(&entry.contact) {
                    continue;
                }
                let is_better = match &best {
                    Some(best) => {
                        let is_sure = entry.standing > Standing::Named;
                        let is_best_sure = best.standing > Standing::Named;
                        if is_sure_next && is_sure != is_best_sure {
                            is_sure
                        } else {
                            entry.wait_until < best.wait_until
                        }
                    }
                    None => true,
                };
                if is_better {
                    best = Some(entry);
                }
            }
            let Some(entry) = best else {
                break;
            };
            entry.wait_until = now.saturating_add(FIRST_WAIT);
            chosen.push(entry.contact.clone());
            self.is_sure_next = !is_sure_next;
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
                sequence: 0,
                ip: Vec::new(),
                port: 0,
                quic: 0,
                elsewhere: None,
                votes: 0,
                sync: 0,
                columns: 0,
            };
            let entry = Entry::new(contact, Standing::Named, now);
            self.entries.push(entry);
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

    /// A node that had arrived has said that it is on the same chain. If this node had dialed
    /// it, it is surely where its record says.
    pub fn stay(&mut self, name: &PeerId, was_dialed: bool) {
        if let Some(entry) = self.find(name) {
            entry.failures = 0;
            if was_dialed {
                entry.standing = Standing::Met;
            }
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
        self.trim(now);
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
        self.trim(now);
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
