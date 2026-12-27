// Looking out for a second program that signs with the same keys.
//
// Each validator is looked out for from the epoch in which its key is first known here with
// its index, N: soon after the program starts, or after the key manager adds the key. It signs
// nothing before the network was silent about it for all of N + 1, for which it is asked near
// the end of N + 2. What was seen in N can be our own, from before a restart, or the program's
// that had the key before it moved here. An answer that is missing or incomplete doesn't count
// as silence.

use slashing_protection::Pubkey;
use table::{Set, Table};

/// Whether the validators may sign.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Some of them wait, until near the end of this epoch at least, if nobody is seen before.
    Wait(u64),
    Free,
    /// Someone else signs with this validator's key.
    Seen(u64),
}

/// What is known of one validator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Watch {
    /// The epoch in which it began.
    since: u64,
    is_free: bool,
}

pub struct Lookout {
    is_on: bool,
    /// The keys that are looked out for, with their validators' indices.
    keys: Table<Pubkey, u64>,
    /// By index. From Izar on, the chain knows a validator by its other key, and our own
    /// messages under the first one aren't anyone else's: both keys share this.
    validators: Table<u64, Watch>,
    seen: Option<u64>,
}

impl Lookout {
    /// Without a lookout, anyone may sign.
    pub fn off() -> Lookout {
        Lookout {
            is_on: false,
            keys: Table::new(),
            validators: Table::new(),
            seen: None,
        }
    }

    /// With a lookout, a key signs only once `watch` and `take` have found it free.
    pub fn on() -> Lookout {
        Lookout {
            is_on: true,
            keys: Table::new(),
            validators: Table::new(),
            seen: None,
        }
    }

    /// Looks out for a key from an epoch on, unless that is done already. Before the genesis,
    /// `epoch` is `None`, and there is nothing to look out for.
    pub fn watch(&mut self, pubkey: &Pubkey, index: u64, epoch: Option<u64>) {
        if !self.is_on || self.keys.contains(pubkey) {
            return;
        }
        self.keys.insert(*pubkey, index);
        if !self.validators.contains(&index) {
            let watch = Watch {
                since: epoch.unwrap_or(0),
                is_free: epoch.is_none(),
            };
            self.validators.insert(index, watch);
        }
    }

    /// A key that comes anew: whatever was found out about its validator doesn't count any
    /// more, since it may have signed elsewhere meanwhile.
    pub fn forget(&mut self, pubkey: &Pubkey) {
        let Some(&index) = self.keys.get(pubkey) else {
            return;
        };
        self.keys.retain(|_, other| *other != index);
        self.validators.retain(|other, _| *other != index);
    }

    /// Forgets the keys that are gone, so that what others sign with them later is theirs.
    pub fn keep(&mut self, pubkeys: &[Pubkey]) {
        let mut here: Set<Pubkey> = Set::new();
        for pubkey in pubkeys {
            here.insert(*pubkey, ());
        }
        self.keys.retain(|pubkey, _| here.contains(pubkey));
        let mut indices: Set<u64> = Set::new();
        for (_, index) in self.keys.entries() {
            indices.insert(*index, ());
        }
        self.validators.retain(|index, _| indices.contains(index));
    }

    pub fn verdict(&self) -> Verdict {
        if let Some(index) = self.seen {
            return Verdict::Seen(index);
        }
        let mut is_waiting = false;
        let mut until: u64 = 0;
        for (_, watch) in self.validators.entries() {
            if !watch.is_free {
                is_waiting = true;
                until = until.max(watch.since.saturating_add(2));
            }
        }
        if is_waiting {
            Verdict::Wait(until)
        } else {
            Verdict::Free
        }
    }

    /// Whether a key may sign. With a lookout, one that isn't known to be free may not.
    pub fn may_sign(&self, pubkey: &Pubkey) -> bool {
        if !self.is_on {
            return true;
        }
        if self.seen.is_some() {
            return false;
        }
        let Some(index) = self.keys.get(pubkey) else {
            return false;
        };
        match self.validators.get(index) {
            Some(watch) => watch.is_free,
            None => false,
        }
    }

    /// Takes the answer about an epoch, near the end of `now`. `seen` says who was live. The
    /// epoch `now` itself has to come first, since the one before can end the lookout.
    pub fn take(&mut self, now: u64, epoch: u64, seen: &[(u64, bool)]) {
        if self.seen.is_some() {
            return;
        }
        for (index, is_live) in seen {
            let Some(watch) = self.validators.get_mut(index) else {
                continue;
            };
            if watch.is_free || epoch <= watch.since {
                continue;
            }
            if *is_live {
                self.seen = Some(*index);
                return;
            }
            if epoch < now {
                watch.is_free = true;
            }
        }
    }
}
