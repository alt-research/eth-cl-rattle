// A map that keeps what it was given until it is cleared. Unlike the standard library's,
// it is proved never to panic, whatever its keys are.
//
// The hash of a key is no secret. Who could choose very many keys could make lookups slow,
// so the crates only note keys that cost something: signed messages, blocks and deposits.

/// Something to look values up by.
pub trait Key: Copy + PartialEq {
    /// A number that depends on all of the key. Different keys should seldom have the
    /// same one, but nothing goes wrong if they do.
    fn mix(&self) -> u64;
}

/// One step of the hash FNV-1a.
fn step(hash: u64, byte: u8) -> u64 {
    (hash ^ byte as u64).wrapping_mul(0x0100_0000_01b3)
}

const START: u64 = 0xcbf2_9ce4_8422_2325;

impl<const N: usize> Key for [u8; N] {
    fn mix(&self) -> u64 {
        let mut hash = START;
        for byte in self {
            hash = step(hash, *byte);
        }
        // The low bits are the best, and the table takes those.
        hash ^ hash >> 32
    }
}

impl Key for u64 {
    fn mix(&self) -> u64 {
        let spread = (*self ^ START).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        spread ^ spread >> 32
    }
}

/// One number for two, which depends on their order.
fn join(a: u64, b: u64) -> u64 {
    (a.rotate_left(23) ^ b).mix()
}

impl<A: Key, B: Key> Key for (A, B) {
    fn mix(&self) -> u64 {
        join(self.0.mix(), self.1.mix())
    }
}

impl<A: Key, B: Key, C: Key> Key for (A, B, C) {
    fn mix(&self) -> u64 {
        join(join(self.0.mix(), self.1.mix()), self.2.mix())
    }
}

/// Keys without values.
pub type Set<K> = Table<K, ()>;

pub struct Table<K, V> {
    /// In the order in which they came.
    entries: Vec<(K, V)>,
    /// Places in `entries`, counted from one. Zero where there is nothing. At most half
    /// of them are in use, so a search soon meets a zero.
    slots: Vec<u32>,
}

impl<K: Key, V: Clone> Table<K, V> {
    pub fn new() -> Table<K, V> {
        Table {
            entries: Vec::new(),
            slots: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// In the order in which their keys came.
    pub fn entries(&self) -> &[(K, V)] {
        &self.entries
    }

    /// The slot with a key, or the empty one where it would go.
    fn slot_of(&self, key: &K) -> usize {
        let slots = &self.slots[..];
        let count = slots.len();
        let mut slot = (key.mix() as usize).checked_rem(count).unwrap_or(0);
        let mut left = count;
        while left > 0 && slot < count {
            left -= 1;
            match self.entries.get((slots[slot] as usize).wrapping_sub(1)) {
                Some((known, _)) if *known != *key => {}
                _ => return slot,
            }
            slot += 1;
            if slot == count {
                slot = 0;
            }
        }
        slot
    }

    /// The place in `entries` of a key that is there.
    fn find(&self, key: &K) -> Option<usize> {
        let slot = self.slot_of(key);
        let place = (*self.slots.get(slot)? as usize).checked_sub(1)?;
        match self.entries.get(place) {
            Some((known, _)) if *known == *key => Some(place),
            _ => None,
        }
    }

    /// Where a key is among the entries. It stays there until `retain` or
    /// `clear` takes something out.
    pub fn place_of(&self, key: &K) -> Option<usize> {
        self.find(key)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        let place = self.find(key)?;
        match self.entries.get(place) {
            Some((_, value)) => Some(value),
            None => None,
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let place = self.find(key)?;
        match self.entries.get_mut(place) {
            Some((_, value)) => Some(value),
            None => None,
        }
    }

    pub fn contains(&self, key: &K) -> bool {
        self.find(key).is_some()
    }

    /// Makes room for twice as many entries.
    fn grow(&mut self) {
        let count = self.slots.len().saturating_mul(2).max(16);
        self.slots = vec![0; count];
        let mut place = 0;
        while place < self.entries.len() {
            let key = self.entries[place].0;
            place += 1;
            let slot = self.slot_of(&key);
            if let Some(slot) = self.slots.get_mut(slot) {
                *slot = place as u32;
            }
        }
    }

    /// Adds a value, in place of an earlier one with the same key. A table with 2^32 - 1 entries,
    /// of many gigabytes, takes no more.
    pub fn insert(&mut self, key: K, value: V) {
        if let Some(place) = self.find(&key) {
            if let Some(entry) = self.entries.get_mut(place) {
                *entry = (key, value);
            }
            return;
        }
        if self.entries.len() >= u32::MAX as usize {
            return;
        }
        if self.entries.len() >= self.slots.len() / 2 {
            self.grow();
        }
        let slot = self.slot_of(&key);
        self.entries.push((key, value));
        let place = self.entries.len();
        if let Some(slot) = self.slots.get_mut(slot) {
            *slot = place as u32;
        }
    }

    /// Forgets all entries that a condition doesn't hold for.
    pub fn retain(&mut self, keeps: impl Fn(&K, &V) -> bool) {
        let old = std::mem::take(&mut self.entries);
        self.slots.clear();
        for (key, value) in old {
            if keeps(&key, &value) {
                self.insert(key, value);
            }
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.slots.clear();
    }
}

impl<K: Key, V: Clone> Default for Table<K, V> {
    fn default() -> Table<K, V> {
        Table::new()
    }
}
