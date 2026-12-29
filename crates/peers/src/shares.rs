// Who gets the places if there aren't enough for all. A limit for all together isn't enough:
// a few who send much would have all of them. So whoever has the most gives something up for a
// new thing, but never so that the new one's owner would then have as much. Nobody can fill
// all places that way, and nobody can push out somebody who has little.

/// Whose things those are that this node itself has made or needs. They always find room.
pub const OWN: u64 = 0;

/// One of the things that wait for something.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Waiting {
    /// Its place among all that the caller has.
    pub place: usize,
    pub owner: u64,
    pub bytes: usize,
    /// Those that came later have a higher number.
    pub order: u64,
}

/// How many things may wait, and how many bytes they may have together.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Room {
    pub places: usize,
    pub bytes: usize,
}

impl Room {
    /// What a thing takes of the room: its bytes, and as many as there are for each place.
    fn weight(&self, bytes: usize) -> usize {
        let place = self.bytes.checked_div(self.places).unwrap_or(0);
        bytes.saturating_add(place).max(1)
    }

    /// The places of those that have to go for a new thing of `owner` with so many bytes.
    /// `None` if there is no room for it.
    pub fn make(&self, all: &[Waiting], owner: u64, bytes: usize) -> Option<Vec<usize>> {
        let mut left = Vec::with_capacity(all.len());
        let mut taken = bytes;
        for thing in all {
            left.push(*thing);
            taken = taken.saturating_add(thing.bytes);
        }
        let mut gone = Vec::new();
        for _ in 0..=all.len() {
            if left.len() < self.places && taken <= self.bytes {
                return Some(gone);
            }
            let last = self.who_gives_way(&left, owner, bytes)?;
            left.retain(|thing| thing.place != last.place);
            taken = taken.saturating_sub(last.bytes);
            gone.push(last.place);
        }
        None
    }

    /// The last thing of whoever has the most, unless the new one's owner would then have as
    /// much. This node's own things stay.
    fn who_gives_way(&self, all: &[Waiting], owner: u64, bytes: usize) -> Option<Waiting> {
        let mut sums: Vec<(u64, usize)> = Vec::new();
        for thing in all {
            let weight = self.weight(thing.bytes);
            let mut is_known = false;
            for (other, sum) in sums.iter_mut() {
                if *other == thing.owner {
                    *sum = sum.saturating_add(weight);
                    is_known = true;
                }
            }
            if !is_known {
                sums.push((thing.owner, weight));
            }
        }
        let mut mine = if owner == OWN { 0 } else { self.weight(bytes) };
        let mut most: Option<(u64, usize)> = None;
        for (other, sum) in &sums {
            if *other == OWN {
                continue;
            }
            if *other == owner {
                mine = mine.saturating_add(*sum);
            }
            if most.is_none_or(|(_, most)| *sum > most) {
                most = Some((*other, *sum));
            }
        }
        let (heaviest, sum) = most?;
        if sum <= mine {
            return None;
        }
        let mut last: Option<Waiting> = None;
        for thing in all {
            if thing.owner == heaviest && last.is_none_or(|last| thing.order >= last.order) {
                last = Some(*thing);
            }
        }
        last
    }
}

/// All but those at some places.
pub fn without<T>(all: Vec<T>, gone: &[usize]) -> Vec<T> {
    if gone.is_empty() {
        return all;
    }
    let mut left = Vec::with_capacity(all.len());
    for (place, thing) in all.into_iter().enumerate() {
        if !gone.contains(&place) {
            left.push(thing);
        }
    }
    left
}
