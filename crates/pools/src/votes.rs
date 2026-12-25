// Votes of one committee for the same thing, and how to put them together.
//
// Signatures can only be added up if nobody is in both sums, and a sum can't be
// taken apart. So aggregates that overlap are kept side by side, and it is only
// decided for a block which of them to join.

use bls::Signature;
use transition::{Invalid, Outcome};
use types::Bits;

/// How many aggregates are kept for one committee.
const MOST_AGGREGATES: usize = 16;

/// A signature as a point. `known` is one that was decoded before, as when it was checked. If
/// it has the same bytes, it is the same point, and nothing has to be decoded again.
pub(crate) fn decoded(
    signature: &types::Signature,
    known: Option<Signature>,
) -> Outcome<Signature> {
    if let Some(known) = known {
        if known.to_bytes() == *signature {
            return Ok(known);
        }
    }
    match Signature::from_bytes(signature) {
        Some(signature) => Ok(signature),
        None => Err(Invalid("a signature is no valid point")),
    }
}

struct Aggregate<C> {
    bits: Bits<C>,
    signature: Signature,
}

impl<C> Clone for Aggregate<C> {
    fn clone(&self) -> Aggregate<C> {
        Aggregate {
            bits: self.bits.clone(),
            signature: self.signature,
        }
    }
}

/// The votes of one committee.
pub struct Group<C> {
    /// How many members the committee has.
    length: usize,
    /// None of them has all the votes of another one.
    aggregates: Vec<Aggregate<C>>,
    /// Votes that came alone, by their place in the committee.
    singles: Vec<(usize, Signature)>,
}

impl<C> Clone for Group<C> {
    fn clone(&self) -> Group<C> {
        Group {
            length: self.length,
            aggregates: self.aggregates.clone(),
            singles: self.singles.clone(),
        }
    }
}

/// Some votes of a committee that can be added up.
pub struct Choice<C> {
    pub bits: Bits<C>,
    /// What to add up.
    pub signatures: Vec<Signature>,
    pub worth: u64,
}

/// Whether every bit of `few` is in `many`. They have the same length.
fn is_within<C>(few: &Bits<C>, many: &Bits<C>) -> bool {
    for (a, b) in few.as_bytes().iter().zip(many.as_bytes().iter()) {
        if *a & !*b != 0 {
            return false;
        }
    }
    true
}

fn has_common<C>(one: &Bits<C>, other: &Bits<C>) -> bool {
    for (a, b) in one.as_bytes().iter().zip(other.as_bytes().iter()) {
        if *a & *b != 0 {
            return true;
        }
    }
    false
}

/// What the votes with a bit are worth together.
fn worth_of<C>(bits: &Bits<C>, worths: &[u64]) -> u64 {
    let mut sum: u64 = 0;
    let mut place = 0usize;
    for worth in worths {
        if *worth > 0 && bits.get(place) {
            sum = sum.saturating_add(*worth);
        }
        place = place.saturating_add(1);
    }
    sum
}

impl<C> Group<C> {
    pub fn new(length: usize) -> Group<C> {
        Group {
            length,
            aggregates: Vec::new(),
            singles: Vec::new(),
        }
    }

    /// How many members the committee has.
    pub fn members(&self) -> usize {
        self.length
    }

    /// Adds the vote of the member at a place. Says whether it's new.
    pub fn add_single(&mut self, place: usize, signature: Signature) -> bool {
        if place >= self.length {
            return false;
        }
        for (known, _) in &self.singles {
            if *known == place {
                return false;
            }
        }
        self.singles.push((place, signature));
        true
    }

    /// Adds votes that are put together already. Says whether there is something
    /// new in them.
    pub fn add_aggregate(&mut self, bits: &Bits<C>, signature: Signature) -> bool {
        let count = bits.count();
        if bits.len() != self.length || count == 0 {
            return false;
        }
        if count == 1 {
            for place in 0..self.length {
                if bits.get(place) {
                    return self.add_single(place, signature);
                }
            }
            return false;
        }
        for known in &self.aggregates {
            if is_within(bits, &known.bits) {
                return false;
            }
        }
        let mut kept = Vec::with_capacity(self.aggregates.len());
        for known in &self.aggregates {
            if !is_within(&known.bits, bits) {
                kept.push(known.clone());
            }
        }
        if kept.len() >= MOST_AGGREGATES {
            // The one with the fewest votes goes, if it isn't the new one.
            let mut fewest = count;
            let mut place = kept.len();
            let mut i = 0usize;
            for known in &kept {
                let votes = known.bits.count();
                if votes < fewest {
                    fewest = votes;
                    place = i;
                }
                i = i.saturating_add(1);
            }
            if place >= kept.len() {
                return false;
            }
            kept.remove(place);
        }
        kept.push(Aggregate {
            bits: bits.clone(),
            signature,
        });
        self.aggregates = kept;
        true
    }

    /// The votes to put together, if the one at each place is worth so much. It
    /// starts with the best aggregate, and joins others as long as nobody is in
    /// two of them, and then single votes. `None` if nothing is worth anything.
    pub fn choose(&self, worths: &[u64]) -> Option<Choice<C>> {
        let mut choice = Choice {
            bits: Bits::zeros(self.length),
            signatures: Vec::new(),
            worth: 0,
        };
        for _ in 0..self.aggregates.len() {
            let mut best: Option<(&Aggregate<C>, u64)> = None;
            for aggregate in &self.aggregates {
                if has_common(&aggregate.bits, &choice.bits) {
                    continue;
                }
                let worth = worth_of(&aggregate.bits, worths);
                let is_better = match best {
                    Some((_, most)) => worth > most,
                    None => worth > 0,
                };
                if is_better {
                    best = Some((aggregate, worth));
                }
            }
            let Some((aggregate, worth)) = best else {
                break;
            };
            for place in 0..self.length {
                if aggregate.bits.get(place) {
                    choice.bits.set(place, true);
                }
            }
            choice.signatures.push(aggregate.signature);
            choice.worth = choice.worth.saturating_add(worth);
        }
        for (place, signature) in &self.singles {
            let worth = match worths.get(*place) {
                Some(worth) => *worth,
                None => 0,
            };
            if worth > 0 && !choice.bits.get(*place) {
                choice.bits.set(*place, true);
                choice.signatures.push(*signature);
                choice.worth = choice.worth.saturating_add(worth);
            }
        }
        if choice.signatures.is_empty() {
            None
        } else {
            Some(choice)
        }
    }

    /// The most votes that can be put together.
    pub fn most(&self) -> Option<Choice<C>> {
        self.choose(&vec![1; self.length])
    }
}

impl<C> Choice<C> {
    pub fn signature(&self) -> types::Signature {
        Signature::aggregate(&self.signatures).to_bytes()
    }
}
