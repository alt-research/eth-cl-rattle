// What the execution layer says about payloads, and what follows from it if it
// only says so later (optimistic sync).

use crate::store::Store;
use crate::tree::PayloadStatus;
use transition::Invalid;
use types::network::PowBlock;
use types::{NewPayloadRequest, Root, Spec};

/// What the execution layer thinks of a payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Valid,
    /// With the hash of the last payload before it that is valid, if the
    /// execution layer knows. Zeros stand for the time before the merge.
    Invalid(Option<Root>),
    /// It can't tell yet, since it is still syncing.
    Unknown,
}

/// The execution layer, as far as the fork choice needs it.
pub trait Execution {
    /// `None` if the execution layer has no answer. Then nothing changes, and the same block
    /// or payload can come again.
    fn new_payload(&mut self, s: &Spec, request: &NewPayloadRequest) -> Option<Verdict>;

    /// A block from before the merge.
    fn pow_block(&self, hash: &Root) -> Option<PowBlock>;
}

/// What a node knows about a block's payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Payload {
    /// It didn't come, or not yet.
    Missing,
    /// It came, but the execution layer can't tell whether it is valid.
    Optimistic,
    Valid,
    Invalid,
}

/// Says that a block or a payload can come again.
pub(crate) const NO_ANSWER: Invalid = Invalid("the execution layer has no answer");

impl Store {
    pub(crate) fn payload(&self, place: usize) -> Option<Payload> {
        Some(self.entries.get(place)?.payload)
    }

    /// Whether a block's payload came and can be built on.
    pub fn has_payload(&self, place: usize) -> bool {
        matches!(
            self.payload(place),
            Some(Payload::Optimistic | Payload::Valid)
        )
    }

    /// What the execution layer said about a block's payload, if that came.
    pub fn payload_verdict(&self, place: usize) -> Option<Verdict> {
        match self.payload(place)? {
            Payload::Missing => None,
            Payload::Optimistic => Some(Verdict::Unknown),
            Payload::Valid => Some(Verdict::Valid),
            Payload::Invalid => Some(Verdict::Invalid(None)),
        }
    }

    /// Whether the head's chain still has payloads that may turn out to be
    /// invalid.
    pub fn is_optimistic(&self, place: usize) -> bool {
        if self.payload(place) == Some(Payload::Optimistic) {
            return true;
        }
        match self.last_payload_before(place) {
            Some(before) => self.payload(before) == Some(Payload::Optimistic),
            None => false,
        }
    }

    /// Takes a later verdict on the payload of a block.
    pub fn on_verdict(&mut self, place: usize, verdict: Verdict) {
        match verdict {
            Verdict::Unknown => {}
            Verdict::Valid => self.mark_valid(place),
            Verdict::Invalid(last_valid) => self.mark_invalid(place, last_valid),
        }
    }

    /// A valid payload only builds on valid ones.
    pub(crate) fn mark_valid(&mut self, place: usize) {
        let mut next = Some(place);
        for _ in 0..self.entries.len() {
            let Some(place) = next else {
                return;
            };
            match self.entries.get_mut(place) {
                Some(entry) if entry.payload == Payload::Optimistic => {
                    entry.payload = Payload::Valid;
                }
                _ => return,
            }
            next = self.last_payload_before(place);
        }
    }

    /// Everything after the last valid payload is invalid.
    pub(crate) fn mark_invalid(&mut self, place: usize, last_valid: Option<Root>) {
        let first = match last_valid {
            Some(last_valid) => self.first_invalid(place, &last_valid),
            None => place,
        };
        match self.entries.get_mut(first) {
            Some(entry) if entry.payload == Payload::Optimistic => {
                entry.payload = Payload::Invalid;
                entry.is_invalid = entry.is_invalid || !entry.has_late_payload();
            }
            _ => return,
        }
        // All that builds on it comes later in the list.
        for i in first.saturating_add(1)..self.entries.len() {
            if self.builds_on_invalid(i)
                && let Some(entry) = self.entries.get_mut(i)
            {
                entry.is_invalid = true;
                if entry.payload != Payload::Missing {
                    entry.payload = Payload::Invalid;
                }
            }
        }
        if let Some(boosted) = self.boosted
            && let Some(entry) = self.entries.get(boosted)
            && entry.is_invalid
        {
            self.boosted = None;
        }
    }

    /// The first block whose payload is wrong, if one is and `last_valid` is the
    /// hash of the last right one.
    fn first_invalid(&self, place: usize, last_valid: &Root) -> usize {
        let mut first = place;
        for _ in 0..self.entries.len() {
            let Some(before) = self.last_payload_before(first) else {
                // Zeros stand for the time before the merge.
                return if *last_valid == [0; 32] { first } else { place };
            };
            let Some(entry) = self.entries.get(before) else {
                return place;
            };
            if entry.payload != Payload::Optimistic || entry.block_hash == *last_valid {
                // A hash that isn't in the chain says nothing.
                let is_there = entry.block_hash == *last_valid || *last_valid == [0; 32];
                return if is_there { first } else { place };
            }
            first = before;
        }
        place
    }

    fn builds_on_invalid(&self, place: usize) -> bool {
        let Some(parent) = self.parent_node(place) else {
            return false;
        };
        let Some(entry) = self.entries.get(parent.place) else {
            return false;
        };
        entry.is_invalid
            || parent.status == PayloadStatus::Full && entry.payload == Payload::Invalid
    }
}
