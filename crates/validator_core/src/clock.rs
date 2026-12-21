// When a slot begins, and when in it something is due.

use types::{Fork, Spec};

/// How many parts a slot has for the settings that end in `_bps`.
const PARTS: u64 = 10_000;

/// A network's slots. All times are milliseconds since 1970.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Clock {
    pub genesis: u64,
    pub slot_length: u64,
    pub slots_per_epoch: u64,
}

/// What validators do at a fixed time in a slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Moment {
    Vote,
    Aggregate,
    SyncMessage,
    Contribution,
    /// What the payload committee has seen of the block's payload, from Gloas on.
    PayloadVote,
}

impl Clock {
    /// `genesis_time` is in seconds, as in a state.
    pub fn new(s: &Spec, genesis_time: u64) -> Clock {
        Clock {
            genesis: genesis_time.saturating_mul(1000),
            slot_length: s.slot_duration_ms.max(1),
            slots_per_epoch: s.slots_per_epoch.max(1),
        }
    }

    /// The slot at a time. `None` before the genesis.
    pub fn slot_at(&self, now: u64) -> Option<u64> {
        now.checked_sub(self.genesis)?.checked_div(self.slot_length)
    }

    pub fn start_of(&self, slot: u64) -> u64 {
        self.genesis
            .saturating_add(slot.saturating_mul(self.slot_length))
    }

    /// A time in a slot, in parts of ten thousand.
    pub fn part_of(&self, slot: u64, parts: u64) -> u64 {
        self.start_of(slot)
            .saturating_add(self.slot_length.saturating_mul(parts) / PARTS)
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        slot.checked_div(self.slots_per_epoch).unwrap_or(0)
    }

    pub fn first_slot(&self, epoch: u64) -> u64 {
        epoch.saturating_mul(self.slots_per_epoch)
    }

    /// When something is due in a slot.
    pub fn due(&self, s: &Spec, slot: u64, moment: Moment) -> u64 {
        let is_gloas = s.fork_at(self.epoch_of(slot)) >= Fork::Gloas;
        let parts = match (moment, is_gloas) {
            (Moment::Vote, false) => s.attestation_due_bps,
            (Moment::Vote, true) => s.attestation_due_bps_gloas,
            (Moment::Aggregate, false) => s.aggregate_due_bps,
            (Moment::Aggregate, true) => s.aggregate_due_bps_gloas,
            (Moment::SyncMessage, false) => s.sync_message_due_bps,
            (Moment::SyncMessage, true) => s.sync_message_due_bps_gloas,
            (Moment::Contribution, false) => s.contribution_due_bps,
            (Moment::Contribution, true) => s.contribution_due_bps_gloas,
            (Moment::PayloadVote, _) => s.payload_attestation_due_bps,
        };
        self.part_of(slot, parts)
    }
}
