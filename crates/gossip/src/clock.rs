// When messages may come. Clocks differ a little, so each bound has some
// slack.

use crate::gate::Gate;
use transition::math::divide;
use types::Spec;

impl<'a> Gate<'a> {
    fn slack(&self) -> u64 {
        self.store.s.maximum_gossip_clock_disparity
    }

    /// The first slot of an epoch, or the last one of all.
    pub(crate) fn start_of(&self, epoch: u64) -> u64 {
        epoch.saturating_mul(self.store.s.slots_per_epoch)
    }

    /// When a slot starts.
    pub(crate) fn start_ms(&self, slot: u64) -> u64 {
        slot.saturating_mul(self.store.s.slot_duration_ms)
            .saturating_add(self.store.genesis_time_ms)
    }

    pub(crate) fn slot(&self) -> u64 {
        let since_genesis = self.time_ms.saturating_sub(self.store.genesis_time_ms);
        divide(since_genesis, self.store.s.slot_duration_ms)
    }

    /// Whether a slot hasn't started on anyone's clock.
    pub(crate) fn is_future(&self, slot: u64) -> bool {
        self.time_ms.saturating_add(self.slack()) < self.start_ms(slot)
    }

    /// Whether it may be one of `count` slots from this one on.
    fn is_within(&self, slot: u64, count: u64) -> bool {
        let end = self.start_ms(slot.saturating_add(count));
        !self.is_future(slot) && self.time_ms <= end.saturating_add(self.slack())
    }

    pub(crate) fn is_now(&self, slot: u64) -> bool {
        self.is_within(slot, 1)
    }

    /// Whether a slot has started on everyone's clock.
    pub(crate) fn has_started(&self, slot: u64) -> bool {
        self.time_ms > self.start_ms(slot).saturating_add(self.slack())
    }

    /// Whether attestations of a slot can still get into a block.
    pub(crate) fn is_time_for_attestation(&self, s: &Spec, slot: u64) -> bool {
        if !s.has(types::Fork::Deneb) {
            return self.is_within(slot, s.attestation_propagation_slot_range.saturating_add(1));
        }
        // EIP-7045 lets them in until the end of the next epoch.
        let start = self.start_of(divide(slot, s.slots_per_epoch));
        !self.is_future(slot) && self.is_within(start, s.slots_per_epoch.saturating_mul(2))
    }
}
