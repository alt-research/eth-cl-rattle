// What light clients get on gossip: the latest header that the sync committee has signed,
// and what was final then. A full node only passes on what it has made itself, so the
// checks are about whether a message is new and comes late enough.

use crate::gate::{Gate, Verdict, or_ignore, or_known, or_reject};
use transition::math::divide;
use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::{Fork, SyncAggregate};

/// What this node has passed on or sent last.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct LightSent {
    /// The slot of the final header, and whether most of the committee had signed.
    pub finality: Option<(u64, bool)>,
    /// The slot of the header that was signed.
    pub optimistic: Option<u64>,
}

/// Whether at least two thirds of the committee have signed.
pub fn has_most_signers(aggregate: &SyncAggregate) -> bool {
    let bits = &aggregate.sync_committee_bits;
    bits.count().saturating_mul(3) >= bits.len().saturating_mul(2)
}

impl LightSent {
    /// Whether a finality update tells more than the last one: a later final header, or
    /// the same one that most of the committee signed now.
    pub fn is_new_finality(&self, update: &LightClientFinalityUpdate) -> bool {
        let slot = update.finalized_header.beacon.slot;
        match self.finality {
            None => true,
            Some((last, had_most)) => {
                slot > last || slot == last && !had_most && has_most_signers(&update.sync_aggregate)
            }
        }
    }

    pub fn is_new_optimistic(&self, update: &LightClientOptimisticUpdate) -> bool {
        let slot = update.attested_header.beacon.slot;
        self.optimistic.is_none_or(|last| slot > last)
    }

    pub fn note_finality(&mut self, update: &LightClientFinalityUpdate) {
        let most = has_most_signers(&update.sync_aggregate);
        self.finality = Some((update.finalized_header.beacon.slot, most));
    }

    pub fn note_optimistic(&mut self, update: &LightClientOptimisticUpdate) {
        self.optimistic = Some(update.attested_header.beacon.slot);
    }
}

impl<'a> Gate<'a> {
    /// When the signatures of a slot's block are due, so that the block had time to come
    /// everywhere.
    pub fn sync_message_due_ms(&self, slot: u64) -> u64 {
        let s = &self.store.s;
        let fork = s.fork_at(divide(slot, s.slots_per_epoch));
        let parts = if fork >= Fork::Gloas {
            s.sync_message_due_bps_gloas
        } else {
            s.sync_message_due_bps
        };
        self.start_ms(slot)
            .saturating_add(self.store.moment_ms(parts))
    }

    /// Whether a light client's message is for the fork of its topic, and came late
    /// enough.
    fn check_light(&self, fork: Fork, attested_slot: u64, signature_slot: u64) -> Verdict {
        let s = &self.store.s;
        or_reject(
            s.fork_at(divide(attested_slot, s.slots_per_epoch)) == fork,
            "an update is of another fork than its topic",
        )?;
        or_ignore(
            self.time_ms
                .saturating_add(s.maximum_gossip_clock_disparity)
                >= self.sync_message_due_ms(signature_slot),
            "an update came before its block had time to come",
        )
    }

    /// `light_client_finality_update`. `local` is what this node has made, in the same fork.
    pub fn light_finality(
        &mut self,
        update: &LightClientFinalityUpdate,
        fork: Fork,
        local: Option<&LightClientFinalityUpdate>,
        sent: &mut LightSent,
    ) -> Verdict {
        let slot = update.attested_header.beacon.slot;
        self.check_light(fork, slot, update.signature_slot)?;
        or_known(
            sent.is_new_finality(update),
            "a finality update isn't newer than the last",
        )?;
        or_ignore(
            local == Some(update),
            "a finality update isn't the one that this node has",
        )?;
        sent.note_finality(update);
        Ok(())
    }

    /// `light_client_optimistic_update`.
    pub fn light_optimistic(
        &mut self,
        update: &LightClientOptimisticUpdate,
        fork: Fork,
        local: Option<&LightClientOptimisticUpdate>,
        sent: &mut LightSent,
    ) -> Verdict {
        let slot = update.attested_header.beacon.slot;
        self.check_light(fork, slot, update.signature_slot)?;
        or_known(
            sent.is_new_optimistic(update),
            "an optimistic update isn't newer than the last",
        )?;
        or_ignore(
            local == Some(update),
            "an optimistic update isn't the one that this node has",
        )?;
        sent.note_optimistic(update);
        Ok(())
    }
}
