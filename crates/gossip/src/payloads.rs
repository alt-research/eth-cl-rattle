// Payloads that come apart from their blocks, what builders bid to make them,
// what proposers want from builders, and who saw them in time (EIP-7732).

use crate::gate::{Claim, Gate, Verdict, must, or_ignore, or_known, or_reject, should};
use crate::signed::{Note, Unsettled};
use payload_hash::block_hash;
use transition::constants::{
    DOMAIN_PROPOSER_PREFERENCES, DOMAIN_PTC_ATTESTER, PAYLOAD_BUILDER_VERSION,
};
use transition::math::divide;
use transition::{as_pubkey, has_whole_transactions};
use types::network::{PayloadAttestationMessage, SignedProposerPreferences};
use types::{Fork, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, Ssz};

/// How much a block's gas limit can differ from its parent's.
fn gas_limit_step(limit: u64) -> u64 {
    (limit / 1024).saturating_sub(1)
}

/// Whether a gas limit is as close to the proposer's target as it can get in
/// one block.
fn is_towards_target(parent: u64, limit: u64, target: u64) -> bool {
    let step = gas_limit_step(parent);
    let (least, most) = (parent.saturating_sub(step), parent.saturating_add(step));
    limit == target.max(least).min(most)
}

impl<'a> Gate<'a> {
    fn is_gloas(&self, slot: u64) -> bool {
        self.store.s.fork_at(self.store.epoch_of(slot)) >= Fork::Gloas
    }

    /// `execution_payload`
    pub fn envelope(&mut self, signed: &SignedExecutionPayloadEnvelope) -> Verdict {
        let envelope = &signed.message;
        let payload = &envelope.payload;
        let key = (
            payload.slot_number,
            envelope.beacon_block_root,
            envelope.builder_index,
        );
        or_known(
            !self.seen.envelopes.contains(&key),
            "a block's payload is known already",
        )?;
        or_ignore(
            payload.slot_number >= self.finalized_slot(),
            "a payload is older than what is final",
        )?;
        let place = self.known(&envelope.beacon_block_root)?;
        let entry = self.entry(place)?;
        or_reject(
            payload.slot_number == entry.slot
                && envelope.parent_beacon_block_root == entry.parent_root,
            "a payload is for another place",
        )?;
        // The gas limit of the last payload bounds how many transactions fit.
        let max_gas = match self.store.last_payload_before(place) {
            Some(before) => {
                let limit = should(self.store.gas_limit(before))?;
                limit.saturating_add(gas_limit_step(limit))
            }
            None => should(self.store.gas_limit(place))?,
        };
        let min_gas = self.store.s.min_transaction_gas.max(1);
        or_reject(
            payload.transactions.len() as u64 <= divide(max_gas, min_gas),
            "a payload has too many transactions",
        )?;
        or_reject(
            has_whole_transactions(payload),
            "a payload has an empty transaction",
        )?;
        let checked = self.store.at_block(place, |step| {
            let state = &step.state;
            let bid = &state.latest_execution_payload_bid;
            or_reject(
                envelope.builder_index == bid.builder_index
                    && payload.prev_randao == bid.prev_randao
                    && payload.gas_limit == bid.gas_limit
                    && payload.block_hash == bid.block_hash
                    && envelope.execution_requests.root(&step.s) == bid.execution_requests_root,
                "a payload isn't what its bid says",
            )?;
            or_reject(
                payload.parent_hash == state.latest_block_hash,
                "a payload builds on another one",
            )?;
            or_reject(
                payload.timestamp == must(step.time_at(state.slot))?,
                "a payload has the wrong time",
            )?;
            or_reject(
                payload.withdrawals.root(&step.s)
                    == state.payload_expected_withdrawals.root(&step.s),
                "a payload has the wrong withdrawals",
            )?;
            let hash = block_hash(
                &step.s,
                payload,
                &envelope.parent_beacon_block_root,
                &envelope.execution_requests,
            );
            or_reject(hash == payload.block_hash, "a payload has another hash")?;
            must(step.expect_envelope_signature(signed))?;
            must(step.settle())
        });
        should(checked)??;
        self.seen.envelopes.insert(key, ());
        self.seen
            .payloads
            .insert(payload.block_hash, (payload.slot_number, payload.gas_limit));
        Ok(())
    }

    /// `payload_attestation_message`
    pub fn payload_attestation(&mut self, signed: &PayloadAttestationMessage) -> Verdict {
        let message = self.payload_attestation_unsettled(signed)?;
        self.settle_alone(message)
    }

    /// The first part of `payload_attestation`: all but whether it's signed.
    pub fn payload_attestation_unsettled(
        &mut self,
        signed: &PayloadAttestationMessage,
    ) -> Verdict<Unsettled> {
        let data = &signed.data;
        let index = signed.validator_index;
        or_reject(
            self.is_gloas(data.slot),
            "a payload attestation is from before Gloas",
        )?;
        let note = Note::PayloadVote((data.slot, index));
        self.expect_new(&note)?;
        or_ignore(
            self.is_now(data.slot),
            "a payload attestation isn't for this slot",
        )?;
        let place = self.known(&data.beacon_block_root)?;
        or_ignore(
            self.entry(place)?.slot == data.slot,
            "a payload attestation isn't for its slot's block",
        )?;
        let epoch = self.store.epoch_of(data.slot);
        let claim = Claim {
            message: self.message(data, DOMAIN_PTC_ATTESTER, epoch),
            signature: &signed.signature,
            pq_signature: &signed.pq_signature,
        };
        or_ignore(
            self.is_izar(epoch) == self.is_izar_now(),
            "a payload attestation is from the other side of Izar's start",
        )?;
        self.at_head(|step| {
            or_reject(
                should(step.ptc(data.slot))?.contains(&index),
                "a validator isn't in the payload committee",
            )
        })?;
        let signatures = self.signature_of(index, epoch, &claim)?;
        Ok(Unsettled {
            signatures,
            note,
            vote: None,
        })
    }

    /// `proposer_preferences`
    pub fn proposer_preferences(&mut self, signed: &SignedProposerPreferences) -> Verdict {
        let preferences = &signed.message;
        let slot = preferences.proposal_slot;
        let root = preferences.dependent_root;
        let key = (slot, root);
        or_known(
            !self.seen.preferences.contains(&key),
            "a proposer's preferences are known already",
        )?;
        or_ignore(self.is_gloas(slot), "there are no builders yet")?;
        or_ignore(!self.has_started(slot), "a proposer's slot has started")?;
        let epoch = self.store.epoch_of(slot);
        // Izar draws the proposers of its first epoch when it starts, so nobody knows them.
        or_ignore(
            epoch == 0 || epoch != self.store.s.start_of(Fork::Izar),
            "a proposer's slot is in the first epoch of Izar",
        )?;
        let lookahead = self.store.s.min_seed_lookahead;
        let first = self.start_of(epoch.saturating_sub(lookahead));
        or_ignore(
            !self.is_future(first),
            "the slot's proposer isn't known yet",
        )?;
        let Some(place) = self.store.find(&root) else {
            return or_ignore(false, "the block before the proposers isn't known");
        };
        let last = first.saturating_sub(1);
        or_reject(
            self.entry(place)?.slot <= last,
            "a block is too new to decide who proposes",
        )?;
        // It decides if no other block came in between.
        let mut decides = self.head()?.place == place;
        for entry in self.store.entries.iter() {
            decides = decides || entry.parent_root == root && entry.slot > last;
        }
        or_ignore(decides, "a block doesn't decide who proposes")?;
        let proposer = self.at_later_slot(place, first, |step| must(step.proposer_at(slot)))?;
        or_reject(
            proposer == preferences.validator_index,
            "a validator doesn't propose in the slot",
        )?;
        let claim = Claim {
            message: self.message(preferences, DOMAIN_PROPOSER_PREFERENCES, epoch),
            signature: &signed.signature,
            pq_signature: &signed.pq_signature,
        };
        self.check_signer(proposer, epoch, &claim)?;
        self.seen.preferences.insert(key, preferences.clone());
        Ok(())
    }

    /// `execution_payload_bid`
    pub fn bid(&mut self, signed: &SignedExecutionPayloadBid) -> Verdict {
        let bid = &signed.message;
        let key = (bid.slot, bid.parent_block_hash, bid.parent_block_root);
        or_ignore(
            match self.seen.best_bids.get(&key) {
                Some(best) => bid.value > *best,
                None => true,
            },
            "there is a better bid",
        )?;
        let Some(previous) = bid.slot.checked_sub(1) else {
            return or_ignore(false, "a bid is for the first slot");
        };
        or_ignore(
            self.is_now(bid.slot) || self.is_now(previous),
            "a bid is for another slot",
        )?;
        let due = self
            .store
            .moment_ms(self.store.s.payload_attestation_due_bps);
        or_ignore(
            self.time_ms >= self.start_ms(previous).saturating_add(due),
            "a bid comes before the last payload is judged",
        )?;
        or_reject(bid.execution_payment == 0, "a bid pays outside the chain")?;
        or_reject(
            bid.block_hash != bid.parent_block_hash,
            "a bid's payload is its own parent",
        )?;
        let epoch = self.store.epoch_of(bid.slot);
        or_reject(
            bid.blob_kzg_commitments.len() as u64 <= self.store.s.max_blobs(epoch),
            "a bid has too many blobs",
        )?;
        let Some(parent) = self.store.find(&bid.parent_block_root) else {
            return or_ignore(false, "a bid's block isn't known");
        };
        or_reject(
            bid.slot > self.entry(parent)?.slot,
            "a bid isn't newer than its block",
        )?;
        let state_epoch = self.store.epoch_of(self.entry(parent)?.state().slot);
        or_ignore(
            epoch <= state_epoch.saturating_add(self.store.s.min_seed_lookahead),
            "a bid's proposer isn't known yet",
        )?;

        // It has to be what the proposer wants.
        let Some(decider) = self.store.dependent_block(parent, epoch) else {
            return or_ignore(false, "the block before the proposers isn't known");
        };
        let decider = self.entry(decider)?.root;
        let Some(preferences) = self.seen.preferences.get(&(bid.slot, decider)).cloned() else {
            return or_ignore(false, "a proposer's preferences aren't known");
        };
        or_ignore(
            bid.fee_recipient == preferences.fee_recipient,
            "a bid pays someone else than the proposer wants",
        )?;
        let Some((_, parent_limit)) = self.seen.payloads.get(&bid.parent_block_hash).copied()
        else {
            return or_ignore(false, "the payload before a bid isn't known");
        };
        or_ignore(
            is_towards_target(parent_limit, bid.gas_limit, preferences.target_gas_limit),
            "a bid has another gas limit than the proposer wants",
        )?;
        let head = self.head()?;
        or_ignore(
            self.store.is_useful_parent(
                head,
                bid.slot,
                &bid.parent_block_root,
                &bid.parent_block_hash,
            ),
            "a bid doesn't build on the head",
        )?;
        let mix = self
            .store
            .at_block(parent, |step| step.randao_mix(step.current_epoch()));
        let mix = should(should(mix)?)?;
        or_reject(bid.prev_randao == mix, "a bid has the wrong randomness")?;

        // The builder has to be able to pay.
        let count = match self.seen.bid_counts.get(&(key, bid.builder_index)) {
            Some(count) => *count,
            None => 0,
        };
        let entry = self.entry(parent)?;
        let exits = match &entry.requests {
            Some(requests) if entry.block_hash == bid.parent_block_hash => {
                requests.builder_exits.to_vec()
            }
            _ => Vec::new(),
        };
        self.at_later_slot(parent, bid.slot, |step| {
            let builder = must(step.builder(bid.builder_index))?;
            or_reject(
                builder.version == PAYLOAD_BUILDER_VERSION,
                "a builder isn't for payloads",
            )?;
            or_reject(step.is_active_builder(builder), "a builder isn't active")?;
            let key = if step.s.has(Fork::Izar) {
                as_pubkey(&builder.pq_pubkey)
            } else {
                builder.pubkey
            };
            for request in exits.iter() {
                or_ignore(
                    request.pubkey != key || request.source_address != builder.execution_address,
                    "a builder is about to leave",
                )?;
            }
            // Each whole ether lets it bid once.
            let debt = must(step.builder_debt(bid.builder_index))?;
            let limit = builder.balance.saturating_sub(debt) / 1_000_000_000;
            or_ignore(count < limit, "a builder has bid too often")?;
            or_ignore(
                must(step.can_cover(bid.builder_index, bid.value))?,
                "a builder can't pay its bid",
            )?;
            must(step.expect_bid_signature(signed))?;
            must(step.settle())
        })?;
        self.seen
            .bid_counts
            .insert((key, bid.builder_index), count.saturating_add(1));
        self.seen.best_bids.insert(key, bid.value);
        Ok(())
    }
}
