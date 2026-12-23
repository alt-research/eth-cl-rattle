// Builders, who sell payloads to proposers from Gloas on (EIP-7732).

use crate::constants::{
    BUILDER_WITHDRAWAL, DOMAIN_BEACON_BUILDER, INFINITY_SIGNATURE, PAYLOAD_BUILDER_VERSION,
    SELF_BUILD,
};
use crate::edit::Edit;
use crate::math::{Outcome, add, ensure, remainder};
use crate::post_quantum::deposit_key;
use crate::step::Step;
use crate::validators::address_of;
use types::{
    Address, Builder, BuilderDepositRequest, BuilderExitRequest, BuilderPendingPayment,
    BuilderPendingWithdrawal, FAR_FUTURE, Fork, PqPubkey, PqSignature, Pubkey,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, Ssz, key_in,
};

impl<'a> Step<'a> {
    pub(crate) fn find_builder(&self, pubkey: &Pubkey) -> Option<usize> {
        let mut i = 0usize;
        for page in self.state.builders.pages() {
            for builder in page.iter() {
                if builder.pubkey == *pubkey {
                    return Some(i);
                }
                i = i.saturating_add(1);
            }
        }
        None
    }

    /// The same from Izar on.
    fn find_pq_builder(&self, key: &PqPubkey) -> Option<usize> {
        let mut i = 0usize;
        for page in self.state.builders.pages() {
            for builder in page.iter() {
                if builder.pq_pubkey == *key {
                    return Some(i);
                }
                i = i.saturating_add(1);
            }
        }
        None
    }

    pub fn builder(&self, index: u64) -> Outcome<&Builder> {
        match self.state.builders.get(index as usize) {
            Some(builder) => Ok(builder),
            None => Err(Step::no_builder()),
        }
    }

    /// Whether a builder's deposit is final, and it isn't leaving.
    pub fn is_active_builder(&self, builder: &Builder) -> bool {
        builder.deposit_epoch < self.state.finalized_checkpoint.epoch
            && builder.withdrawable_epoch == FAR_FUTURE
    }

    /// What a builder still has to pay.
    pub fn builder_debt(&self, index: u64) -> Outcome<u64> {
        let mut amount = 0;
        for page in self.state.builder_pending_withdrawals.pages() {
            for withdrawal in page.iter() {
                if withdrawal.builder_index == index {
                    amount = add(amount, withdrawal.amount)?;
                }
            }
        }
        for page in self.state.builder_pending_payments.pages() {
            for payment in page.iter() {
                if payment.withdrawal.builder_index == index {
                    amount = add(amount, payment.withdrawal.amount)?;
                }
            }
        }
        Ok(amount)
    }

    /// Whether a builder has enough for a bid and all that it still has to
    /// pay, and keeps a deposit.
    pub fn can_cover(&self, index: u64, amount: u64) -> Outcome<bool> {
        let bound = add(self.builder_debt(index)?, self.s.min_deposit_amount)?;
        Ok(self.builder(index)?.balance >= add(bound, amount)?)
    }

    /// Puts a new builder in the place of one that has left, or at the end. Only one of the
    /// two keys counts, depending on the fork.
    pub(crate) fn add_builder(
        &mut self,
        pubkey: &Pubkey,
        pq_pubkey: &PqPubkey,
        execution_address: &Address,
        amount: u64,
        slot: u64,
    ) -> Outcome<usize> {
        let epoch = self.current_epoch();
        let builder = Builder {
            pubkey: *pubkey,
            pq_pubkey: *pq_pubkey,
            version: PAYLOAD_BUILDER_VERSION,
            execution_address: *execution_address,
            balance: amount,
            deposit_epoch: self.epoch_of(slot),
            withdrawable_epoch: FAR_FUTURE,
        };
        let count = self.state.builders.len();
        let mut i = 0;
        while i < count {
            let old = self.state.builders.at(i)?;
            if old.withdrawable_epoch <= epoch && old.balance == 0 {
                self.state.builders.set(i, builder)?;
                return Ok(i);
            }
            i += 1;
        }
        self.state.builders.push(builder);
        Ok(count)
    }

    pub fn process_builder_deposit_request(&mut self, request: &BuilderDepositRequest) -> Outcome {
        if request.withdrawal_credentials[0] != BUILDER_WITHDRAWAL {
            return Ok(());
        }
        if self.s.has(Fork::Izar) {
            return self.process_pq_builder_deposit(request);
        }
        if let Some(place) = self.find_builder(&request.pubkey) {
            return self.top_up_builder(place, request.amount);
        }
        if self.is_deposit_signed(
            &request.pubkey,
            &request.withdrawal_credentials,
            request.amount,
            &request.signature,
            true,
        ) {
            let address = address_of(&request.withdrawal_credentials);
            self.add_builder(
                &request.pubkey,
                &[0; 40],
                &address,
                request.amount,
                self.state.slot,
            )?;
        }
        Ok(())
    }

    /// The first epoch in which a builder gets its balance back that leaves now.
    fn builder_exit_epoch(&self) -> Outcome<u64> {
        let delay = self.s.min_builder_withdrawability_delay;
        add(self.current_epoch(), delay)
    }

    fn top_up_builder(&mut self, place: usize, amount: u64) -> Outcome {
        let epoch = self.builder_exit_epoch()?;
        let builder = self.state.builders.edit(place)?;
        if builder.withdrawable_epoch != FAR_FUTURE && builder.balance == 0 {
            builder.withdrawable_epoch = epoch;
        }
        builder.balance = add(builder.balance, amount)?;
        Ok(())
    }

    /// A builder's deposit from Izar on. Nothing has to be signed. One with a BLS key only
    /// makes a builder that leaves at once, and can't add to that of someone else, who could
    /// have taken its key.
    fn process_pq_builder_deposit(&mut self, request: &BuilderDepositRequest) -> Outcome {
        let is_legacy = key_in(&request.pubkey).is_none();
        let key = deposit_key(&request.pubkey, &request.withdrawal_credentials);
        let address = address_of(&request.withdrawal_credentials);
        if let Some(place) = self.find_pq_builder(&key) {
            if is_legacy && self.state.builders.at(place)?.execution_address != address {
                return Ok(());
            }
            return self.top_up_builder(place, request.amount);
        }
        let slot = self.state.slot;
        let place = self.add_builder(&[0; 48], &key, &address, request.amount, slot)?;
        if is_legacy {
            let epoch = self.builder_exit_epoch()?;
            self.state.builders.edit(place)?.withdrawable_epoch = epoch;
        }
        Ok(())
    }

    fn find_named_builder(&self, pubkey: &Pubkey) -> Option<usize> {
        if self.s.has(Fork::Izar) {
            return self.find_pq_builder(&key_in(pubkey)?);
        }
        self.find_builder(pubkey)
    }

    pub fn process_builder_exit_request(&mut self, request: &BuilderExitRequest) -> Outcome {
        let Some(place) = self.find_named_builder(&request.pubkey) else {
            return Ok(());
        };
        let builder = self.state.builders.at(place)?;
        if !self.is_active_builder(builder)
            || builder.execution_address != request.source_address
            || self.builder_debt(place as u64)? != 0
        {
            return Ok(());
        }
        let epoch = self.builder_exit_epoch()?;
        self.state.builders.edit(place)?.withdrawable_epoch = epoch;
        if self.s.has(Fork::Heze) && !self.s.keeps_registrations() {
            self.remove_builder_registration(&request.pubkey)?;
        }
        Ok(())
    }

    /// Moves a payment to the queue of withdrawals.
    pub(crate) fn settle_payment(&mut self, place: usize) -> Outcome {
        let payment = *self.state.builder_pending_payments.at(place)?;
        if payment.withdrawal.amount > 0 {
            self.state
                .builder_pending_withdrawals
                .push(payment.withdrawal);
        }
        self.clear_payment(place)
    }

    pub(crate) fn clear_payment(&mut self, place: usize) -> Outcome {
        self.state.builder_pending_payments.set(
            place,
            BuilderPendingPayment {
                weight: 0,
                withdrawal: BuilderPendingWithdrawal {
                    fee_recipient: [0; 20],
                    amount: 0,
                    builder_index: 0,
                },
                proposer_index: 0,
            },
        )
    }

    /// Notes that a builder has to have signed its bid.
    pub fn expect_bid_signature(&mut self, signed: &SignedExecutionPayloadBid) -> Outcome {
        let builder = self.builder(signed.message.builder_index)?;
        let (pubkey, key) = (builder.pubkey, builder.pq_pubkey);
        let message = self.message(&signed.message, DOMAIN_BEACON_BUILDER, self.current_epoch());
        if self.s.has(Fork::Izar) {
            self.expect_pq_signature(&key, &message, &signed.pq_signature);
            return Ok(());
        }
        self.expect_signature(&[pubkey], &message, &signed.signature)
    }

    /// The same for a payload, which the proposer can also have built.
    pub fn expect_envelope_signature(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope,
    ) -> Outcome {
        let index = signed.message.builder_index;
        let (pubkey, key) = if index == SELF_BUILD {
            let proposer = self.validator(self.state.latest_block_header.proposer_index)?;
            (proposer.pubkey, proposer.pq_pubkey())
        } else {
            let builder = self.builder(index)?;
            (builder.pubkey, builder.pq_pubkey)
        };
        let message = self.message(&signed.message, DOMAIN_BEACON_BUILDER, self.current_epoch());
        if self.s.has(Fork::Izar) {
            self.expect_pq_signature(&key, &message, &signed.pq_signature);
            return Ok(());
        }
        self.expect_signature(&[pubkey], &message, &signed.signature)
    }

    /// Takes a builder's offer for the payload of this block.
    pub fn process_execution_payload_bid(&mut self, signed: &SignedExecutionPayloadBid) -> Outcome {
        let bid = &signed.message;
        if bid.builder_index == SELF_BUILD {
            ensure(bid.value == 0, "a proposer can't pay itself")?;
            let is_unsigned = if self.s.has(Fork::Izar) {
                signed.pq_signature == PqSignature::zero(&self.s)
            } else {
                signed.signature == INFINITY_SIGNATURE
            };
            ensure(is_unsigned, "a proposer's own bid isn't signed")?;
        } else {
            let builder = self.builder(bid.builder_index)?;
            ensure(self.is_active_builder(builder), "a builder isn't active")?;
            ensure(
                builder.version == PAYLOAD_BUILDER_VERSION,
                "a builder isn't for payloads",
            )?;
            ensure(
                self.can_cover(bid.builder_index, bid.value)?,
                "a builder can't pay its bid",
            )?;
            self.expect_bid_signature(signed)?;
        }
        let epoch = self.current_epoch();
        let slot = self.state.slot;
        ensure(
            bid.blob_kzg_commitments.len() as u64 <= self.s.blob_parameters(epoch).1,
            "a bid has too many blobs",
        )?;
        ensure(bid.slot == slot && slot > 0, "a bid is for another slot")?;
        ensure(
            bid.parent_block_hash == self.state.latest_block_hash,
            "a bid builds on another payload",
        )?;
        ensure(
            bid.block_hash != bid.parent_block_hash,
            "a bid's payload is its own parent",
        )?;
        ensure(
            bid.parent_block_root == self.block_root_at(slot.saturating_sub(1))?,
            "a bid builds on another block",
        )?;
        ensure(
            bid.prev_randao == self.randao_mix(epoch)?,
            "a bid has the wrong randomness",
        )?;
        if bid.value > 0 {
            let slots = self.s.slots_per_epoch;
            let proposer_index = self.proposer()?;
            let place = slots.saturating_add(remainder(slot, slots));
            self.state.builder_pending_payments.set(
                place as usize,
                BuilderPendingPayment {
                    weight: 0,
                    withdrawal: BuilderPendingWithdrawal {
                        fee_recipient: bid.fee_recipient,
                        amount: bid.value,
                        builder_index: bid.builder_index,
                    },
                    proposer_index,
                },
            )?;
        }
        self.state.latest_execution_payload_bid = bid.clone();
        Ok(())
    }
}
