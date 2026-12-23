// Builders, who sell payloads to proposers from Gloas on (EIP-7732).

use crate::constants::{
    BUILDER_WITHDRAWAL, DOMAIN_BEACON_BUILDER, INFINITY_SIGNATURE, PAYLOAD_BUILDER_VERSION,
    SELF_BUILD,
};
use crate::edit::Edit;
use crate::math::{Outcome, add, ensure, remainder};
use crate::step::Step;
use crate::validators::address_of;
use types::{
    Address, Builder, BuilderDepositRequest, BuilderExitRequest, BuilderPendingPayment,
    BuilderPendingWithdrawal, FAR_FUTURE, Fork, Pubkey, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope,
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

    /// Puts a new builder in the place of one that has left, or at the end.
    pub(crate) fn add_builder(
        &mut self,
        pubkey: &Pubkey,
        execution_address: &Address,
        amount: u64,
        slot: u64,
    ) -> Outcome {
        let epoch = self.current_epoch();
        let builder = Builder {
            pubkey: *pubkey,
            pq_pubkey: [0; 40],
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
                return self.state.builders.set(i, builder);
            }
            i += 1;
        }
        self.state.builders.push(builder);
        Ok(())
    }

    pub fn process_builder_deposit_request(&mut self, request: &BuilderDepositRequest) -> Outcome {
        if request.withdrawal_credentials[0] != BUILDER_WITHDRAWAL {
            return Ok(());
        }
        if let Some(place) = self.find_builder(&request.pubkey) {
            let epoch = add(
                self.current_epoch(),
                self.s.min_builder_withdrawability_delay,
            )?;
            let builder = self.state.builders.edit(place)?;
            if builder.withdrawable_epoch != FAR_FUTURE && builder.balance == 0 {
                builder.withdrawable_epoch = epoch;
            }
            builder.balance = add(builder.balance, request.amount)?;
            return Ok(());
        }
        if self.is_deposit_signed(
            &request.pubkey,
            &request.withdrawal_credentials,
            request.amount,
            &request.signature,
            true,
        ) {
            let address = address_of(&request.withdrawal_credentials);
            self.add_builder(&request.pubkey, &address, request.amount, self.state.slot)?;
        }
        Ok(())
    }

    pub fn process_builder_exit_request(&mut self, request: &BuilderExitRequest) -> Outcome {
        let Some(place) = self.find_builder(&request.pubkey) else {
            return Ok(());
        };
        let builder = self.state.builders.at(place)?;
        if !self.is_active_builder(builder)
            || builder.execution_address != request.source_address
            || self.builder_debt(place as u64)? != 0
        {
            return Ok(());
        }
        let epoch = add(
            self.current_epoch(),
            self.s.min_builder_withdrawability_delay,
        )?;
        self.state.builders.edit(place)?.withdrawable_epoch = epoch;
        if self.s.has(Fork::Heze) {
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
        let pubkey = self.builder(signed.message.builder_index)?.pubkey;
        let message = self.message(&signed.message, DOMAIN_BEACON_BUILDER, self.current_epoch());
        self.expect_signature(&[pubkey], &message, &signed.signature)
    }

    /// The same for a payload, which the proposer can also have built.
    pub fn expect_envelope_signature(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope,
    ) -> Outcome {
        let index = signed.message.builder_index;
        let pubkey = if index == SELF_BUILD {
            self.validator(self.state.latest_block_header.proposer_index)?
                .pubkey
        } else {
            self.builder(index)?.pubkey
        };
        let message = self.message(&signed.message, DOMAIN_BEACON_BUILDER, self.current_epoch());
        self.expect_signature(&[pubkey], &message, &signed.signature)
    }

    /// Takes a builder's offer for the payload of this block.
    pub fn process_execution_payload_bid(&mut self, signed: &SignedExecutionPayloadBid) -> Outcome {
        let bid = &signed.message;
        if bid.builder_index == SELF_BUILD {
            ensure(bid.value == 0, "a proposer can't pay itself")?;
            ensure(
                signed.signature == INFINITY_SIGNATURE,
                "a proposer's own bid isn't signed",
            )?;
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
