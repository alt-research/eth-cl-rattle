// What a block does to the state.

use crate::constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO};
use crate::edit::Edit;
use crate::math::{Outcome, ensure, remainder};
use crate::step::Step;
use hashes::sha256;
use types::{
    BeaconBlock, BeaconBlockBody, BeaconBlockHeader, Eth1Data, Fork, SignedBeaconBlock, Ssz,
};

impl<'a> Step<'a> {
    /// Notes that the proposer has to have signed the block.
    pub fn expect_block_signature(&mut self, signed: &SignedBeaconBlock) -> Outcome {
        let pubkey = self.validator(signed.message.proposer_index)?.pubkey;
        let epoch = self.current_epoch();
        let message = self.message(&signed.message, DOMAIN_BEACON_PROPOSER, epoch);
        self.expect_signature(&[pubkey], &message, &signed.signature)
    }

    /// Applies a block for the state's slot.
    pub fn process_block(&mut self, block: &BeaconBlock) -> Outcome {
        let body = &block.body;
        let parent_slot = self.state.latest_block_header.slot;
        if self.s.has(Fork::Gloas) {
            self.process_parent_execution_payload(block)?;
        }
        self.process_block_header(block)?;
        if self.s.has(Fork::Gloas) {
            self.process_expected_withdrawals()?;
            self.process_execution_payload_bid(&body.signed_execution_payload_bid)?;
        } else if self.s.has(Fork::Bellatrix) && self.is_execution_enabled(body) {
            if self.s.has(Fork::Capella) {
                self.process_withdrawals(&body.execution_payload)?;
            }
            self.process_execution_payload(body)?;
        }
        self.process_randao(body)?;
        if !self.s.has(Fork::Heze) {
            self.process_eth1_data(&body.eth1_data);
        }
        self.process_operations(body, parent_slot)?;
        if self.s.has(Fork::Altair) {
            self.process_sync_aggregate(&body.sync_aggregate)?;
        }
        Ok(())
    }

    pub fn process_block_header(&mut self, block: &BeaconBlock) -> Outcome {
        ensure(block.slot == self.state.slot, "a block is for another slot")?;
        ensure(
            block.slot > self.state.latest_block_header.slot,
            "a block isn't newer than the last one",
        )?;
        ensure(
            block.proposer_index == self.proposer()?,
            "a block has the wrong proposer",
        )?;
        ensure(
            block.parent_root == self.state.latest_block_header.root(&self.s),
            "a block has another parent",
        )?;
        ensure(
            !self.validator(block.proposer_index)?.slashed,
            "a block's proposer is slashed",
        )?;
        self.state.latest_block_header = BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            // Known once the block is processed. The next slot fills it in.
            state_root: [0; 32],
            body_root: block.body.root(&self.s),
        };
        Ok(())
    }

    pub fn process_randao(&mut self, body: &BeaconBlockBody) -> Outcome {
        let epoch = self.current_epoch();
        let proposer = self.proposer()?;
        let pubkey = self.validator(proposer)?.pubkey;
        let message = self.message(&epoch, DOMAIN_RANDAO, epoch);
        self.expect_signature(&[pubkey], &message, &body.randao_reveal)?;
        let mut mix = self.randao_mix(epoch)?;
        let reveal = sha256(&body.randao_reveal);
        let mut i = 0;
        while i < 32 {
            mix[i] ^= reveal[i];
            i += 1;
        }
        let place = remainder(epoch, self.s.epochs_per_historical_vector) as usize;
        self.state.randao_mixes.set(place, mix)
    }

    /// Counts a vote for the deposit contract's state.
    pub fn process_eth1_data(&mut self, vote: &Eth1Data) {
        self.state.eth1_data_votes.push(*vote);
        let mut count: u64 = 0;
        for page in self.state.eth1_data_votes.pages() {
            for other in page.iter() {
                if *other == *vote {
                    count = count.saturating_add(1);
                }
            }
        }
        let slots = self.s.slots_per_epoch;
        let period = self.s.epochs_per_eth1_voting_period.saturating_mul(slots);
        if count.saturating_mul(2) > period {
            self.state.eth1_data = *vote;
        }
    }

    /// How many deposits a block has to have.
    fn expected_deposits(&self) -> u64 {
        if self.s.has(Fork::Fulu) {
            return 0;
        }
        let mut limit = self.state.eth1_data.deposit_count;
        if self.s.has(Fork::Electra) {
            limit = limit.min(self.state.deposit_requests_start_index);
        }
        limit
            .saturating_sub(self.state.eth1_deposit_index)
            .min(self.s.max_deposits)
    }

    pub fn process_operations(&mut self, body: &BeaconBlockBody, parent_slot: u64) -> Outcome {
        ensure(
            body.deposits.len() as u64 == self.expected_deposits(),
            "a block has the wrong number of deposits",
        )?;
        for slashing in body.proposer_slashings.iter() {
            self.process_proposer_slashing(slashing)?;
        }
        for slashing in body.attester_slashings.iter() {
            self.process_attester_slashing(slashing)?;
        }
        for attestation in body.attestations.iter() {
            self.process_attestation(attestation, parent_slot)?;
        }
        for deposit in body.deposits.iter() {
            self.process_deposit(deposit)?;
        }
        for exit in body.voluntary_exits.iter() {
            self.process_voluntary_exit(exit)?;
        }
        for change in body.bls_to_execution_changes.iter() {
            self.process_bls_to_execution_change(change)?;
        }
        for attestation in body.payload_attestations.iter() {
            self.process_payload_attestation(attestation)?;
        }
        if self.s.has(Fork::Electra) && !self.s.has(Fork::Gloas) {
            self.process_requests(&body.execution_requests)?;
        }
        Ok(())
    }
}
