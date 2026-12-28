// What a block does to the state.

use crate::constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO};
use crate::edit::Edit;
use crate::math::{Outcome, ensure, remainder, subtract};
use crate::orbit::has;
use crate::post_quantum::{is_vrf_proof, mix_in};
use crate::rooted::Rooted;
use crate::signing::signing_root_of;
use crate::step::Step;
use hashes::sha256;
use types::{
    AttesterSlashing, BeaconBlock, BeaconBlockBody, BeaconBlockHeader, Eth1Data, Fork, Root, Spec,
    Ssz,
};

/// Whether a block has no more signatures of attesters than it may have, from Izar on. They
/// are large, and aren't put together.
pub fn has_few_signatures(s: &Spec, body: &BeaconBlockBody) -> bool {
    let mut slashing: u64 = 0;
    for it in body.attester_slashings.iter() {
        slashing = slashing.saturating_add(slashing_signatures(it));
    }
    let mut all = slashing;
    for attestation in body.attestations.iter() {
        all = all.saturating_add(attestation.aggregation_bits.count() as u64);
    }
    all <= s.max_attestation_signatures_per_block
        && slashing <= s.max_attester_slashing_signatures_per_block
}

/// Whether each vote in a block has its signature, from Izar on: one for each bit that is set in
/// an attestation, and one for each attester of the two in a slashing. This doesn't say that any
/// of them is right.
pub fn has_each_signature(body: &BeaconBlockBody) -> bool {
    for it in body.attestations.iter() {
        if it.pq_signatures.len() != it.aggregation_bits.count() {
            return false;
        }
    }
    for it in body.attester_slashings.iter() {
        let (one, other) = (&it.attestation_1, &it.attestation_2);
        if one.pq_signatures.len() != one.attesting_indices.len()
            || other.pq_signatures.len() != other.attesting_indices.len()
        {
            return false;
        }
    }
    true
}

/// How many signatures the two attestations have that exclude each other, from Izar on.
pub fn slashing_signatures(slashing: &AttesterSlashing) -> u64 {
    let first = slashing.attestation_1.attesting_indices.len() as u64;
    first.saturating_add(slashing.attestation_2.attesting_indices.len() as u64)
}

impl<'a> Step<'a> {
    /// Notes that the proposer has to have signed the block.
    pub fn expect_block_signature(&mut self, block: &Rooted) -> Outcome {
        let signed = block.signed();
        let domain = self.domain(DOMAIN_BEACON_PROPOSER, self.current_epoch());
        let message = signing_root_of(&block.root(), &domain);
        let index = signed.message.proposer_index;
        self.expect_signed_by(index, &message, &signed.signature, &signed.pq_signature)
    }

    /// Applies a block for the state's slot.
    pub fn process_block(&mut self, block: &BeaconBlock) -> Outcome {
        let body_root = block.body.root(&self.s);
        self.process_block_with(block, &body_root)
    }

    /// The same if the root of its body is known.
    pub(crate) fn process_block_with(&mut self, block: &BeaconBlock, body_root: &Root) -> Outcome {
        let body = &block.body;
        let parent_slot = self.state.latest_block_header.slot;
        if self.s.has(Fork::Gloas) {
            self.process_parent_execution_payload(block)?;
        }
        self.process_header(block, body_root)?;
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
        if self.s.has(Fork::Altair) && !self.s.has(Fork::Izar) {
            self.process_sync_aggregate(&body.sync_aggregate)?;
        }
        Ok(())
    }

    pub fn process_block_header(&mut self, block: &BeaconBlock) -> Outcome {
        let body_root = block.body.root(&self.s);
        self.process_header(block, &body_root)
    }

    fn process_header(&mut self, block: &BeaconBlock, body_root: &Root) -> Outcome {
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
            !self.validator(block.proposer_index)?.slashed(),
            "a block's proposer is slashed",
        )?;
        self.state.latest_block_header = BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            // Known once the block is processed. The next slot fills it in.
            state_root: [0; 32],
            body_root: *body_root,
        };
        Ok(())
    }

    pub fn process_randao(&mut self, body: &BeaconBlockBody) -> Outcome {
        let epoch = self.current_epoch();
        let proposer = self.proposer()?;
        if self.s.has(Fork::Izar) {
            // The proposer reveals a secret that it chose long ago, so it can't try others.
            let root = &self.validator(proposer)?.aside.get().vrf_root;
            ensure(
                is_vrf_proof(root, self.state.slot, &body.vrf_reveal),
                "a proposer revealed the wrong secret",
            )?;
            let mix = mix_in(&self.randao_mix(epoch)?, &body.vrf_reveal);
            let place = remainder(epoch, self.s.epochs_per_historical_vector) as usize;
            return self.state.randao_mixes.set(place, mix);
        }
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
    fn expected_deposits(&self) -> Outcome<u64> {
        if self.s.has(Fork::Fulu) {
            return Ok(0);
        }
        let count = self.state.eth1_data.deposit_count;
        let index = self.state.eth1_deposit_index;
        let left = if self.s.has(Fork::Electra) {
            count
                .min(self.state.deposit_requests_start_index)
                .saturating_sub(index)
        } else {
            // A vote for fewer deposits than there were makes every block invalid until the
            // next vote.
            subtract(count, index)?
        };
        Ok(left.min(self.s.max_deposits))
    }

    /// Whether few enough of the votes in a block are from the orbit, which has less to say.
    fn has_few_from_orbit(&mut self, body: &BeaconBlockBody) -> Outcome<bool> {
        let mut count: u64 = 0;
        for attestation in body.attestations.iter() {
            let attesters = self.attesters(attestation)?;
            let orbit = &self.attesting_set(attestation.data.target.epoch)?.orbit;
            for attester in attesters {
                if has(orbit, attester) {
                    count = count.saturating_add(1);
                }
            }
        }
        Ok(count <= self.s.max_orbit_attestation_signatures_per_block)
    }

    pub fn process_operations(&mut self, body: &BeaconBlockBody, parent_slot: u64) -> Outcome {
        let is_izar = self.s.has(Fork::Izar);
        ensure(
            !is_izar || has_few_signatures(&self.s, body),
            "a block has too many signatures",
        )?;
        ensure(
            body.deposits.len() as u64 == self.expected_deposits()?,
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
        ensure(
            !is_izar || self.has_few_from_orbit(body)?,
            "a block has too many votes from the orbit",
        )?;
        let mut depositors = Vec::with_capacity(body.deposits.len());
        for deposit in body.deposits.iter() {
            depositors.push(deposit.data.pubkey);
        }
        self.look_for(&depositors);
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
