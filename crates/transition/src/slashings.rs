// Proofs that a validator broke the rules, and other messages by or about one
// validator: exits and changes of credentials.

use crate::constants::{
    BLS_WITHDRAWAL, DOMAIN_BEACON_PROPOSER, DOMAIN_BLS_TO_EXECUTION_CHANGE, DOMAIN_VOLUNTARY_EXIT,
    ETH1_WITHDRAWAL,
};
use crate::edit::Edit;
use crate::math::{Outcome, add, ensure};
use crate::signing;
use crate::step::Step;
use crate::validators::{credentials_for, is_active, is_slashable, is_slashable_data};
use hashes::sha256;
use types::{
    AttesterSlashing, FAR_FUTURE, Fork, ProposerSlashing, SignedBlsToExecutionChange,
    SignedVoluntaryExit,
};

impl<'a> Step<'a> {
    /// Checks the proof that a validator proposed two blocks in one slot.
    pub fn check_proposer_slashing(&mut self, slashing: &ProposerSlashing) -> Outcome<usize> {
        let first = &slashing.signed_header_1;
        let second = &slashing.signed_header_2;
        ensure(
            first.message.slot == second.message.slot,
            "two headers are for different slots",
        )?;
        ensure(
            first.message.proposer_index == second.message.proposer_index,
            "two headers have different proposers",
        )?;
        ensure(first.message != second.message, "two headers are the same")?;
        let place = self.place(first.message.proposer_index)?;
        let validator = self.state.validators.at(place)?;
        ensure(
            is_slashable(validator, self.current_epoch()),
            "a proposer can't be slashed",
        )?;
        let index = first.message.proposer_index;
        let epoch = self.epoch_of(first.message.slot);
        let domain = self.domain(DOMAIN_BEACON_PROPOSER, epoch);
        let message = signing::signing_root(&self.s, &first.message, &domain);
        self.expect_signed_by(index, &message, &first.signature, &first.pq_signature)?;
        let message = signing::signing_root(&self.s, &second.message, &domain);
        self.expect_signed_by(index, &message, &second.signature, &second.pq_signature)?;
        Ok(place)
    }

    pub fn process_proposer_slashing(&mut self, slashing: &ProposerSlashing) -> Outcome {
        let place = self.check_proposer_slashing(slashing)?;
        self.slash(place)
    }

    /// Checks the proof that validators signed two attestations that exclude
    /// each other. Gives those who can be slashed.
    pub fn check_attester_slashing(&mut self, slashing: &AttesterSlashing) -> Outcome<Vec<usize>> {
        let first = &slashing.attestation_1;
        let second = &slashing.attestation_2;
        ensure(
            is_slashable_data(&first.data, &second.data),
            "two attestations don't exclude each other",
        )?;
        self.check_indexed_attestation(first)?;
        self.check_indexed_attestation(second)?;
        // Both lists are in order.
        let ones = &first.attesting_indices[..];
        let others = &second.attesting_indices[..];
        let epoch = self.current_epoch();
        let mut slashable = Vec::new();
        let mut i = 0;
        let mut k = 0;
        while i < ones.len() && k < others.len() {
            if ones[i] < others[k] {
                i += 1;
            } else if ones[i] > others[k] {
                k += 1;
            } else {
                let place = self.place(ones[i])?;
                if is_slashable(self.state.validators.at(place)?, epoch) {
                    slashable.push(place);
                }
                i += 1;
                k += 1;
            }
        }
        ensure(!slashable.is_empty(), "nobody can be slashed")?;
        Ok(slashable)
    }

    pub fn process_attester_slashing(&mut self, slashing: &AttesterSlashing) -> Outcome {
        let slashable = self.check_attester_slashing(slashing)?;
        for place in slashable {
            self.slash(place)?;
        }
        Ok(())
    }

    /// Checks a validator's wish to leave.
    pub fn check_voluntary_exit(&mut self, signed: &SignedVoluntaryExit) -> Outcome<usize> {
        ensure(
            self.current_epoch() >= signed.message.epoch,
            "an exit isn't valid yet",
        )?;
        self.check_exit_now(signed)
    }

    /// The same, whenever the exit wants to become valid.
    pub fn check_exit_now(&mut self, signed: &SignedVoluntaryExit) -> Outcome<usize> {
        let exit = &signed.message;
        let place = self.place(exit.validator_index)?;
        let validator = self.state.validators.at(place)?;
        let epoch = self.current_epoch();
        ensure(
            is_active(validator, epoch),
            "an inactive validator can't leave",
        )?;
        ensure(
            validator.exit_epoch == FAR_FUTURE,
            "a validator is leaving already",
        )?;
        ensure(
            epoch >= add(validator.activation_epoch, self.s.shard_committee_period)?,
            "a validator hasn't been active for long enough",
        )?;
        let pubkey = [validator.pubkey];
        ensure(
            !self.s.has(Fork::Electra) || self.pending_withdrawal(exit.validator_index)? == 0,
            "a validator still waits for withdrawals",
        )?;
        let domain = if self.s.has(Fork::Deneb) {
            // EIP-7044 keeps signed exits valid on all later forks.
            let version = self.s.version_of(Fork::Capella);
            self.domain_of(DOMAIN_VOLUNTARY_EXIT, version)
        } else {
            self.domain(DOMAIN_VOLUNTARY_EXIT, exit.epoch)
        };
        let message = signing::signing_root(&self.s, exit, &domain);
        self.expect_signature(&pubkey, &message, &signed.signature)?;
        Ok(place)
    }

    pub fn process_voluntary_exit(&mut self, signed: &SignedVoluntaryExit) -> Outcome {
        let place = self.check_voluntary_exit(signed)?;
        self.initiate_exit(place)
    }

    /// Checks a validator's wish to set its withdrawal address.
    pub fn check_credentials_change(
        &mut self,
        signed: &SignedBlsToExecutionChange,
    ) -> Outcome<usize> {
        let change = &signed.message;
        let place = self.place(change.validator_index)?;
        let credentials = &self.state.validators.at(place)?.withdrawal_credentials;
        ensure(
            credentials[0] == BLS_WITHDRAWAL,
            "a validator has a withdrawal address already",
        )?;
        ensure(
            credentials[1..] == sha256(&change.from_bls_pubkey)[1..],
            "a key doesn't belong to a validator's credentials",
        )?;
        let domain = self.domain_of(
            DOMAIN_BLS_TO_EXECUTION_CHANGE,
            self.s.version_of(Fork::Phase0),
        );
        let message = signing::signing_root(&self.s, change, &domain);
        self.expect_signature(&[change.from_bls_pubkey], &message, &signed.signature)?;
        Ok(place)
    }

    pub fn process_bls_to_execution_change(
        &mut self,
        signed: &SignedBlsToExecutionChange,
    ) -> Outcome {
        let place = self.check_credentials_change(signed)?;
        self.state.validators.edit(place)?.withdrawal_credentials =
            credentials_for(ETH1_WITHDRAWAL, &signed.message.to_execution_address);
        Ok(())
    }
}
