// Requests that come from the execution layer: deposits (EIP-6110),
// withdrawals (EIP-7002) and consolidations (EIP-7251). One that makes no sense
// is ignored, since the execution layer can't know.

use crate::constants::{
    COMPOUNDING_WITHDRAWAL, FULL_EXIT_REQUEST_AMOUNT, GENESIS_SLOT, INFINITY_SIGNATURE,
    UNSET_DEPOSIT_REQUESTS_START,
};
use crate::edit::Edit;
use crate::math::{Outcome, add, remainder};
use crate::step::Step;
use crate::validators::{
    address_of, has_eth1_credentials, has_execution_credentials, is_active, is_compounding,
    withdrawal_address,
};
use types::{
    Address, Aside, ConsolidationRequest, DepositRequest, FAR_FUTURE, Fork, PendingDeposit,
    PendingPartialWithdrawal, Pubkey, SetSweepThresholdRequest, VoluntaryExitRequest,
    WithdrawalRequest, key_in,
};

impl<'a> Step<'a> {
    /// The balance that a validator has asked for and not got yet.
    pub fn pending_withdrawal(&self, index: u64) -> Outcome<u64> {
        let mut amount = 0;
        for page in self.state.pending_partial_withdrawals.pages() {
            for withdrawal in page.iter() {
                if withdrawal.validator_index == index {
                    amount = add(amount, withdrawal.amount)?;
                }
            }
        }
        Ok(amount)
    }

    pub fn process_deposit_request(&mut self, request: &DepositRequest) {
        if !self.s.has(Fork::Fulu)
            && self.state.deposit_requests_start_index == UNSET_DEPOSIT_REQUESTS_START
        {
            self.state.deposit_requests_start_index = request.index;
        }
        // From Izar on, a deposit with an old key is lost.
        if self.s.has(Fork::Izar) && key_in(&request.pubkey).is_none() {
            return;
        }
        self.state.pending_deposits.push(PendingDeposit {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            amount: request.amount,
            signature: request.signature,
            slot: self.state.slot,
        });
    }

    /// The validator that a request names. From Izar on, that takes a new kind of key.
    fn find_named(&mut self, pubkey: &Pubkey) -> Option<usize> {
        if self.s.has(Fork::Izar) {
            return self.find_pq(&key_in(pubkey)?);
        }
        self.find(pubkey)
    }

    /// Whether the execution layer's account that a request came from owns a validator.
    fn is_owner(&self, place: usize, source: &Address) -> Outcome<bool> {
        let validator = self.state.validators.at(place)?;
        Ok(withdrawal_address(&self.s, validator) == *source
            && (self.s.has(Fork::Izar) || has_execution_credentials(&self.s, validator)))
    }

    /// Whether a validator is active and not about to leave.
    fn is_staying(&self, place: usize) -> Outcome<bool> {
        let validator = self.state.validators.at(place)?;
        let epoch = self.current_epoch();
        Ok(is_active(validator, epoch) && validator.exit_epoch == FAR_FUTURE)
    }

    /// Whether a validator has been active for long enough to leave.
    fn has_served(&self, place: usize) -> Outcome<bool> {
        let since = self.state.validators.at(place)?.activation_epoch;
        match add(since, self.s.shard_committee_period) {
            Ok(until) => Ok(self.current_epoch() >= until),
            Err(_) => Ok(false),
        }
    }

    pub fn process_withdrawal_request(&mut self, request: &WithdrawalRequest) -> Outcome {
        let is_full_exit = request.amount == FULL_EXIT_REQUEST_AMOUNT;
        let waiting = self.state.pending_partial_withdrawals.len() as u64;
        if waiting == self.s.pending_partial_withdrawals_limit && !is_full_exit {
            return Ok(());
        }
        let Some(place) = self.find_named(&request.validator_pubkey) else {
            return Ok(());
        };
        let validator = self.state.validators.at(place)?;
        let can_split = self.s.has(Fork::Izar) || is_compounding(&validator.withdrawal_credentials);
        let effective_balance = validator.effective_balance;
        if !self.is_owner(place, &request.source_address)?
            || !self.is_staying(place)?
            || !self.has_served(place)?
        {
            return Ok(());
        }
        let pending = self.pending_withdrawal(place as u64)?;
        if is_full_exit {
            if pending == 0 {
                self.initiate_exit(place)?;
            }
            return Ok(());
        }
        let balance = *self.state.balances.at(place)?;
        let least = self.s.min_activation_balance;
        let bound = add(least, pending)?;
        if can_split && effective_balance >= least && balance > bound {
            let amount = balance.saturating_sub(bound).min(request.amount);
            let epoch = self.queue_exit(amount)?;
            let withdrawable_epoch = add(epoch, self.s.min_validator_withdrawability_delay)?;
            self.state
                .pending_partial_withdrawals
                .push(PendingPartialWithdrawal {
                    validator_index: place as u64,
                    amount,
                    withdrawable_epoch,
                });
        }
        Ok(())
    }

    /// Puts balance above the minimum back into the queue of deposits.
    pub(crate) fn queue_excess_balance(&mut self, place: usize) -> Outcome {
        let least = self.s.min_activation_balance;
        let balance = *self.state.balances.at(place)?;
        if balance > least {
            self.state.balances.set(place, least)?;
            self.queue_balance_as_deposit(place, balance - least)?;
        }
        Ok(())
    }

    pub(crate) fn queue_balance_as_deposit(&mut self, place: usize, amount: u64) -> Outcome {
        let validator = self.state.validators.at(place)?;
        let deposit = PendingDeposit {
            pubkey: validator.pubkey,
            withdrawal_credentials: validator.withdrawal_credentials,
            amount,
            signature: INFINITY_SIGNATURE,
            slot: GENESIS_SLOT,
        };
        self.state.pending_deposits.push(deposit);
        Ok(())
    }

    /// From Izar on, the target needs room for the source's balance.
    fn has_room(&self, source: usize, target: usize) -> Outcome<bool> {
        let sum = add(
            *self.state.balances.at(source)?,
            *self.state.balances.at(target)?,
        )?;
        let most = self.state.validators.at(target)?.max_effective_balance();
        Ok(sum <= add(most, self.s.effective_balance_increment)?)
    }

    /// Whether a validator can leave because it, or its owner, wants to.
    fn can_leave(&self, place: usize) -> Outcome<bool> {
        Ok(self.is_staying(place)?
            && self.has_served(place)?
            && self.pending_withdrawal(place as u64)? == 0)
    }

    /// The wish of a validator to leave, from Izar on.
    pub fn process_voluntary_exit_request(&mut self, request: &VoluntaryExitRequest) -> Outcome {
        if let Some(place) = self.find_pq(&request.pubkey)
            && self.can_leave(place)?
        {
            self.initiate_exit(place)?;
        }
        Ok(())
    }

    /// Sets how much of a validator's balance counts at most, and with that when the rest is
    /// withdrawn (EIP-8148). It can't be used to withdraw at once.
    pub fn process_sweep_threshold_request(
        &mut self,
        request: &SetSweepThresholdRequest,
    ) -> Outcome {
        let threshold = request.threshold;
        let Some(place) = self.find_pq(&request.validator_pubkey) else {
            return Ok(());
        };
        if !self.is_owner(place, &request.source_address)?
            || self.state.validators.at(place)?.exit_epoch != FAR_FUTURE
            || threshold < *self.state.balances.at(place)?
            || remainder(threshold, self.s.effective_balance_increment) != 0
            || threshold < self.s.min_activation_balance
            || threshold > self.s.max_effective_balance_izar
        {
            return Ok(());
        }
        let validator = self.state.validators.edit(place)?;
        let mut part = validator.aside.get();
        part.max_effective_balance = threshold;
        validator.aside = Aside::new(&part);
        Ok(())
    }

    /// The same as `process_consolidation_request`, from Izar on.
    fn process_pq_consolidation_request(&mut self, request: &ConsolidationRequest) -> Outcome {
        let waiting = self.state.pending_consolidations.len() as u64;
        if request.source_pubkey == request.target_pubkey
            || waiting == self.s.pending_consolidations_limit
            || self.consolidation_churn() <= self.s.min_activation_balance
        {
            return Ok(());
        }
        let Some(source) = self.find_named(&request.source_pubkey) else {
            return Ok(());
        };
        let Some(target) = self.find_named(&request.target_pubkey) else {
            return Ok(());
        };
        if !self.is_owner(source, &request.source_address)?
            || !self.has_room(source, target)?
            || !self.is_staying(target)?
            || !self.can_leave(source)?
        {
            return Ok(());
        }
        self.initiate_consolidation(source, target)
    }

    pub fn process_consolidation_request(&mut self, request: &ConsolidationRequest) -> Outcome {
        if self.s.has(Fork::Izar) {
            return self.process_pq_consolidation_request(request);
        }
        let Some(source) = self.find(&request.source_pubkey) else {
            return Ok(());
        };
        let validator = self.state.validators.at(source)?;
        let is_owner = address_of(&validator.withdrawal_credentials) == request.source_address;
        if request.source_pubkey == request.target_pubkey {
            // It asks for a larger effective balance.
            if is_owner && has_eth1_credentials(validator) && self.is_staying(source)? {
                let validator = self.state.validators.edit(source)?;
                validator.withdrawal_credentials[0] = COMPOUNDING_WITHDRAWAL;
                self.queue_excess_balance(source)?;
            }
            return Ok(());
        }
        if !is_owner || !has_execution_credentials(&self.s, validator) {
            return Ok(());
        }
        let waiting = self.state.pending_consolidations.len() as u64;
        if waiting == self.s.pending_consolidations_limit
            || self.consolidation_churn() <= self.s.min_activation_balance
        {
            return Ok(());
        }
        let Some(target) = self.find(&request.target_pubkey) else {
            return Ok(());
        };
        if !is_compounding(&self.state.validators.at(target)?.withdrawal_credentials)
            || !self.is_staying(source)?
            || !self.is_staying(target)?
            || !self.has_served(source)?
            || self.pending_withdrawal(source as u64)? > 0
        {
            return Ok(());
        }
        self.initiate_consolidation(source, target)
    }
}
