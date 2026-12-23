// What changes in the state when Izar starts. Validators and builders get their new keys, and
// those who registered none leave.

use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, multiply};
use crate::post_quantum::{legacy_key, legacy_vrf_root};
use crate::step::Step;
use crate::validators::{address_of, has_execution_credentials, max_effective_balance};
use table::{Set, Table};
use types::{
    Aside, BeaconState, BuilderPendingPayment, Extra, FAR_FUTURE, Fork, PendingDeposit, PqPubkey,
    Ptc, Pubkey, Seq, Ssz, ValidatorPqRegistration, as_pubkey, key_in,
};

impl<'a> Step<'a> {
    /// `quorum` is how much balance a builder's block needed in Heze before the builder has to
    /// pay.
    pub(crate) fn upgrade_to_izar(&mut self, quorum: u64) -> Outcome {
        let epoch = self.current_epoch();
        let final_slot = self.start_of(self.state.finalized_checkpoint.epoch)?;
        // Only registrations that are final count, so that all chains agree on the keys.
        let mut registrations = self.state.validator_pq_registrations.to_vec();
        registrations.retain(|registration| registration.slot <= final_slot);

        let depositors = self.depositors();
        self.upgrade_builders(quorum)?;
        let has_key = self.upgrade_validators(&registrations)?;
        self.consolidate_at_once(&registrations, &has_key)?;
        self.keep_deposits(&depositors)?;
        let mut withdrawals = self.state.pending_partial_withdrawals.to_vec();
        withdrawals.retain(|it| has_key.get(it.validator_index as usize) == Some(&true));
        self.state.pending_partial_withdrawals.replace(withdrawals);
        self.dismiss_validators(&has_key)?;
        self.process_effective_balance_updates()?;

        let empty = BeaconState::zero(&self.s);
        self.state.current_sync_committee = empty.current_sync_committee;
        self.state.next_sync_committee = empty.next_sync_committee;
        self.state.pending_consolidations = empty.pending_consolidations;
        self.state.validator_pq_registrations = empty.validator_pq_registrations;
        self.state.builder_pq_registrations = empty.builder_pq_registrations;
        self.state.attesting_sets = empty.attesting_sets;
        self.state.core_entry_balance = 0;
        self.start_attesting_sets()?;

        // The duties are drawn again, without those who left. The committees of the epoch
        // before only get smaller.
        let size = self.s.ptc_size_izar as usize;
        let slots = self.s.slots_per_epoch as usize;
        let mut window = Vec::new();
        for ptc in self.state.ptc_window.to_vec().iter().take(slots) {
            let mut members = ptc.to_vec();
            members.truncate(size);
            window.push(Ptc::new(members));
        }
        let mut proposers = Vec::new();
        for i in 0..self.s.min_seed_lookahead.saturating_add(1) {
            proposers.extend(self.find_proposers(add(epoch, i)?)?);
            window.extend(self.find_ptcs(add(epoch, i)?)?);
        }
        self.state.proposer_lookahead = Seq::new(proposers);
        self.state.ptc_window.replace(window);
        Ok(())
    }

    /// The places of the validators that have deposits waiting.
    fn depositors(&self) -> Table<Pubkey, usize> {
        let mut wanted: Set<Pubkey> = Table::new();
        for page in self.state.pending_deposits.pages() {
            for deposit in page.iter() {
                wanted.insert(deposit.pubkey, ());
            }
        }
        let mut found = Table::new();
        let mut i = 0usize;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if wanted.get(&validator.pubkey).is_some() && found.get(&validator.pubkey).is_none()
                {
                    found.insert(validator.pubkey, i);
                }
                i = i.saturating_add(1);
            }
        }
        found
    }

    /// Gives builders their new keys. Those without one leave, and pay now what the votes so
    /// far make them pay.
    fn upgrade_builders(&mut self, quorum: u64) -> Outcome {
        let epoch = self.current_epoch();
        let mut keys: Table<Pubkey, PqPubkey> = Table::new();
        for page in self.state.builder_pq_registrations.pages() {
            for registration in page.iter() {
                keys.insert(registration.builder_pubkey, registration.pq_data);
            }
        }
        let mut builders = self.state.builders.to_vec();
        let mut has_key = Vec::with_capacity(builders.len());
        for builder in &mut builders {
            let key = match keys.get(&builder.pubkey) {
                Some(key) if builder.withdrawable_epoch == FAR_FUTURE => Some(*key),
                _ => None,
            };
            has_key.push(key.is_some());
            builder.pq_pubkey = match key {
                Some(key) => key,
                None => {
                    builder.withdrawable_epoch = builder.withdrawable_epoch.min(epoch);
                    legacy_key(&builder.pubkey)
                }
            };
            builder.pubkey = [0; 48];
        }
        self.state.builders.replace(builders);
        let mut payments = self.state.builder_pending_payments.to_vec();
        for payment in &mut payments {
            if payment.withdrawal.amount == 0 {
                continue;
            }
            match has_key.get(payment.withdrawal.builder_index as usize) {
                Some(true) => {}
                Some(false) => {
                    if payment.weight >= quorum {
                        self.state
                            .builder_pending_withdrawals
                            .push(payment.withdrawal);
                    }
                    *payment = BuilderPendingPayment::zero(&self.s);
                }
                None => return Err(Step::no_builder()),
            }
        }
        self.state.builder_pending_payments.replace(payments);
        Ok(())
    }

    /// Gives validators their new form, and says which of them registered a key.
    fn upgrade_validators(
        &mut self,
        registrations: &[ValidatorPqRegistration],
    ) -> Outcome<Vec<bool>> {
        let heze = self.s.at(Fork::Heze);
        let mut validators = self.state.validators.to_vec();
        for validator in &mut validators {
            let execution_address = if has_execution_credentials(&heze, validator) {
                address_of(&validator.withdrawal_credentials)
            } else {
                [0; 20]
            };
            validator.aside = Aside::new(&Extra {
                slashed: validator.slashed(),
                version: 0,
                pq_pubkey: legacy_key(&validator.pubkey),
                vrf_root: legacy_vrf_root(&validator.pubkey),
                execution_address,
                max_effective_balance: max_effective_balance(&heze, validator),
            });
            validator.pubkey = [0; 48];
            validator.withdrawal_credentials = [0; 32];
        }
        let mut has_key = vec![false; validators.len()];
        for registration in registrations {
            let index = registration.validator_index;
            if registration.target_index != index {
                continue;
            }
            let Some(validator) = validators.get_mut(index as usize) else {
                return Err(Invalid::SHORT);
            };
            let mut part = validator.aside.get();
            let mut key = [0; 40];
            key.copy_from_slice(&registration.pq_data[..40]);
            if let Some(mark) = has_key.get_mut(index as usize) {
                *mark = key != part.pq_pubkey;
            }
            part.pq_pubkey = key;
            part.vrf_root.copy_from_slice(&registration.pq_data[40..]);
            let increment = self.s.effective_balance_increment;
            let threshold = multiply(registration.sweep_threshold as u64, increment)?;
            if threshold >= self.s.min_activation_balance
                && threshold <= self.s.max_effective_balance_izar
            {
                part.max_effective_balance = threshold;
            }
            part.max_effective_balance =
                part.max_effective_balance.max(validator.effective_balance);
            validator.aside = Aside::new(&part);
        }
        self.state.validators.replace(validators);
        Ok(has_key)
    }

    /// Does all consolidations that wait, and those that were registered instead of a key, as
    /// far as the targets have room.
    fn consolidate_at_once(
        &mut self,
        registrations: &[ValidatorPqRegistration],
        has_key: &[bool],
    ) -> Outcome {
        let mut pairs = Vec::new();
        for page in self.state.pending_consolidations.pages() {
            for consolidation in page.iter() {
                pairs.push((consolidation.source_index, consolidation.target_index));
            }
        }
        for registration in registrations {
            let index = registration.validator_index;
            if registration.target_index != index && self.validator(index)?.exit_epoch == FAR_FUTURE
            {
                pairs.push((index, registration.target_index));
            }
        }
        // What validators asked to withdraw stays with them.
        let mut locked: Table<u64, u64> = Table::new();
        for page in self.state.pending_partial_withdrawals.pages() {
            for withdrawal in page.iter() {
                let index = withdrawal.validator_index;
                let before = match locked.get(&index) {
                    Some(amount) => *amount,
                    None => 0,
                };
                locked.insert(index, add(before, withdrawal.amount)?);
            }
        }
        let epoch = self.current_epoch();
        for (source, target) in pairs {
            let source_place = self.place(source)?;
            let target_place = self.place(target)?;
            let giver = self.state.validators.at(source_place)?;
            let taker = self.state.validators.at(target_place)?;
            if giver.activation_epoch > epoch
                || giver.slashed()
                || taker.exit_epoch != FAR_FUTURE
                || has_key.get(target_place) != Some(&true)
            {
                continue;
            }
            let room = taker
                .max_effective_balance()
                .saturating_sub(*self.state.balances.at(target_place)?);
            let kept = match locked.get(&source) {
                Some(amount) => *amount,
                None => 0,
            };
            let free = self.state.balances.at(source_place)?.saturating_sub(kept);
            let amount = room.min(free);
            self.decrease_balance(source_place, amount)?;
            self.increase_balance(target_place, amount)?;
        }
        Ok(())
    }

    /// Lets deposits name the new keys of their validators. Those for nobody yet keep their
    /// old ones, and are paid back later.
    fn keep_deposits(&mut self, depositors: &Table<Pubkey, usize>) -> Outcome {
        let mut kept: Vec<PendingDeposit> = Vec::new();
        for mut deposit in self.state.pending_deposits.to_vec() {
            if let Some(place) = depositors.get(&deposit.pubkey) {
                deposit.pubkey = as_pubkey(&self.state.validators.at(*place)?.pq_pubkey());
            } else if key_in(&deposit.pubkey).is_some() {
                // It named a new kind of key too early.
                continue;
            }
            kept.push(deposit);
        }
        self.state.pending_deposits.replace(kept);
        Ok(())
    }

    /// Makes validators without a key leave at once. They get their balance a while later.
    fn dismiss_validators(&mut self, has_key: &[bool]) -> Outcome {
        let epoch = self.current_epoch();
        let delay = self.s.unregistered_validator_withdrawability_delay;
        let withdrawable_epoch = add(epoch, delay)?;
        let mut i = 0usize;
        for has_key in has_key {
            let place = i;
            i = i.saturating_add(1);
            if *has_key {
                continue;
            }
            let validator = self.state.validators.at(place)?;
            // Those who were slashed are still to be punished, on time.
            if validator.slashed() || validator.withdrawable_epoch < epoch {
                continue;
            }
            let validator = self.state.validators.edit(place)?;
            if validator.exit_epoch == FAR_FUTURE {
                validator.exit_epoch = epoch;
                validator.withdrawable_epoch = withdrawable_epoch;
            } else {
                validator.exit_epoch = validator.exit_epoch.min(epoch);
                validator.withdrawable_epoch = validator.withdrawable_epoch.max(withdrawable_epoch);
            }
        }
        Ok(())
    }
}
