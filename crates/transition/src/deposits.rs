// Deposits: how validators come into being, and get more balance.

use crate::constants::{
    BLS_WITHDRAWAL, DEPOSIT_TREE_DEPTH, DOMAIN_BUILDER_DEPOSIT, DOMAIN_DEPOSIT, GENESIS_SLOT,
};
use crate::edit::Edit;
use crate::math::{Outcome, add, ensure, rest};
use crate::post_quantum::{deposit_key, deposit_vrf_root};
use crate::signing;
use crate::step::Step;
use crate::validators::{new_pq_validator, new_validator};
use ssz::proof::is_valid_branch;
use types::{
    Deposit, DepositMessage, FAR_FUTURE, Fork, PendingDeposit, Pubkey, Root, Signature, Ssz,
    Validator, key_in,
};

impl<'a> Step<'a> {
    /// Whether the owner of a key made a deposit. Those that aren't signed well
    /// are lost, but the block that has them is valid.
    pub(crate) fn is_deposit_signed(
        &mut self,
        pubkey: &Pubkey,
        credentials: &Root,
        amount: u64,
        signature: &Signature,
        is_builder: bool,
    ) -> bool {
        if !self.s.checks_signatures {
            return true;
        }
        let message = DepositMessage {
            pubkey: *pubkey,
            withdrawal_credentials: *credentials,
            amount,
        };
        let purpose = if is_builder {
            DOMAIN_BUILDER_DEPOSIT
        } else {
            DOMAIN_DEPOSIT
        };
        // Deposits are valid on every fork.
        let domain = signing::domain(&self.s, purpose, self.s.version_of(Fork::Phase0), [0; 32]);
        let message = signing::signing_root(&self.s, &message, &domain);
        self.shared.is_signed(pubkey, &message, signature)
    }

    pub(crate) fn add_validator(&mut self, pubkey: &Pubkey, credentials: &Root, amount: u64) {
        let validator = new_validator(&self.s, pubkey, credentials, amount);
        self.register(validator, amount);
    }

    fn register(&mut self, validator: Validator, amount: u64) {
        self.state.validators.push(validator);
        self.state.balances.push(amount);
        if self.s.has(Fork::Altair) {
            self.state.previous_epoch_participation.push(0);
            self.state.current_epoch_participation.push(0);
            self.state.inactivity_scores.push(0);
        }
    }

    /// A deposit that the deposit contract logged.
    pub fn process_deposit(&mut self, deposit: &Deposit) -> Outcome {
        ensure(
            is_valid_branch(
                &deposit.data.root(&self.s),
                &deposit.proof,
                DEPOSIT_TREE_DEPTH + 1,
                self.state.eth1_deposit_index,
                &self.state.eth1_data.deposit_root,
            ),
            "a deposit isn't in the deposit tree",
        )?;
        self.state.eth1_deposit_index = add(self.state.eth1_deposit_index, 1)?;
        let data = &deposit.data;
        let place = self.find(&data.pubkey);
        let is_electra = self.s.has(Fork::Electra);
        if place.is_none() {
            let credentials = &data.withdrawal_credentials;
            if !self.is_deposit_signed(
                &data.pubkey,
                credentials,
                data.amount,
                &data.signature,
                false,
            ) {
                return Ok(());
            }
            // From Electra on, the balance has to wait (EIP-7251).
            let amount = if is_electra { 0 } else { data.amount };
            self.add_validator(&data.pubkey, credentials, amount);
        }
        if is_electra {
            self.state.pending_deposits.push(PendingDeposit {
                pubkey: data.pubkey,
                withdrawal_credentials: data.withdrawal_credentials,
                amount: data.amount,
                signature: data.signature,
                slot: GENESIS_SLOT,
            });
        } else if let Some(place) = place {
            self.increase_balance(place, data.amount)?;
        }
        Ok(())
    }

    /// The validator that a deposit in the queue is for.
    fn find_depositor(&mut self, deposit: &PendingDeposit) -> Option<usize> {
        if self.s.has(Fork::Izar) {
            let key = deposit_key(&deposit.pubkey, &deposit.withdrawal_credentials);
            return self.find_pq(&key);
        }
        self.find(&deposit.pubkey)
    }

    /// Gives a deposit that waited to its validator.
    fn apply_pending_deposit(&mut self, deposit: &PendingDeposit) -> Outcome {
        if let Some(place) = self.find_depositor(deposit) {
            return self.increase_balance(place, deposit.amount);
        }
        // EIP-8365 lets nobody new in without a withdrawal address.
        if self.s.has(Fork::Heze) && deposit.withdrawal_credentials[0] == BLS_WITHDRAWAL {
            return Ok(());
        }
        if self.s.has(Fork::Izar) {
            return self.let_in(deposit);
        }
        if self.is_deposit_signed(
            &deposit.pubkey,
            &deposit.withdrawal_credentials,
            deposit.amount,
            &deposit.signature,
            false,
        ) {
            self.add_validator(
                &deposit.pubkey,
                &deposit.withdrawal_credentials,
                deposit.amount,
            );
        }
        Ok(())
    }

    /// Makes a validator of a deposit, from Izar on. Nothing has to be signed. A deposit with a
    /// BLS key is from before Izar, and its validator can only leave.
    fn let_in(&mut self, deposit: &PendingDeposit) -> Outcome {
        let credentials = &deposit.withdrawal_credentials;
        let key = deposit_key(&deposit.pubkey, credentials);
        let vrf_root = deposit_vrf_root(deposit);
        let mut validator = new_pq_validator(&self.s, &key, &vrf_root, credentials, deposit.amount);
        if key_in(&deposit.pubkey).is_none() {
            let epoch = self.current_epoch();
            validator.exit_epoch = epoch;
            validator.withdrawable_epoch = add(epoch, self.s.min_validator_withdrawability_delay)?;
        }
        self.register(validator, deposit.amount);
        Ok(())
    }

    /// Lets in what waits in the queue of deposits, as far as the churn allows.
    pub fn process_pending_deposits(&mut self) -> Outcome {
        let next_epoch = self.current_epoch().saturating_add(1);
        let available = add(
            self.state.deposit_balance_to_consume,
            self.activation_churn(),
        )?;
        let finalized_slot = self.start_of(self.state.finalized_checkpoint.epoch)?;
        // Before Fulu, those from the old bridge come first.
        let waits_for_bridge = !self.s.has(Fork::Fulu)
            && self.state.eth1_deposit_index < self.state.deposit_requests_start_index;
        let deposits = self.state.pending_deposits.to_vec();
        if !self.s.has(Fork::Izar) {
            let mut depositors = Vec::new();
            for deposit in &deposits {
                if depositors.len() as u64 >= self.s.max_pending_deposits_per_epoch
                    || deposit.slot > finalized_slot
                {
                    break;
                }
                depositors.push(deposit.pubkey);
            }
            self.look_for(&depositors);
        }
        let mut processed = 0;
        let mut is_full = false;
        let mut postponed = Vec::new();
        let mut next = 0;
        while next < deposits.len() && (next as u64) < self.s.max_pending_deposits_per_epoch {
            let deposit = &deposits[next];
            if waits_for_bridge && deposit.slot > GENESIS_SLOT || deposit.slot > finalized_slot {
                break;
            }
            let (is_exited, is_withdrawn) = match self.find_depositor(deposit) {
                Some(place) => {
                    let validator = self.state.validators.at(place)?;
                    (
                        validator.exit_epoch < FAR_FUTURE,
                        validator.withdrawable_epoch < next_epoch,
                    )
                }
                None => (false, false),
            };
            if is_withdrawn {
                // It's withdrawn again at once, so it doesn't count.
                self.apply_pending_deposit(deposit)?;
            } else if is_exited {
                postponed.push(deposit.clone());
            } else {
                let sum = add(processed, deposit.amount)?;
                if sum > available {
                    is_full = true;
                    break;
                }
                processed = sum;
                self.apply_pending_deposit(deposit)?;
            }
            next += 1;
        }
        let mut left = rest(deposits, next);
        left.extend(postponed);
        self.state.pending_deposits.replace(left);
        self.state.deposit_balance_to_consume = if is_full {
            available.saturating_sub(processed)
        } else {
            0
        };
        Ok(())
    }
}
