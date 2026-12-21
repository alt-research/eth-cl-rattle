// Withdrawals: what the execution layer has to pay out with this block
// (EIP-4895).

use crate::constants::BUILDER_INDEX_FLAG;
use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, ensure, remainder, rest, subtract};
use crate::step::Step;
use crate::validators::{address_of, has_execution_credentials, max_effective_balance};
use types::{Address, ExecutionPayload, FAR_FUTURE, Fork, Seq, Withdrawal};

/// The withdrawals of a block, and how many entries of each queue they used up.
struct Expected {
    withdrawals: Vec<Withdrawal>,
    next_index: u64,
    builder_payments: usize,
    partials: usize,
    builders_seen: u64,
}

impl Expected {
    fn push(&mut self, validator_index: u64, address: Address, amount: u64) -> Outcome {
        self.withdrawals.push(Withdrawal {
            index: self.next_index,
            validator_index,
            address,
            amount,
        });
        self.next_index = add(self.next_index, 1)?;
        Ok(())
    }

    /// What is withdrawn from a validator or a builder so far.
    fn withdrawn(&self, validator_index: u64) -> Outcome<u64> {
        let mut amount = 0;
        for withdrawal in &self.withdrawals {
            if withdrawal.validator_index == validator_index {
                amount = add(amount, withdrawal.amount)?;
            }
        }
        Ok(amount)
    }
}

impl<'a> Step<'a> {
    fn expected_withdrawals(&self) -> Outcome<Expected> {
        let mut expected = Expected {
            withdrawals: Vec::new(),
            next_index: self.state.next_withdrawal_index,
            builder_payments: 0,
            partials: 0,
            builders_seen: 0,
        };
        if self.s.has(Fork::Gloas) {
            self.add_builder_payments(&mut expected)?;
        }
        if self.s.has(Fork::Electra) {
            self.add_partial_withdrawals(&mut expected)?;
        }
        if self.s.has(Fork::Gloas) {
            self.sweep_builders(&mut expected)?;
        }
        self.sweep_validators(&mut expected)?;
        Ok(expected)
    }

    /// What the payload of a block for the state's slot has to withdraw, from
    /// Capella until Fulu.
    pub fn withdrawals(&self) -> Outcome<Vec<Withdrawal>> {
        Ok(self.expected_withdrawals()?.withdrawals)
    }

    /// The sweep over the validators always gets a place.
    fn shared_places(&self) -> usize {
        (self.s.max_withdrawals_per_payload as usize).saturating_sub(1)
    }

    /// What builders owe to proposers.
    fn add_builder_payments(&self, expected: &mut Expected) -> Outcome {
        let limit = self.shared_places();
        let payments = &self.state.builder_pending_withdrawals;
        let count = payments.len();
        let mut done = 0;
        while expected.withdrawals.len() < limit && done < count {
            let payment = payments.at(done)?;
            expected.push(
                payment.builder_index | BUILDER_INDEX_FLAG,
                payment.fee_recipient,
                payment.amount,
            )?;
            done += 1;
        }
        expected.builder_payments = done;
        Ok(())
    }

    /// What validators asked for.
    fn add_partial_withdrawals(&self, expected: &mut Expected) -> Outcome {
        let epoch = self.current_epoch();
        let most = self.s.max_pending_partials_per_withdrawals_sweep as usize;
        let most = expected.withdrawals.len().saturating_add(most);
        let limit = self.shared_places().min(most);
        let requests = &self.state.pending_partial_withdrawals;
        let count = requests.len();
        let mut done = 0;
        while expected.withdrawals.len() < limit && done < count {
            let request = requests.at(done)?;
            if request.withdrawable_epoch > epoch {
                break;
            }
            let index = request.validator_index;
            let validator = self.validator(index)?;
            let balance = *self.state.balances.at(index as usize)?;
            let balance = subtract(balance, expected.withdrawn(index)?)?;
            let least = self.s.min_activation_balance;
            if validator.exit_epoch == FAR_FUTURE
                && validator.effective_balance >= least
                && balance > least
            {
                let address = address_of(&validator.withdrawal_credentials);
                expected.push(index, address, request.amount.min(balance - least))?;
            }
            done += 1;
        }
        expected.partials = done;
        Ok(())
    }

    /// The balances of builders who left.
    fn sweep_builders(&self, expected: &mut Expected) -> Outcome {
        let epoch = self.current_epoch();
        let limit = self.shared_places();
        let count = self.state.builders.len() as u64;
        let most = count.min(self.s.max_builders_per_withdrawals_sweep);
        let mut index = self.state.next_withdrawal_builder_index;
        let mut seen = 0;
        while seen < most && expected.withdrawals.len() < limit {
            let builder = self.builder(index)?;
            let name = index | BUILDER_INDEX_FLAG;
            let balance = builder.balance.saturating_sub(expected.withdrawn(name)?);
            if builder.withdrawable_epoch <= epoch && balance > 0 {
                expected.push(name, builder.execution_address, balance)?;
            }
            index = remainder(index.saturating_add(1), count);
            seen += 1;
        }
        expected.builders_seen = seen;
        Ok(())
    }

    /// The balances of validators who left, and what others have too much.
    fn sweep_validators(&self, expected: &mut Expected) -> Outcome {
        let epoch = self.current_epoch();
        let limit = self.s.max_withdrawals_per_payload as usize;
        let count = self.state.validators.len() as u64;
        let most = count.min(self.s.max_validators_per_withdrawals_sweep);
        let mut index = self.state.next_withdrawal_validator_index;
        let mut seen = 0;
        while seen < most && expected.withdrawals.len() < limit {
            let validator = self.validator(index)?;
            let balance = *self.state.balances.at(index as usize)?;
            let balance = subtract(balance, expected.withdrawn(index)?)?;
            if has_execution_credentials(&self.s, validator) {
                let credentials = &validator.withdrawal_credentials;
                let most = max_effective_balance(&self.s, credentials);
                if validator.withdrawable_epoch <= epoch && balance > 0 {
                    expected.push(index, address_of(credentials), balance)?;
                } else if validator.effective_balance == most && balance > most {
                    expected.push(index, address_of(credentials), balance - most)?;
                }
            }
            index = remainder(index.saturating_add(1), count);
            seen += 1;
        }
        Ok(())
    }

    /// Takes withdrawals from the balances, and moves all queues on.
    fn apply_withdrawals(&mut self, expected: &Expected) -> Outcome {
        let withdrawals = &expected.withdrawals;
        for withdrawal in withdrawals {
            let index = withdrawal.validator_index;
            let amount = withdrawal.amount;
            if self.s.has(Fork::Gloas) && index & BUILDER_INDEX_FLAG != 0 {
                let index = index & !BUILDER_INDEX_FLAG;
                let balance = self.builder(index)?.balance.saturating_sub(amount);
                self.state.builders.edit(index as usize)?.balance = balance;
            } else {
                let place = self.place(index)?;
                self.decrease_balance(place, amount)?;
            }
        }
        self.state.next_withdrawal_index = expected.next_index;
        if expected.builder_payments > 0 {
            let queue = self.state.builder_pending_withdrawals.to_vec();
            self.state
                .builder_pending_withdrawals
                .replace(rest(queue, expected.builder_payments));
        }
        if expected.partials > 0 {
            let queue = self.state.pending_partial_withdrawals.to_vec();
            self.state
                .pending_partial_withdrawals
                .replace(rest(queue, expected.partials));
        }
        let builders = self.state.builders.len() as u64;
        if self.s.has(Fork::Gloas) && builders > 0 {
            let next = add(
                self.state.next_withdrawal_builder_index,
                expected.builders_seen,
            )?;
            self.state.next_withdrawal_builder_index = remainder(next, builders);
        }
        let validators = self.state.validators.len() as u64;
        ensure(validators > 0, "there are no validators")?;
        let is_full = withdrawals.len() as u64 == self.s.max_withdrawals_per_payload;
        let next = match withdrawals.last() {
            Some(last) if is_full => add(last.validator_index, 1)?,
            _ => add(
                self.state.next_withdrawal_validator_index,
                self.s.max_validators_per_withdrawals_sweep,
            )?,
        };
        self.state.next_withdrawal_validator_index = remainder(next, validators);
        Ok(())
    }

    /// Before Gloas, the payload comes with the block.
    pub fn process_withdrawals(&mut self, payload: &ExecutionPayload) -> Outcome {
        let expected = self.expected_withdrawals()?;
        if payload.withdrawals[..] != expected.withdrawals[..] {
            return Err(Invalid("a payload has the wrong withdrawals"));
        }
        self.apply_withdrawals(&expected)
    }

    /// From Gloas on, the payload comes later, and has to have these
    /// withdrawals. There are none if the last payload didn't come.
    pub fn process_expected_withdrawals(&mut self) -> Outcome {
        if self.state.latest_block_hash != self.state.latest_execution_payload_bid.block_hash {
            return Ok(());
        }
        let expected = self.expected_withdrawals()?;
        self.apply_withdrawals(&expected)?;
        self.state.payload_expected_withdrawals = Seq::new(expected.withdrawals);
        Ok(())
    }
}
