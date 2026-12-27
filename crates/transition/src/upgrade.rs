// What changes in the state when a fork starts.

use crate::constants::{BUILDER_WITHDRAWAL, SELF_BUILD, UNSET_DEPOSIT_REQUESTS_START};
use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, ensure, remainder};
use crate::step::Step;
use crate::validators::{address_of, is_compounding};
use types::{
    BeaconState, ExecutionPayloadBid, ExecutionPayloadHeader, ExecutionRequests, FAR_FUTURE, Fork,
    ForkRecord, Memo, PendingDeposit, Seq, Ssz, Tracked,
};

impl<'a> Step<'a> {
    /// Makes a state of the next fork out of one of the fork before.
    pub fn upgrade(&mut self, fork: Fork) -> Outcome {
        ensure(
            fork > self.s.fork
                && self.s.previous_fork(fork) == self.s.fork
                && self.s.forks().contains(&fork),
            "forks can't be left out",
        )?;
        let quorum = if fork == Fork::Izar {
            // By the rules of the fork before.
            self.builder_quorum()?
        } else {
            0
        };
        self.s = self.s.at(fork);
        self.forget();
        self.state.fork = ForkRecord {
            previous_version: self.state.fork.current_version,
            current_version: self.s.version_of(fork),
            epoch: self.current_epoch(),
        };
        match fork {
            Fork::Altair => self.upgrade_to_altair(),
            Fork::Bellatrix => {
                self.state.latest_execution_payload_header = ExecutionPayloadHeader::zero(&self.s);
                Ok(())
            }
            Fork::Electra => self.upgrade_to_electra(),
            Fork::Fulu => self.upgrade_to_fulu(),
            Fork::Gloas => self.upgrade_to_gloas(),
            Fork::Heze => {
                // Its new lists start empty, and the old fields are no more.
                let empty = BeaconState::zero(&self.s);
                self.state.eth1_data = empty.eth1_data;
                self.state.eth1_data_votes = empty.eth1_data_votes;
                self.state.eth1_deposit_index = 0;
                self.state.deposit_requests_start_index = 0;
                Ok(())
            }
            Fork::Izar => self.upgrade_to_izar(quorum),
            // The new fields of Capella and Deneb start with zeros.
            _ => Ok(()),
        }
    }

    fn upgrade_to_altair(&mut self) -> Outcome {
        let count = self.state.validators.len();
        self.state.current_epoch_participation = Tracked::repeat(0, count);
        self.state.inactivity_scores = Tracked::repeat(0, count);
        self.state.current_epoch_attestations.replace(Vec::new());
        // What was attested in the previous epoch still has to count.
        let pending = self.state.previous_epoch_attestations.to_vec();
        self.state.previous_epoch_attestations.replace(Vec::new());
        let mut participation = vec![0u8; count];
        for attestation in &pending {
            let data = &attestation.data;
            let flags = self.earned_flags(data, attestation.inclusion_delay, 0)?;
            let committee = self.committee(data.slot, data.index)?;
            let mut k = 0;
            while k < committee.len() {
                if attestation.aggregation_bits.get(k) {
                    let earned = flags[0] as u8 | (flags[1] as u8) << 1 | (flags[2] as u8) << 2;
                    match participation.get_mut(committee[k] as usize) {
                        Some(all) => *all |= earned,
                        None => return Err(Invalid::SHORT),
                    }
                }
                k += 1;
            }
        }
        self.state
            .previous_epoch_participation
            .replace(participation);
        // There was no committee before, so both are the same.
        let committee = self.next_sync_committee()?;
        self.state.current_sync_committee = Memo::new(committee.clone());
        self.state.next_sync_committee = Memo::new(committee);
        Ok(())
    }

    /// Goes from a limit on the number of validators who come and go to one on
    /// their balance (EIP-7251).
    fn upgrade_to_electra(&mut self) -> Outcome {
        let first = self.effective_epoch(self.current_epoch())?;
        let mut last = first;
        let mut waiting = Vec::new();
        let count = self.state.validators.len();
        let mut i = 0;
        while i < count {
            let validator = self.state.validators.at(i)?;
            if validator.exit_epoch != FAR_FUTURE {
                last = last.max(validator.exit_epoch);
            }
            if validator.activation_epoch == FAR_FUTURE {
                waiting.push((validator.activation_eligibility_epoch, i));
            }
            i += 1;
        }
        self.state.deposit_requests_start_index = UNSET_DEPOSIT_REQUESTS_START;
        self.state.earliest_exit_epoch = add(last, 1)?;
        self.state.earliest_consolidation_epoch = first;
        self.state.exit_balance_to_consume = self.exit_churn();
        self.state.consolidation_balance_to_consume = self.consolidation_churn();

        // Those who aren't active yet go back to the queue of deposits.
        waiting.sort();
        for (_, place) in waiting {
            let balance = *self.state.balances.at(place)?;
            self.state.balances.set(place, 0)?;
            let validator = self.state.validators.edit(place)?;
            validator.effective_balance = 0;
            validator.activation_eligibility_epoch = FAR_FUTURE;
            self.queue_balance_as_deposit(place, balance)?;
        }
        let count = self.state.validators.len();
        i = 0;
        while i < count {
            if is_compounding(&self.state.validators.at(i)?.withdrawal_credentials) {
                self.queue_excess_balance(i)?;
            }
            i += 1;
        }
        Ok(())
    }

    /// Fixes the proposers of this epoch and the next (EIP-7917).
    fn upgrade_to_fulu(&mut self) -> Outcome {
        let mut lookahead = Vec::new();
        let epochs = self.s.min_seed_lookahead.saturating_add(1);
        let mut i = 0;
        while i < epochs {
            lookahead.extend(self.find_proposers(add(self.current_epoch(), i)?)?);
            i += 1;
        }
        self.state.proposer_lookahead = Seq::new(lookahead);
        Ok(())
    }

    /// Separates payloads from blocks (EIP-7732).
    fn upgrade_to_gloas(&mut self) -> Outcome {
        let empty = BeaconState::zero(&self.s);
        let header = &self.state.latest_execution_payload_header;
        let block_hash = header.block_hash;
        let mut bid = ExecutionPayloadBid::zero(&self.s);
        bid.parent_block_hash = header.parent_hash;
        bid.parent_block_root = self.state.latest_block_header.parent_root;
        bid.block_hash = block_hash;
        bid.prev_randao = header.prev_randao;
        bid.gas_limit = header.gas_limit;
        bid.builder_index = SELF_BUILD;
        bid.slot = self.state.latest_block_header.slot;
        bid.execution_requests_root = ExecutionRequests::zero(&self.s).root(&self.s);
        self.state.latest_execution_payload_bid = bid;
        self.state.latest_block_hash = block_hash;
        self.state.latest_execution_payload_header = empty.latest_execution_payload_header;
        self.state.execution_payload_availability = empty.execution_payload_availability;
        self.state.builder_pending_payments = empty.builder_pending_payments;

        // All blocks so far came with their payloads.
        let length = self.s.slots_per_historical_root;
        let now = remainder(self.state.slot, length);
        let mut slot = 0;
        while slot < length {
            self.state
                .execution_payload_availability
                .set(slot as usize, slot != now);
            slot += 1;
        }

        // Nobody asks for the committees of the epoch before.
        let slots = self.s.slots_per_epoch as usize;
        let mut window = empty.ptc_window.to_vec();
        window.truncate(slots);
        let epochs = self.s.min_seed_lookahead.saturating_add(1);
        let mut i = 0;
        while i < epochs {
            window.extend(self.find_ptcs(add(self.current_epoch(), i)?)?);
            i += 1;
        }
        self.state.ptc_window.replace(window);
        self.onboard_builders()
    }

    /// Makes builders of those whose deposits say so.
    fn onboard_builders(&mut self) -> Outcome {
        let deposits = self.state.pending_deposits.to_vec();
        let mut depositors = Vec::new();
        for deposit in &deposits {
            if deposit.withdrawal_credentials[0] == BUILDER_WITHDRAWAL {
                depositors.push(deposit.pubkey);
            }
        }
        self.look_for(&depositors);
        let mut kept: Vec<PendingDeposit> = Vec::new();
        for deposit in &deposits {
            if deposit.withdrawal_credentials[0] != BUILDER_WITHDRAWAL {
                kept.push(deposit.clone());
                continue;
            }
            if let Some(place) = self.find_builder(&deposit.pubkey) {
                let builder = self.state.builders.edit(place)?;
                builder.balance = add(builder.balance, deposit.amount)?;
            } else if self.is_pending_deposit_signed(deposit) {
                let address = address_of(&deposit.withdrawal_credentials);
                self.add_builder(
                    &deposit.pubkey,
                    &[0; 40],
                    &address,
                    deposit.amount,
                    deposit.slot,
                )?;
            } else if self.find(&deposit.pubkey).is_some()
                || self.is_pending_validator(&kept, deposit)
            {
                // It tops up a validator, which needs no signature.
                kept.push(deposit.clone());
            }
        }
        self.state.pending_deposits.replace(kept);
        Ok(())
    }

    fn is_pending_deposit_signed(&mut self, deposit: &PendingDeposit) -> bool {
        self.is_deposit_signed(
            &deposit.pubkey,
            &deposit.withdrawal_credentials,
            deposit.amount,
            &deposit.signature,
            false,
        )
    }

    /// Whether another deposit is going to make a validator with the same key.
    fn is_pending_validator(
        &mut self,
        pending: &[PendingDeposit],
        deposit: &PendingDeposit,
    ) -> bool {
        for other in pending {
            if other.pubkey == deposit.pubkey && self.is_pending_deposit_signed(other) {
                return true;
            }
        }
        false
    }
}
