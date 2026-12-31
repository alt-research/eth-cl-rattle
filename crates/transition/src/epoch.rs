// The end of an epoch.

use crate::constants::BUILDER_PAYMENT_THRESHOLD;
use crate::edit::Edit;
use crate::math::{Outcome, at, divide, remainder, rest, scale};
use crate::registry::Candidates;
use crate::step::Step;
use hashes::sha256_pair;
use std::mem::replace;
use types::{BuilderPendingPayment, Fork, HistoricalSummary, Memo, Seq, Ssz, Tracked};

impl<'a> Step<'a> {
    /// All that happens at the end of the current epoch, in order.
    pub fn process_epoch(&mut self) -> Outcome {
        self.settle_epoch()?;
        self.fix_duties()
    }

    /// What counts the epoch's votes and changes balances and validators.
    pub(crate) fn settle_epoch(&mut self) -> Outcome {
        let s = self.s.clone();
        // None of these three steps changes a validator.
        let mut candidates = Candidates::default();
        let brief = self.summarize(Some(&mut candidates))?;
        self.justify(&brief)?;
        if s.has(Fork::Altair) {
            self.update_inactivity(&brief)?;
        }
        self.reward(&brief)?;
        drop(brief);
        self.update_registry(candidates.updates)?;
        self.apply_slashings(candidates.slashed)?;
        if !s.has(Fork::Heze) {
            self.process_eth1_data_reset();
        }
        if s.has(Fork::Electra) {
            self.process_pending_deposits()?;
            self.process_pending_consolidations()?;
        }
        if s.has(Fork::Gloas) {
            self.process_builder_pending_payments()?;
        }
        self.process_effective_balance_updates()?;
        self.process_slashings_reset()?;
        self.process_randao_mixes_reset()?;
        self.process_historical_update();
        if s.has(Fork::Altair) {
            self.process_participation_flag_updates();
            if !s.has(Fork::Izar) {
                self.process_sync_committee_updates()?;
            }
        } else {
            self.process_participation_record_updates();
        }
        // The votes have moved on, so the sums over them are to be found again.
        self.targets = None;
        Ok(())
    }

    /// What draws the duties of one more epoch, with the new balances.
    pub(crate) fn fix_duties(&mut self) -> Outcome {
        if self.s.has(Fork::Fulu) {
            self.process_proposer_lookahead()?;
        }
        if self.s.has(Fork::Izar) {
            self.process_attesting_set_update()?;
        }
        if self.s.has(Fork::Gloas) {
            self.process_ptc_window()?;
        }
        Ok(())
    }

    /// Whether a period of some number of epochs ends with the current one.
    fn ends(&self, period: u64) -> bool {
        remainder(self.current_epoch().saturating_add(1), period) == 0
    }

    /// Starts a new vote on the deposit contract's state.
    pub fn process_eth1_data_reset(&mut self) {
        if self.ends(self.s.epochs_per_eth1_voting_period) {
            self.state.eth1_data_votes.replace(Vec::new());
        }
    }

    pub fn process_slashings_reset(&mut self) -> Outcome {
        let next = self.current_epoch().saturating_add(1);
        let place = remainder(next, self.s.epochs_per_slashings_vector);
        self.state.slashings.set(place as usize, 0)
    }

    pub fn process_randao_mixes_reset(&mut self) -> Outcome {
        let epoch = self.current_epoch();
        let next = epoch.saturating_add(1);
        let place = remainder(next, self.s.epochs_per_historical_vector);
        let mix = self.randao_mix(epoch)?;
        self.state.randao_mixes.set(place as usize, mix)
    }

    /// Keeps the roots of the block and state roots that are soon overwritten.
    pub fn process_historical_update(&mut self) {
        let epochs = divide(self.s.slots_per_historical_root, self.s.slots_per_epoch);
        if !self.ends(epochs) {
            return;
        }
        self.state.block_roots.refresh(&self.s);
        self.state.state_roots.refresh(&self.s);
        let blocks = self.state.block_roots.root(&self.s);
        let states = self.state.state_roots.root(&self.s);
        if self.state.slot.saturating_add(1) == self.s.slots_per_historical_root {
            // Even when the next slot is empty, both vectors are complete here.
            let depth = ssz::merkle::depth_for(self.s.slots_per_historical_root);
            let mut branch = ssz::proof::branch_of(&self.state.block_roots.to_vec(), depth, 0);
            if !self.s.has(Fork::Capella) {
                branch.push(states);
            }
            self.shared.genesis_branch = branch;
        }
        if self.s.has(Fork::Capella) {
            self.state.historical_summaries.push(HistoricalSummary {
                block_summary_root: blocks,
                state_summary_root: states,
            });
        } else {
            self.state
                .historical_roots
                .push(sha256_pair(&blocks, &states));
        }
    }

    /// Before Altair.
    pub fn process_participation_record_updates(&mut self) {
        let state = &mut *self.state;
        let none = Tracked::new(Vec::new());
        state.previous_epoch_attestations = replace(&mut state.current_epoch_attestations, none);
    }

    /// From Altair on.
    pub fn process_participation_flag_updates(&mut self) {
        let state = &mut *self.state;
        let none = Tracked::repeat(0, state.current_epoch_participation.len());
        state.previous_epoch_participation = replace(&mut state.current_epoch_participation, none);
    }

    pub fn process_sync_committee_updates(&mut self) -> Outcome {
        if self.ends(self.s.epochs_per_sync_committee_period) {
            let next = self.next_sync_committee()?;
            self.state.current_sync_committee = self.state.next_sync_committee.clone();
            self.state.next_sync_committee = Memo::new(next);
        }
        Ok(())
    }

    /// The first epoch whose duties aren't known yet.
    pub(crate) fn epoch_to_fix(&self) -> u64 {
        self.current_epoch()
            .saturating_add(self.s.min_seed_lookahead)
            .saturating_add(1)
    }

    /// Adds the proposers of one more epoch (EIP-7917).
    pub fn process_proposer_lookahead(&mut self) -> Outcome {
        let epoch = self.epoch_to_fix();
        let slots = self.s.slots_per_epoch as usize;
        let mut lookahead = rest(self.state.proposer_lookahead.to_vec(), slots);
        let proposers = match self.take_proposers() {
            Some(proposers) => proposers,
            None => self.find_proposers(epoch)?,
        };
        lookahead.extend(proposers);
        self.state.proposer_lookahead = Seq::new(lookahead);
        Ok(())
    }

    /// Adds the payload timeliness committees of one more epoch.
    pub fn process_ptc_window(&mut self) -> Outcome {
        let epoch = self.epoch_to_fix();
        let slots = self.s.slots_per_epoch as usize;
        let mut window = rest(self.state.ptc_window.to_vec(), slots);
        window.extend(self.find_new_ptcs(epoch)?);
        self.state.ptc_window.replace(window);
        Ok(())
    }

    /// How much balance has to attest to a block before its builder has to pay anyway.
    pub(crate) fn builder_quorum(&mut self) -> Outcome<u64> {
        let (part, whole) = BUILDER_PAYMENT_THRESHOLD;
        let per_slot = divide(self.active().balance, self.s.slots_per_epoch);
        scale(per_slot, part, whole)
    }

    /// Builders of the previous epoch have to pay if enough attesters saw
    /// their blocks, even if their payloads didn't come.
    pub fn process_builder_pending_payments(&mut self) -> Outcome {
        let slots = self.s.slots_per_epoch as usize;
        let quorum = self.builder_quorum()?;
        let old = self.state.builder_pending_payments.to_vec();
        let mut payments = Vec::with_capacity(old.len());
        let mut i = 0;
        while i < slots {
            let payment = at(&old, i)?;
            if payment.weight >= quorum {
                self.state
                    .builder_pending_withdrawals
                    .push(payment.withdrawal);
            }
            payments.push(*at(&old, slots.saturating_add(i))?);
            i += 1;
        }
        for _ in 0..slots {
            payments.push(BuilderPendingPayment::zero(&self.s));
        }
        self.state.builder_pending_payments.replace(payments);
        Ok(())
    }
}
