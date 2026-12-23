// What a block can include once for each validator: exits, proofs that someone
// broke the rules, and withdrawal addresses.

use crate::contents::Contents;
use table::{Set, Table};
use transition::constants::BLS_WITHDRAWAL;
use transition::{Outcome, Step};
use types::{
    AttesterSlashing, FAR_FUTURE, Fork, ProposerSlashing, SignedBlsToExecutionChange,
    SignedVoluntaryExit, Validator,
};

/// How many of each kind are kept. When there are more, new ones aren't taken
/// until the old ones are in the chain.
const MOST_EXITS: usize = 16_384;
const MOST_CHANGES: usize = 16_384;
const MOST_PROPOSER_SLASHINGS: usize = 1024;
/// Each of these can name all validators of a slot.
const MOST_ATTESTER_SLASHINGS: usize = 64;

pub struct Operations {
    /// By the validator, as the next two.
    exits: Table<u64, SignedVoluntaryExit>,
    changes: Table<u64, SignedBlsToExecutionChange>,
    proposer_slashings: Table<u64, ProposerSlashing>,
    attester_slashings: Vec<AttesterSlashing>,
}

impl Default for Operations {
    fn default() -> Operations {
        Operations::new()
    }
}

/// Whether a validator can be slashed now or later on.
fn can_be_slashed(validator: &Validator, epoch: u64) -> bool {
    !validator.slashed && epoch < validator.withdrawable_epoch
}

/// The validators who signed both attestations. Their lists are in order.
fn both(slashing: &AttesterSlashing) -> Vec<u64> {
    let mut others: Set<u64> = Table::new();
    for index in slashing.attestation_2.attesting_indices.iter() {
        others.insert(*index, ());
    }
    let mut both = Vec::new();
    for index in slashing.attestation_1.attesting_indices.iter() {
        if others.contains(index) {
            both.push(*index);
        }
    }
    both
}

impl Operations {
    pub fn new() -> Operations {
        Operations {
            exits: Table::new(),
            changes: Table::new(),
            proposer_slashings: Table::new(),
            attester_slashings: Vec::new(),
        }
    }

    pub fn exits(&self) -> &[(u64, SignedVoluntaryExit)] {
        self.exits.entries()
    }

    pub fn credentials_changes(&self) -> &[(u64, SignedBlsToExecutionChange)] {
        self.changes.entries()
    }

    pub fn proposer_slashings(&self) -> &[(u64, ProposerSlashing)] {
        self.proposer_slashings.entries()
    }

    pub fn attester_slashings(&self) -> &[AttesterSlashing] {
        &self.attester_slashings
    }

    /// Adds an exit. Says whether it was taken, like the next three.
    pub fn add_exit(&mut self, signed: &SignedVoluntaryExit) -> bool {
        let index = signed.message.validator_index;
        if self.exits.contains(&index) || self.exits.len() >= MOST_EXITS {
            return false;
        }
        self.exits.insert(index, signed.clone());
        true
    }

    pub fn add_credentials_change(&mut self, signed: &SignedBlsToExecutionChange) -> bool {
        let index = signed.message.validator_index;
        if self.changes.contains(&index) || self.changes.len() >= MOST_CHANGES {
            return false;
        }
        self.changes.insert(index, signed.clone());
        true
    }

    pub fn add_proposer_slashing(&mut self, slashing: &ProposerSlashing) -> bool {
        let index = slashing.signed_header_1.message.proposer_index;
        if self.proposer_slashings.contains(&index)
            || self.proposer_slashings.len() >= MOST_PROPOSER_SLASHINGS
        {
            return false;
        }
        self.proposer_slashings.insert(index, slashing.clone());
        true
    }

    pub fn add_attester_slashing(&mut self, slashing: &AttesterSlashing) -> bool {
        if self.attester_slashings.len() >= MOST_ATTESTER_SLASHINGS {
            return false;
        }
        for known in &self.attester_slashings {
            if *known == *slashing {
                return false;
            }
        }
        self.attester_slashings.push(slashing.clone());
        true
    }

    /// Puts those that a block for the state's slot can have into its contents.
    /// `step` doesn't check signatures, since `gossip` has done that.
    pub(crate) fn choose(&self, step: &mut Step, contents: &mut Contents) -> Outcome {
        let mut slashed: Set<u64> = Table::new();
        for (index, slashing) in self.proposer_slashings.entries() {
            if contents.proposer_slashings.len() as u64 >= step.s.max_proposer_slashings {
                break;
            }
            if step.check_proposer_slashing(slashing).is_ok() {
                contents.proposer_slashings.push(slashing.clone());
                slashed.insert(*index, ());
            }
        }
        self.choose_attester_slashings(step, contents, &mut slashed);
        for (index, signed) in self.exits.entries() {
            if contents.voluntary_exits.len() as u64 >= step.s.max_voluntary_exits {
                break;
            }
            // Whoever is slashed leaves by that, and can't leave twice.
            if !slashed.contains(index) && step.check_voluntary_exit(signed).is_ok() {
                contents.voluntary_exits.push(signed.clone());
            }
        }
        if step.s.has(Fork::Capella) {
            for (_, signed) in self.changes.entries() {
                let count = contents.bls_to_execution_changes.len() as u64;
                if count >= step.s.max_bls_to_execution_changes {
                    break;
                }
                if step.check_credentials_change(signed).is_ok() {
                    contents.bls_to_execution_changes.push(signed.clone());
                }
            }
        }
        Ok(())
    }

    /// Those that slash the most balance, which is what the proposer is rewarded
    /// for. Nobody is slashed twice. A block from Gloas on may have none, even if some
    /// came before.
    fn choose_attester_slashings(
        &self,
        step: &mut Step,
        contents: &mut Contents,
        slashed: &mut Set<u64>,
    ) {
        if !step.s.fork.slashes_attesters() {
            return;
        }
        let most = if step.s.has(Fork::Electra) {
            step.s.max_attester_slashings_electra
        } else {
            step.s.max_attester_slashings
        };
        let mut valid = Vec::new();
        for slashing in &self.attester_slashings {
            if let Ok(places) = step.check_attester_slashing(slashing) {
                valid.push((slashing, places));
            }
        }
        for _ in 0..most {
            let mut best: u64 = 0;
            let mut found = None;
            for (slashing, places) in &valid {
                let mut balance: u64 = 0;
                for place in places {
                    if !slashed.contains(&(*place as u64)) {
                        if let Some(validator) = step.state.validators.get(*place) {
                            balance = balance.saturating_add(validator.effective_balance);
                        }
                    }
                }
                if balance > best {
                    best = balance;
                    found = Some((*slashing, places));
                }
            }
            let Some((slashing, places)) = found else {
                break;
            };
            contents.attester_slashings.push(slashing.clone());
            for place in places {
                slashed.insert(*place as u64, ());
            }
        }
    }

    /// Forgets what the finalized state has done already, so that no block will
    /// ever need it again.
    pub fn prune(&mut self, finalized: &Step) {
        let epoch = finalized.current_epoch();
        let validators = &finalized.state.validators;
        self.exits.retain(|index, _| {
            // A validator that isn't there yet has nothing done.
            match validators.get(*index as usize) {
                Some(validator) => validator.exit_epoch == FAR_FUTURE,
                None => true,
            }
        });
        self.changes
            .retain(|index, _| match validators.get(*index as usize) {
                Some(validator) => validator.withdrawal_credentials[0] == BLS_WITHDRAWAL,
                None => true,
            });
        self.proposer_slashings
            .retain(|index, _| match validators.get(*index as usize) {
                Some(validator) => can_be_slashed(validator, epoch),
                None => true,
            });
        let mut kept = Vec::new();
        for slashing in &self.attester_slashings {
            let mut is_useful = false;
            for index in both(slashing) {
                is_useful = is_useful
                    || match validators.get(index as usize) {
                        Some(validator) => can_be_slashed(validator, epoch),
                        None => true,
                    };
            }
            if is_useful {
                kept.push(slashing.clone());
            }
        }
        self.attester_slashings = kept;
    }
}
