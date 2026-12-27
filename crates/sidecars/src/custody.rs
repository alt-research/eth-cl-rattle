// How many custody groups a node keeps for the validators that work through it (Fulu,
// `validator.md`, "Validator custody"). The more balance they have, the more columns the
// node keeps, so that a network with few nodes still has all columns many times.

use table::Table;
use types::Spec;

/// How many validators are noted at most. More would need more than all groups anyway.
const MOST_VALIDATORS: usize = 1 << 16;

/// How many groups validators with these effective balances, in Gwei, need:
/// `get_validators_custody_requirement` of the specs. Only for a node that has validators.
pub fn validators_custody_requirement(s: &Spec, balances: &[u64]) -> u64 {
    let mut total = 0u64;
    for balance in balances {
        total = total.saturating_add(*balance);
    }
    let count = total
        .checked_div(s.balance_per_additional_custody_group)
        .unwrap_or(0);
    count
        .max(s.validator_custody_requirement)
        .min(s.number_of_custody_groups)
}

/// The validators that work through a node, and how many groups it keeps for them. That
/// number only grows: the columns of the groups that it has, others may already ask for.
pub struct Custody {
    /// Each validator, with the epoch from which on it doesn't count any more. A request can
    /// name tens of thousands, so each is found at once.
    validators: Table<u64, u64>,
    groups: u64,
}

impl Custody {
    /// `groups` are those that the node keeps already.
    pub fn new(groups: u64) -> Custody {
        Custody {
            validators: Table::new(),
            groups,
        }
    }

    pub fn groups(&self) -> u64 {
        self.groups
    }

    /// A validator has said that it works through this node, until an epoch.
    pub fn attach(&mut self, validator: u64, until: u64) {
        if let Some(known) = self.validators.get_mut(&validator) {
            *known = until.max(*known);
        } else if self.validators.len() < MOST_VALIDATORS {
            self.validators.insert(validator, until);
        }
    }

    /// The validators that count in an epoch. The others are forgotten.
    pub fn validators(&mut self, epoch: u64) -> Vec<u64> {
        self.validators.retain(|_, until| *until > epoch);
        let mut indices = Vec::new();
        for (validator, _) in self.validators.entries() {
            indices.push(*validator);
        }
        indices
    }

    /// Takes the effective balances of the validators that count now. Gives the new number
    /// of groups if it has grown.
    pub fn update(&mut self, s: &Spec, balances: &[u64]) -> Option<u64> {
        if balances.is_empty() {
            return None;
        }
        let needed = validators_custody_requirement(s, balances);
        if needed <= self.groups {
            return None;
        }
        self.groups = needed;
        Some(needed)
    }
}
