// What validators are and can do.

use crate::constants::{COMPOUNDING_WITHDRAWAL, ETH1_WITHDRAWAL};
use crate::math::remainder;
use types::{Address, AttestationData, FAR_FUTURE, Fork, PqPubkey, Pubkey, Root, Spec, Validator};

pub fn is_active(validator: &Validator, epoch: u64) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

pub(crate) fn is_slashable(validator: &Validator, epoch: u64) -> bool {
    !validator.slashed
        && validator.activation_epoch <= epoch
        && epoch < validator.withdrawable_epoch
}

/// Whether nobody may sign both: two votes for one epoch, or one that
/// surrounds the other.
pub fn is_slashable_data(first: &AttestationData, second: &AttestationData) -> bool {
    let is_double = first != second && first.target.epoch == second.target.epoch;
    let surrounds =
        first.source.epoch < second.source.epoch && second.target.epoch < first.target.epoch;
    is_double || surrounds
}

pub(crate) fn has_eth1_credentials(validator: &Validator) -> bool {
    validator.withdrawal_credentials[0] == ETH1_WITHDRAWAL
}

pub(crate) fn is_compounding(credentials: &Root) -> bool {
    credentials[0] == COMPOUNDING_WITHDRAWAL
}

/// Whether withdrawals go to the execution layer.
pub(crate) fn has_execution_credentials(s: &Spec, validator: &Validator) -> bool {
    if s.has(Fork::Izar) {
        return validator.execution_address != [0; 20];
    }
    has_eth1_credentials(validator)
        || s.has(Fork::Electra) && is_compounding(&validator.withdrawal_credentials)
}

/// The address in withdrawal credentials.
pub(crate) fn address_of(credentials: &Root) -> Address {
    let mut address = [0; 20];
    address.copy_from_slice(&credentials[12..]);
    address
}

/// Where a validator's withdrawals go.
pub(crate) fn withdrawal_address(s: &Spec, validator: &Validator) -> Address {
    if s.has(Fork::Izar) {
        validator.execution_address
    } else {
        address_of(&validator.withdrawal_credentials)
    }
}

/// Credentials with a first byte and an address.
pub(crate) fn credentials_for(kind: u8, address: &Address) -> Root {
    let mut credentials = [0; 32];
    credentials[0] = kind;
    credentials[12..].copy_from_slice(address);
    credentials
}

/// The most that counts of any validator's balance.
pub(crate) fn largest_balance(s: &Spec) -> u64 {
    if s.has(Fork::Izar) {
        s.max_effective_balance_izar
    } else if s.has(Fork::Electra) {
        s.max_effective_balance_electra
    } else {
        s.max_effective_balance
    }
}

/// The most of a validator's balance that counts. From Izar on, it chooses that itself.
pub(crate) fn max_effective_balance(s: &Spec, validator: &Validator) -> u64 {
    if s.has(Fork::Izar) {
        validator.max_effective_balance
    } else if s.has(Fork::Electra) && !is_compounding(&validator.withdrawal_credentials) {
        s.min_activation_balance
    } else {
        largest_balance(s)
    }
}

/// The part of a validator's balance that counts: whole increments, up to a limit.
pub(crate) fn effective_balance(s: &Spec, validator: &Validator, balance: u64) -> u64 {
    let whole = balance.saturating_sub(remainder(balance, s.effective_balance_increment));
    whole.min(max_effective_balance(s, validator))
}

/// A validator that has just deposited.
pub(crate) fn new_validator(
    s: &Spec,
    pubkey: &Pubkey,
    credentials: &Root,
    amount: u64,
) -> Validator {
    let mut validator = nobody();
    validator.pubkey = *pubkey;
    validator.withdrawal_credentials = *credentials;
    validator.effective_balance = effective_balance(s, &validator, amount);
    validator
}

/// The same from Izar on. The credentials say how much of its balance counts at most.
pub(crate) fn new_pq_validator(
    s: &Spec,
    key: &PqPubkey,
    vrf_root: &[u8; 40],
    credentials: &Root,
    amount: u64,
) -> Validator {
    let mut validator = nobody();
    validator.pq_pubkey = *key;
    validator.vrf_root = *vrf_root;
    validator.execution_address = address_of(credentials);
    let increments = u16::from_le_bytes([credentials[1], credentials[2]]) as u64;
    let wanted = increments.saturating_mul(s.effective_balance_increment);
    validator.max_effective_balance = if wanted < s.min_activation_balance {
        s.max_effective_balance_izar
    } else {
        wanted.min(s.max_effective_balance_izar)
    };
    validator.effective_balance = effective_balance(s, &validator, amount);
    validator
}

/// A validator without a key or balance, that isn't active.
fn nobody() -> Validator {
    Validator {
        pubkey: [0; 48],
        withdrawal_credentials: [0; 32],
        version: 0,
        pq_pubkey: [0; 40],
        vrf_root: [0; 40],
        execution_address: [0; 20],
        max_effective_balance: 0,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE,
        activation_epoch: FAR_FUTURE,
        exit_epoch: FAR_FUTURE,
        withdrawable_epoch: FAR_FUTURE,
    }
}
