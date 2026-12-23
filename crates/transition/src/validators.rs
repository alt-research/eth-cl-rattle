// What validators are and can do.

use crate::constants::{COMPOUNDING_WITHDRAWAL, ETH1_WITHDRAWAL};
use crate::math::remainder;
use types::{Address, AttestationData, FAR_FUTURE, Fork, Pubkey, Root, Spec, Validator};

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
    has_eth1_credentials(validator)
        || s.has(Fork::Electra) && is_compounding(&validator.withdrawal_credentials)
}

/// The address in withdrawal credentials.
pub(crate) fn address_of(credentials: &Root) -> Address {
    let mut address = [0; 20];
    address.copy_from_slice(&credentials[12..]);
    address
}

/// Credentials with a first byte and an address.
pub(crate) fn credentials_for(kind: u8, address: &Address) -> Root {
    let mut credentials = [0; 32];
    credentials[0] = kind;
    credentials[12..].copy_from_slice(address);
    credentials
}

/// The most of a validator's balance that counts.
pub(crate) fn max_effective_balance(s: &Spec, credentials: &Root) -> u64 {
    if !s.has(Fork::Electra) {
        s.max_effective_balance
    } else if is_compounding(credentials) {
        s.max_effective_balance_electra
    } else {
        s.min_activation_balance
    }
}

/// The part of a balance that counts: whole increments, up to a limit.
pub(crate) fn effective_balance(s: &Spec, credentials: &Root, balance: u64) -> u64 {
    let whole = balance.saturating_sub(remainder(balance, s.effective_balance_increment));
    whole.min(max_effective_balance(s, credentials))
}

/// A validator that has just deposited.
pub(crate) fn new_validator(
    s: &Spec,
    pubkey: &Pubkey,
    credentials: &Root,
    amount: u64,
) -> Validator {
    Validator {
        pubkey: *pubkey,
        withdrawal_credentials: *credentials,
        version: 0,
        pq_pubkey: [0; 40],
        vrf_root: [0; 40],
        execution_address: [0; 20],
        max_effective_balance: 0,
        effective_balance: effective_balance(s, credentials, amount),
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE,
        activation_epoch: FAR_FUTURE,
        exit_epoch: FAR_FUTURE,
        withdrawable_epoch: FAR_FUTURE,
    }
}
