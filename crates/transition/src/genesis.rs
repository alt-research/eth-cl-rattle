// The first state, which the deposit contract's logs define.

use crate::constants::{DEPOSIT_TREE_DEPTH, GENESIS_EPOCH};
use crate::edit::Edit;
use crate::math::{Outcome, add};
use crate::shared::Shared;
use crate::step::Step;
use crate::validators::{effective_balance, is_active};
use ssz::merkle::mix_in_length;
use ssz::tree::{Form, Tree};
use types::{BeaconBlockBody, BeaconState, Deposit, ForkRecord, Root, Spec, Ssz};

/// The state that deposits up to an execution block give. `s` has the rules of
/// phase 0.
pub fn genesis_state(
    s: &Spec,
    shared: &mut Shared,
    eth1_block_hash: &Root,
    eth1_timestamp: u64,
    deposits: &[Deposit],
) -> Outcome<BeaconState> {
    let mut state = BeaconState::zero(s);
    state.genesis_time = add(eth1_timestamp, s.genesis_delay)?;
    let version = s.version_of(s.fork);
    state.fork = ForkRecord {
        previous_version: version,
        current_version: version,
        epoch: GENESIS_EPOCH,
    };
    state.eth1_data.deposit_count = deposits.len() as u64;
    state.eth1_data.block_hash = *eth1_block_hash;
    state.latest_block_header.body_root = BeaconBlockBody::zero(s).root(s);
    let mixes = state.randao_mixes.len();
    state.randao_mixes.replace(vec![*eth1_block_hash; mixes]);

    // Each deposit's proof is for the tree that ends with it.
    let mut tree = Tree::new(Form::Binary(DEPOSIT_TREE_DEPTH));
    let mut step = Step::new(s, &mut state, shared);
    let mut leaves = Vec::with_capacity(deposits.len());
    let mut i = 0;
    while i < deposits.len() {
        leaves.push(deposits[i].data.root(s));
        let deposit = &deposits[i];
        i += 1;
        tree.update(i, &[i - 1], &leaves);
        step.state.eth1_data.deposit_root = mix_in_length(&tree.root(), i as u64);
        step.process_deposit(deposit)?;
    }

    let count = step.state.validators.len();
    i = 0;
    while i < count {
        let balance = *step.state.balances.at(i)?;
        let validator = step.state.validators.edit(i)?;
        let effective = effective_balance(s, &validator.withdrawal_credentials, balance);
        validator.effective_balance = effective;
        if effective == s.max_effective_balance {
            validator.activation_eligibility_epoch = GENESIS_EPOCH;
            validator.activation_epoch = GENESIS_EPOCH;
        }
        i += 1;
    }
    state.genesis_validators_root = state.validators.root(s);
    Ok(state)
}

/// Whether the chain can start with a state.
pub fn is_valid_genesis_state(s: &Spec, state: &BeaconState) -> bool {
    if state.genesis_time < s.min_genesis_time {
        return false;
    }
    let mut count: u64 = 0;
    for page in state.validators.pages() {
        for validator in page.iter() {
            if is_active(validator, GENESIS_EPOCH) {
                count = count.saturating_add(1);
            }
        }
    }
    count >= s.min_genesis_active_validator_count
}
