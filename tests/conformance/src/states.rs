// What blocks, operations, epochs and forks do to states.

use crate::cases::{Case, fixed, member, number};
use transition::{Deltas, Invalid, Shared, Step};
use types::*;

/// How a step of the transition ends.
type Done = Result<(), Failure>;

/// An invalid step is what some cases expect. Anything else is an error.
enum Failure {
    Invalid(Invalid),
    Error(String),
}

impl From<Invalid> for Failure {
    fn from(invalid: Invalid) -> Failure {
        Failure::Invalid(invalid)
    }
}

impl From<String> for Failure {
    fn from(error: String) -> Failure {
        Failure::Error(error)
    }
}

/// The network of a case, whose first forks started with it unless the case
/// says otherwise.
pub fn spec(case: &Case) -> Result<Spec, String> {
    let mut s = case.spec()?;
    if !case.has("config.yaml") {
        for fork in FORKS {
            if s.has(fork) {
                s.epochs[fork.index()] = 0;
            }
        }
    }
    if case.has("meta.yaml") {
        let meta = case.yaml("meta.yaml")?;
        if let Some(setting) = meta.get("bls_setting") {
            s.checks_signatures = number(setting)? != 2;
        }
    }
    if let Some(noise) = &case.noise {
        // Most changes are to what is signed, and shouldn't end there.
        s.checks_signatures = noise.seed % 8 == 7;
    }
    Ok(s)
}

pub fn same_state(s: &Spec, state: &BeaconState, expected: &BeaconState) -> Result<(), String> {
    let (ours, theirs) = (encode(s, state), encode(s, expected));
    if ours == theirs {
        return Ok(());
    }
    let ours = state.leaves(s).into_roots();
    let theirs = expected.leaves(s).into_roots();
    let mut places = Vec::new();
    for i in 0..theirs.len() {
        if ours[i] != theirs[i] {
            places.push(i.to_string());
        }
    }
    Err(format!("the state's fields {} differ", places.join(", ")))
}

/// Applies something to the state in `pre`, and compares the result to `post`.
/// There is no such file if it has to fail.
fn check(
    case: &Case,
    s: &Spec,
    pre: &str,
    post: &str,
    apply: impl Fn(&mut Step) -> Done,
) -> Result<(), String> {
    let mut state = case.state(s, pre)?;
    let mut shared = Shared::new();
    let mut step = Step::new(s, &mut state, &mut shared);
    let mut done = apply(&mut step);
    if done.is_ok() {
        done = step.settle().map_err(Failure::Invalid);
    }
    let expects_success = case.has(&format!("{post}.ssz_snappy"));
    match done {
        Ok(()) if !expects_success => Err("accepted, but it's invalid".to_string()),
        Err(Failure::Invalid(_)) if !expects_success => Ok(()),
        Err(Failure::Invalid(invalid)) => Err(format!("refused: {}", invalid.0)),
        Err(Failure::Error(error)) => Err(error),
        Ok(()) => {
            // The fork may have changed.
            let s = step.s.clone();
            let root = step.state_root();
            let expected: BeaconState = case.value(&s, post)?;
            same_state(&s, &state, &expected)?;
            if root != expected.root(&s) {
                return Err("the remembered state root is wrong".to_string());
            }
            Ok(())
        }
    }
}

fn blocks(case: &Case, forked: impl Fn(u64) -> Fork) -> Result<Vec<SignedBeaconBlock>, String> {
    let s = case.spec()?;
    let count = number(member(&case.yaml("meta.yaml")?, "blocks_count")?)?;
    let mut blocks = Vec::new();
    for i in 0..count {
        blocks.push(case.value(&s.at(forked(i)), &format!("blocks_{i}"))?);
    }
    Ok(blocks)
}

/// `sanity/blocks`, `finality`, `random` and `transition`.
fn apply_blocks(case: &Case, s: &Spec, blocks: &[SignedBeaconBlock]) -> Result<(), String> {
    check(case, s, "pre", "post", |step| {
        for block in blocks {
            if case.is_too_late(block.message.slot, step.state.slot) {
                return Err(Failure::Error("too late".to_string()));
            }
            // Sums over all validators are kept from block to block.
            step.learn_totals()?;
            step.apply(block)?;
            if !step.has_right_totals()? {
                return Err(Failure::Error(
                    "the sums that are kept are wrong".to_string(),
                ));
            }
        }
        Ok(())
    })
}

pub fn run_blocks(case: &Case) -> Result<(), String> {
    apply_blocks(case, &spec(case)?, &blocks(case, |_| case.fork)?)
}

pub fn run_sanity(case: &Case) -> Result<(), String> {
    if case.handler == "blocks" {
        return run_blocks(case);
    }
    let count = number(&case.yaml("slots.yaml")?)?;
    check(case, &spec(case)?, "pre", "post", |step| {
        let slot = step.state.slot.checked_add(count);
        let slot = slot.ok_or_else(|| "too many slots".to_string())?;
        Ok(step.process_slots(slot)?)
    })
}

/// Blocks on both sides of a fork.
pub fn run_transition(case: &Case) -> Result<(), String> {
    let meta = case.yaml("meta.yaml")?;
    let before = FORKS[case.fork.index() - 1];
    let last_before = match meta.get("fork_block") {
        Some(last) => Some(number(last)?),
        None => None,
    };
    let mut s = spec(case)?;
    s.epochs[case.fork.index()] = number(member(&meta, "fork_epoch")?)?;
    let is_before = |i: u64| match last_before {
        Some(last) => i <= last,
        None => false,
    };
    let blocks = blocks(case, |i| if is_before(i) { before } else { case.fork })?;
    apply_blocks(case, &s.at(before), &blocks)
}

pub fn run_fork(case: &Case) -> Result<(), String> {
    let mut s = spec(case)?;
    let before = FORKS[case.fork.index() - 1];
    let state: BeaconState = case.value(&s.at(before), "pre")?;
    if !case.has("config.yaml") {
        s.epochs[case.fork.index()] = state.slot / s.slots_per_epoch;
    }
    check(case, &s.at(before), "pre", "post", |step| {
        Ok(step.upgrade(case.fork)?)
    })
}

pub fn run_genesis(case: &Case) -> Result<(), String> {
    let s = spec(case)?;
    if case.handler == "validity" {
        let state: BeaconState = case.value(&s, "genesis")?;
        let expected = case.yaml("is_valid.yaml")?.is_true();
        return if transition::is_valid_genesis_state(&s, &state) == expected {
            Ok(())
        } else {
            Err(format!("expected {expected}"))
        };
    }
    let count = number(member(&case.yaml("meta.yaml")?, "deposits_count")?)?;
    let mut deposits = Vec::new();
    for i in 0..count {
        deposits.push(case.value(&s, &format!("deposits_{i}"))?);
    }
    let eth1 = case.yaml("eth1.yaml")?;
    let state = transition::genesis_state(
        &s,
        &mut Shared::new(),
        &fixed(member(&eth1, "eth1_block_hash")?)?,
        number(member(&eth1, "eth1_timestamp")?)?,
        &deposits,
    )
    .map_err(|invalid| invalid.0.to_string())?;
    same_state(&s, &state, &case.value(&s, "state")?)
}

pub fn run_shuffling(case: &Case) -> Result<(), String> {
    let s = spec(case)?;
    let file = case.yaml("mapping.yaml")?;
    let seed: Root = fixed(member(&file, "seed")?)?;
    let count = number(member(&file, "count")?)?;
    let mut mapping = Vec::new();
    for index in member(&file, "mapping")?.items() {
        mapping.push(number(index)?);
    }
    if mapping.len() as u64 != count {
        return Err("the mapping has another length".to_string());
    }
    if count == 0 {
        return Ok(());
    }
    let shuffle = transition::shuffle::Shuffle::new(seed, count, s.shuffle_round_count);
    for i in 0..count {
        if shuffle.at(i) != mapping[i as usize] {
            return Err(format!("{i} goes to {}", shuffle.at(i)));
        }
    }
    // The whole list at once comes to the same.
    let mut list: Vec<u32> = (0..count as u32).collect();
    shuffle.apply(&mut list);
    if list.len() != mapping.len() || !list.iter().zip(&mapping).all(|(a, b)| *a as u64 == *b) {
        return Err("the whole list is shuffled in another way".to_string());
    }
    Ok(())
}

/// The case's only other input.
fn operation<T: Ssz>(case: &Case, s: &Spec, name: &str) -> Result<T, String> {
    case.value(s, name)
}

pub fn run_operations(case: &Case) -> Result<(), String> {
    let s = &spec(case)?;
    let name = case.handler.as_str();
    let on = |apply: &dyn Fn(&mut Step) -> Done| check(case, s, "pre", "post", apply);
    match name {
        "attestation" => {
            let attestation: Attestation = operation(case, s, name)?;
            let mut parent_slot = 0;
            if case.has("meta.yaml")
                && let Some(slot) = case.yaml("meta.yaml")?.get("parent_slot")
            {
                parent_slot = number(slot)?;
            }
            on(&|step| Ok(step.process_attestation(&attestation, parent_slot)?))
        }
        "attester_slashing" => {
            let slashing = operation(case, s, name)?;
            on(&|step| Ok(step.process_attester_slashing(&slashing)?))
        }
        "block_header" => {
            let block = operation(case, s, "block")?;
            on(&|step| Ok(step.process_block_header(&block)?))
        }
        "bls_to_execution_change" => {
            let change = operation(case, s, "address_change")?;
            on(&|step| Ok(step.process_bls_to_execution_change(&change)?))
        }
        "builder_deposit_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_builder_deposit_request(&request)?))
        }
        "builder_exit_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_builder_exit_request(&request)?))
        }
        "builder_pq_registration_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_builder_pq_registration(&request)?))
        }
        "validator_pq_registration_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_validator_pq_registration(&request)?))
        }
        "consolidation_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_consolidation_request(&request)?))
        }
        "deposit" => {
            let deposit = operation(case, s, name)?;
            on(&|step| Ok(step.process_deposit(&deposit)?))
        }
        "deposit_request" => {
            let request = operation(case, s, name)?;
            on(&|step| {
                step.process_deposit_request(&request);
                Ok(())
            })
        }
        "execution_payload" => {
            let body: BeaconBlockBody = operation(case, s, "body")?;
            // The case says what the execution layer thinks of it.
            let file = case.yaml("execution.yaml")?;
            let is_valid = member(&file, "execution_valid")?.is_true();
            on(&|step| {
                step.process_execution_payload(&body)?;
                Ok(transition::ensure(is_valid, "the payload is invalid")?)
            })
        }
        "execution_payload_bid" => {
            let bid = operation(case, s, name)?;
            on(&|step| Ok(step.process_execution_payload_bid(&bid)?))
        }
        "parent_execution_payload" => {
            let block = operation(case, s, "block")?;
            on(&|step| Ok(step.process_parent_execution_payload(&block)?))
        }
        "payload_attestation" => {
            let attestation = operation(case, s, name)?;
            on(&|step| Ok(step.process_payload_attestation(&attestation)?))
        }
        "proposer_slashing" => {
            let slashing = operation(case, s, name)?;
            on(&|step| Ok(step.process_proposer_slashing(&slashing)?))
        }
        "randao" => {
            let body = operation(case, s, "body")?;
            on(&|step| Ok(step.process_randao(&body)?))
        }
        "sync_aggregate" => {
            let aggregate = operation(case, s, name)?;
            on(&|step| Ok(step.process_sync_aggregate(&aggregate)?))
        }
        "voluntary_exit" | "voluntary_exit_churn" => {
            let exit = operation(case, s, "voluntary_exit")?;
            on(&|step| Ok(step.process_voluntary_exit(&exit)?))
        }
        "voluntary_exit_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_voluntary_exit_request(&request)?))
        }
        "withdrawal_request" => {
            let request = operation(case, s, name)?;
            on(&|step| Ok(step.process_withdrawal_request(&request)?))
        }
        "withdrawals" if s.has(Fork::Gloas) => on(&|step| Ok(step.process_expected_withdrawals()?)),
        "withdrawals" => {
            let payload = operation(case, s, "execution_payload")?;
            on(&|step| Ok(step.process_withdrawals(&payload)?))
        }
        other => Err(format!("no operation {other}")),
    }
}

fn process_part(step: &mut Step, name: &str) -> Done {
    match name {
        "attesting_set_update" => step.process_attesting_set_update()?,
        "builder_pending_payments" => step.process_builder_pending_payments()?,
        "effective_balance_updates" => step.process_effective_balance_updates()?,
        "eth1_data_reset" => step.process_eth1_data_reset(),
        "historical_roots_update" | "historical_summaries_update" => {
            step.process_historical_update()
        }
        "inactivity_updates" => step.process_inactivity_updates()?,
        "justification_and_finalization" => step.process_justification_and_finalization()?,
        "participation_flag_updates" => step.process_participation_flag_updates(),
        "participation_record_updates" => step.process_participation_record_updates(),
        "pending_consolidations" => step.process_pending_consolidations()?,
        "pending_deposits" | "pending_deposits_churn" => step.process_pending_deposits()?,
        "proposer_lookahead" => step.process_proposer_lookahead()?,
        "ptc_window" => step.process_ptc_window()?,
        "randao_mixes_reset" => step.process_randao_mixes_reset()?,
        "registry_updates" => step.process_registry_updates()?,
        "rewards_and_penalties" => step.process_rewards_and_penalties()?,
        "slashings" => step.process_slashings()?,
        "slashings_reset" => step.process_slashings_reset()?,
        "sync_committee_updates" => step.process_sync_committee_updates()?,
        other => return Err(Failure::Error(format!("no part {other} of an epoch"))),
    }
    Ok(())
}

pub fn run_epoch(case: &Case) -> Result<(), String> {
    let s = &spec(case)?;
    check(case, s, "pre", "post", |step| {
        process_part(step, &case.handler)
    })?;
    // Most cases also have the states before and after the whole epoch.
    if case.has("pre_epoch.ssz_snappy") {
        check(case, s, "pre_epoch", "post_epoch", |step| {
            Ok(step.process_epoch()?)
        })?;
    }
    Ok(())
}

/// Two lists of 64-bit numbers.
fn deltas(case: &Case, name: &str) -> Result<Deltas, String> {
    let bytes = case.bytes(name)?;
    let wrong = || format!("{name} isn't well encoded");
    let offset = |at: usize| -> Option<usize> {
        let part = bytes.get(at..at + 4)?;
        Some(u32::from_le_bytes([part[0], part[1], part[2], part[3]]) as usize)
    };
    let middle = offset(4).ok_or_else(wrong)?;
    if offset(0) != Some(8) || middle < 8 || middle > bytes.len() {
        return Err(wrong());
    }
    let list = |part: &[u8]| -> Vec<u64> {
        let mut list = Vec::new();
        for chunk in part.as_chunks::<8>().0 {
            let mut number = [0; 8];
            number.copy_from_slice(chunk);
            list.push(u64::from_le_bytes(number));
        }
        list
    };
    Ok(Deltas {
        rewards: list(&bytes[8..middle]),
        penalties: list(&bytes[middle..]),
    })
}

pub fn run_rewards(case: &Case) -> Result<(), String> {
    let s = spec(case)?;
    let mut state = case.state(&s, "pre")?;
    let mut shared = Shared::new();
    let parts = Step::new(&s, &mut state, &mut shared)
        .reward_parts()
        .map_err(|invalid| invalid.0.to_string())?;
    let names: &[&str] = if s.has(Fork::Altair) {
        &["source", "target", "head", "inactivity_penalty"]
    } else {
        &[
            "source",
            "target",
            "head",
            "inclusion_delay",
            "inactivity_penalty",
        ]
    };
    if parts.len() != names.len() {
        return Err("another number of parts".to_string());
    }
    for i in 0..names.len() {
        if parts[i] != deltas(case, &format!("{}_deltas", names[i]))? {
            return Err(format!("the {} deltas differ", names[i]));
        }
    }
    Ok(())
}
