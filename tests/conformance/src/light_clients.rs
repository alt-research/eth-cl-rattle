// Light clients, the proofs that they need, and what full nodes collect for
// them.

use crate::cases::{Case, fixed, member, number};
use crate::states;
use json::Json;
use light::{
    CURRENT_COMMITTEE, Client, Collector, NEXT_COMMITTEE, bootstrap_to, branch_of_field,
    branch_of_finalized_root, execution_root, finalized_index, index_of_field, is_better,
    update_to,
};
use ssz::merkle::number_chunk;
use ssz::proof::{branch_of, root_from_branch};
use std::collections::HashMap;
use transition::signing::fork_of_digest;
use transition::{Shared, Step};
use types::light::{LightClientBootstrap, LightClientHeader, LightClientUpdate};
use types::{
    BeaconBlock, BeaconBlockBody, BeaconState, FORKS, Fork, Root, SignedBeaconBlock, Spec, Ssz,
};

fn text(value: &Json) -> Result<&str, String> {
    value.text().ok_or_else(|| "expected a name".to_string())
}

/// A leaf of an object, with a proof.
pub fn run_proof(case: &Case) -> Result<(), String> {
    let s = states::spec(case)?;
    let proof = case.yaml("proof.yaml")?;
    let leaf: Root = fixed(member(&proof, "leaf")?)?;
    let index = number(member(&proof, "leaf_index")?)? as u128;
    let mut branch: Vec<Root> = Vec::new();
    for node in member(&proof, "branch")?.items() {
        branch.push(fixed(node)?);
    }
    let (root, our_index, our_leaf, ours) = match case.suite.as_str() {
        "BeaconState" => {
            let state: BeaconState = case.value(&s, "object")?;
            let (our_index, our_leaf, ours) = if case.name.starts_with("finality_root") {
                (
                    finalized_index(&s, state.slot),
                    state.finalized_checkpoint.root,
                    branch_of_finalized_root(&s, &state),
                )
            } else {
                let is_next = case.name.starts_with("next_sync_committee");
                let place = if is_next {
                    NEXT_COMMITTEE
                } else {
                    CURRENT_COMMITTEE
                };
                let committee = if is_next {
                    &state.next_sync_committee
                } else {
                    &state.current_sync_committee
                };
                (
                    index_of_field(&s, state.slot, place),
                    committee.root(&s),
                    branch_of_field(&s, &state, place),
                )
            };
            (state.root(&s), our_index, our_leaf, ours)
        }
        "BeaconBlockBody" => {
            let body: BeaconBlockBody = case.value(&s, "object")?;
            let root = body.root(&s);
            let (our_leaf, ours) = body_proof(&s, case, body)?;
            // Where a block's parts are is only given by the branches.
            (root, index, our_leaf, ours)
        }
        other => return Err(format!("no object {other}")),
    };
    if root_from_branch(&leaf, &branch, index) != Some(root) {
        return Err("the proof is refused".to_string());
    }
    if our_index != index || our_leaf != leaf || ours != branch {
        return Err("our proof differs".to_string());
    }
    // Anything else must not be proved.
    let mut other = leaf;
    other[0] ^= 1;
    if root_from_branch(&other, &branch, index) == Some(root) {
        return Err("a changed leaf is proved too".to_string());
    }
    Ok(())
}

fn body_proof(s: &Spec, case: &Case, body: BeaconBlockBody) -> Result<(Root, Vec<Root>), String> {
    let name = case.name.as_str();
    if name.starts_with("execution") {
        let mut block = BeaconBlock::zero(s);
        block.body = body;
        // The rules of the header follow its slot.
        block.slot = s.epochs[s.fork.index()].saturating_mul(s.slots_per_epoch);
        let header = light::header_of(s, &block);
        return Ok((execution_root(s, &header), header.execution_branch.to_vec()));
    }
    let branch = body.leaves(s).branch(11);
    let commitments = &body.blob_kzg_commitments;
    if name.starts_with("blob_kzg_commitments") {
        return Ok((commitments.root(s), branch));
    }
    // The first commitment, up to the root of the list.
    let mut roots = Vec::new();
    for commitment in commitments.iter() {
        roots.push(commitment.root(s));
    }
    let depth = ssz::merkle::depth_for(s.max_blob_commitments_per_block);
    let mut whole = branch_of(&roots, depth, 0);
    whole.push(number_chunk(roots.len() as u64));
    whole.extend(branch);
    Ok((*roots.first().ok_or("no commitments")?, whole))
}

/// Updates, the best one first.
pub fn run_ranking(case: &Case) -> Result<(), String> {
    let s = states::spec(case)?;
    let count = number(member(&case.yaml("meta.yaml")?, "updates_count")?)?;
    let mut updates: Vec<LightClientUpdate> = Vec::new();
    for i in 0..count {
        updates.push(case.value(&s, &format!("updates_{i}"))?);
    }
    for (i, better) in updates.iter().enumerate() {
        for (k, worse) in updates.iter().enumerate().skip(i + 1) {
            if !is_better(&s, better, worse) || is_better(&s, worse, better) {
                return Err(format!("updates {i} and {k} are in the wrong order"));
            }
        }
    }
    Ok(())
}

/// The rules that a digest or a version names.
fn named(s: &Spec, digest: &Json, root: Root) -> Result<Spec, String> {
    let digest = fixed(digest)?;
    let fork = fork_of_digest(s, digest, root).ok_or("no such fork digest")?;
    Ok(s.at(fork))
}

fn of_version(s: &Spec, version: &Json) -> Result<Fork, String> {
    let version: [u8; 4] = fixed(version)?;
    FORKS
        .iter()
        .copied()
        .find(|fork| s.versions[fork.index()] == version)
        .ok_or_else(|| "no such fork version".to_string())
}

pub fn run_sync(case: &Case) -> Result<(), String> {
    let s = states::spec(case)?;
    let meta = case.yaml("meta.yaml")?;
    let root = fixed(member(&meta, "genesis_validators_root")?)?;
    let trusted = fixed(member(&meta, "trusted_block_root")?)?;
    let old = named(&s, member(&meta, "bootstrap_fork_digest")?, root)?;
    let to = s.at(of_version(&s, member(&meta, "store_fork_version")?)?);
    let bootstrap: LightClientBootstrap = case.value(&old, "bootstrap")?;
    let bootstrap = bootstrap_to(&old, &to, &bootstrap);
    let mut client = Client::new(&to, root, &trusted, bootstrap).map_err(|e| e.0.to_string())?;
    for (i, step) in case.yaml("steps.yaml")?.items().iter().enumerate() {
        let fault = |error: String| format!("step {i}: {error}");
        let (name, step) = step.members().first().ok_or("an empty step")?;
        match name.as_str() {
            "process_update" => {
                let old = named(&s, member(step, "update_fork_digest")?, root)?;
                let update: LightClientUpdate = case.value(&old, text(member(step, "update")?)?)?;
                let update = update_to(&old, client.spec(), &update);
                client
                    .on_update(&update, number(member(step, "current_slot")?)?)
                    .map_err(|e| fault(e.0.to_string()))?;
            }
            "force_update" => client
                .on_timeout(number(member(step, "current_slot")?)?)
                .map_err(|e| fault(e.0.to_string()))?,
            "upgrade_store" => {
                client.upgrade(of_version(&s, member(step, "store_fork_version")?)?);
            }
            other => return Err(format!("no step {other}")),
        }
        let checks = member(step, "checks")?;
        check_header(
            &client,
            &client.finalized_header,
            checks,
            "finalized_header",
        )
        .map_err(fault)?;
        check_header(
            &client,
            &client.optimistic_header,
            checks,
            "optimistic_header",
        )
        .map_err(fault)?;
    }
    Ok(())
}

fn check_header(
    client: &Client,
    header: &LightClientHeader,
    checks: &Json,
    name: &str,
) -> Result<(), String> {
    let s = client.spec();
    let wanted = member(checks, name)?;
    let is_same = header.beacon.slot == number(member(wanted, "slot")?)?
        && header.beacon.root(s) == fixed(member(wanted, "beacon_root")?)?
        && match wanted.get("execution_root") {
            Some(root) => execution_root(s, header) == fixed(root)?,
            None => true,
        };
    if is_same {
        Ok(())
    } else {
        Err(format!("another {name} at slot {}", header.beacon.slot))
    }
}

/// Whether collected data is what a file has.
fn same_data<T: Ssz>(
    s: &Spec,
    case: &Case,
    root: Root,
    ours: Option<&(Fork, T)>,
    wanted: Option<&Json>,
    name: &str,
) -> Result<(), String> {
    match (ours, wanted) {
        (None, None) => Ok(()),
        (Some((fork, ours)), Some(wanted)) => {
            let rules = named(s, member(wanted, "fork_digest")?, root)?;
            let bytes = case.bytes(text(member(wanted, "data")?)?)?;
            let mut written = Vec::new();
            ours.write(&s.at(*fork), &mut written);
            if *fork != rules.fork {
                Err(format!("the {name} follows the rules of another fork"))
            } else if written != bytes {
                Err(format!("another {name}"))
            } else {
                Ok(())
            }
        }
        (Some(_), None) => Err(format!("a {name} too many")),
        (None, Some(_)) => Err(format!("no {name}")),
    }
}

pub fn run_collection(case: &Case) -> Result<(), String> {
    let s = states::spec(case)?;
    let state = case.state(&s, "initial_state")?;
    let root = state.genesis_validators_root;
    let mut block = BeaconBlock::zero(&s);
    block.state_root = state.root(&s);
    if s.has(Fork::Gloas) {
        let bid = &mut block.body.signed_execution_payload_bid;
        bid.message = state.latest_execution_payload_bid.clone();
    }
    if block.body.root(&s) != state.latest_block_header.body_root {
        return Err("the first block isn't the one of the state".to_string());
    }
    let mut collector = Collector::new(&s, &block, &state).map_err(|e| e.0.to_string())?;
    let mut states = HashMap::from([(block.root(&s), (s.fork, state))]);
    let mut shared = Shared::new();
    for (i, step) in case.yaml("steps.yaml")?.items().iter().enumerate() {
        let fault = |error: &str| format!("step {i}: {error}");
        if let Some(new) = step.get("new_block") {
            let rules = named(&s, member(new, "fork_digest")?, root)?;
            let signed: SignedBeaconBlock = case.value(&rules, text(member(new, "data")?)?)?;
            let block = &signed.message;
            let (fork, state) = states.get(&block.parent_root).ok_or("no parent")?;
            if case.is_too_late(block.slot, state.slot) {
                return Err("too late".to_string());
            }
            let mut state = state.clone();
            let mut step = Step::new(&s.at(*fork), &mut state, &mut shared);
            step.apply(&signed).map_err(|e| fault(e.0))?;
            collector.on_block(block, &state);
            states.insert(block.root(&rules), (rules.fork, state));
        }
        if let Some(new) = step.get("new_head") {
            let head = fixed(member(new, "head_block_root")?)?;
            collector.on_head(&head).map_err(|e| fault(e.0))?;
            check_collection(&s, case, root, &collector, member(new, "checks")?)
                .map_err(|e| fault(&e))?;
        }
    }
    Ok(())
}

fn check_collection(
    s: &Spec,
    case: &Case,
    root: Root,
    collector: &Collector,
    checks: &Json,
) -> Result<(), String> {
    let finalized = member(checks, "latest_finalized_checkpoint")?;
    if collector.finalized_epoch != number(member(finalized, "epoch")?)?
        || collector.finalized_root != fixed(member(finalized, "root")?)?
    {
        return Err("something else is final".to_string());
    }
    let wanted = member(checks, "bootstraps")?.items();
    if wanted.len() != collector.bootstraps.len() {
        return Err("another number of bootstraps".to_string());
    }
    for entry in wanted {
        let block: Root = fixed(member(entry, "block_root")?)?;
        let ours = collector
            .bootstraps
            .iter()
            .find(|(root, _)| *root == block)
            .map(|(_, data)| data);
        same_data(s, case, root, ours, entry.get("bootstrap"), "bootstrap")?;
    }
    for entry in member(checks, "best_updates")?.items() {
        let period = number(member(entry, "period")?)?;
        let ours = collector
            .best_updates
            .iter()
            .find(|(number, _)| *number == period)
            .map(|(_, data)| data);
        same_data(s, case, root, ours, entry.get("update"), "best update")?;
    }
    same_data(
        s,
        case,
        root,
        collector.finality_update().as_ref(),
        checks.get("latest_finality_update"),
        "finality update",
    )?;
    same_data(
        s,
        case,
        root,
        collector.optimistic_update().as_ref(),
        checks.get("latest_optimistic_update"),
        "optimistic update",
    )
}
