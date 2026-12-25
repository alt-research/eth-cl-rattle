// Messages of the gossip network, and whether to pass them on.

use crate::cases::{Case, fixed, member, number};
use crate::resources::Resources;
use crate::states;
use fork_choice::{Execution, Store, Verdict};
use gossip::{Gate, Refusal, Seen, Unsettled};
use json::Json;
use kzg::Setup;
use sidecars::are_columns_proved;
use types::network::{
    BlobSidecar, DataColumnSidecar, PartialDataColumnGroupId, PartialDataColumnHeader,
    PartialDataColumnSidecar, PayloadAttestationMessage, PowBlock, SignedAggregateAndProof,
    SignedContributionAndProof, SignedProposerPreferences, SingleAttestation, SyncCommitteeMessage,
};
use types::*;

/// An execution layer that is still syncing.
struct Syncing;

impl Execution for Syncing {
    fn new_payload(&mut self, _: &Spec, _: &NewPayloadRequest) -> Option<Verdict> {
        Some(Verdict::Unknown)
    }

    fn pow_block(&self, _: &Root) -> Option<PowBlock> {
        None
    }
}

fn text(value: &Json) -> Result<&str, String> {
    value.text().ok_or_else(|| "expected a name".to_string())
}

fn is_set(value: &Json, name: &str) -> bool {
    value.get(name).is_some_and(Json::is_true)
}

fn fine<T>(outcome: transition::Outcome<T>) -> Result<T, String> {
    outcome.map_err(|invalid| invalid.0.to_string())
}

/// Adds a block as the case describes it.
fn import(
    case: &Case,
    s: &Spec,
    store: &mut Store,
    seen: &mut Seen,
    entry: &Json,
) -> Result<(), String> {
    let signed: SignedBeaconBlock = case.value(s, text(member(entry, "block")?)?)?;
    let block = &signed.message;
    let root = block.root(s);
    let status = match entry.get("payload_status") {
        Some(status) => text(status)?,
        None => "",
    };
    if is_set(entry, "pending") || case.is_too_late(block.slot, store.current_slot()) {
        return Ok(());
    }
    if is_set(entry, "failed") {
        let has_checked_payload = status == "VALID" || status == "INVALIDATED";
        seen.on_failed_block(root, block.slot, has_checked_payload);
        return Ok(());
    }
    if store.find(&root).is_none() {
        // Blocks of one slot can come in any order.
        let start = store.genesis_time_ms + block.slot * s.slot_duration_ms;
        if start > store.time_ms {
            store.on_tick(start);
        }
        store.time_ms = start;
        if is_set(entry, "late") {
            store.time_ms += s.slot_duration_ms - 1;
        }
        fine(store.on_block(&signed, true, &mut Syncing))?;
    }
    if let Some(name) = entry.get("payload") {
        let envelope: SignedExecutionPayloadEnvelope = case.value(s, text(name)?)?;
        fine(store.on_execution_payload_envelope(&envelope, true, &mut Syncing))?;
    }
    let place = store.find(&root).ok_or("a block is missing")?;
    match status {
        "VALID" => store.on_verdict(place, Verdict::Valid),
        "INVALIDATED" => store.on_verdict(place, Verdict::Invalid(None)),
        _ => {}
    }
    Ok(())
}

pub fn run(case: &Case, resources: &mut Resources) -> Result<(), String> {
    let planned = states::spec(case)?;
    // The blocks have the form of the case's fork even if it's planned for a
    // later epoch.
    let mut s = planned.clone();
    for fork in FORKS {
        if s.has(fork) {
            s.epochs[fork.index()] = 0;
        }
    }
    let meta = case.yaml("meta.yaml")?;
    let state = case.state(&s, "state")?;
    let blocks = member(&meta, "blocks")?.items();
    let first = blocks.first().ok_or("there are no blocks")?;
    let anchor: SignedBeaconBlock = case.value(&s, text(member(first, "block")?)?)?;
    let mut store = fine(Store::new(&s, state, &anchor.message))?;
    let mut seen = Seen::new();
    for entry in blocks {
        case.go_on(import(case, &s, &mut store, &mut seen, entry))?;
    }
    if let Some(finalized) = meta.get("finalized_checkpoint") {
        let root = match finalized.get("root") {
            Some(root) => fixed(root)?,
            None => {
                let name = text(member(finalized, "block")?)?;
                let signed: SignedBeaconBlock = case.value(&s, name)?;
                signed.message.root(&s)
            }
        };
        let epoch = number(member(finalized, "epoch")?)?;
        store.finalized = Checkpoint { epoch, root };
        for place in 0..store.entries.len() {
            let changed = store.at_block(place, |step| {
                step.state.finalized_checkpoint = Checkpoint { epoch, root };
            });
            changed.map_err(|invalid| invalid.0.to_string())?;
        }
    }
    if let Some(headers) = meta.get("seen_partial_data_column_headers") {
        for entry in headers.items() {
            let header: PartialDataColumnHeader =
                case.value(&s, text(member(entry, "header")?)?)?;
            seen.on_partial_header(fixed(member(entry, "block_root")?)?, header);
        }
    }
    store.s.epochs = planned.epochs;
    for (i, message) in member(&meta, "messages")?.items().iter().enumerate() {
        let time_ms = match message.get("current_time_ms") {
            Some(time) => number(time)?,
            None => store.time_ms,
        };
        let mut gate = Gate::new(&mut store, &mut seen, time_ms);
        let answer = match validate(case, &s, &mut gate, message, resources) {
            Err(_) if case.noise.is_some() => continue,
            answer => answer?,
        };
        let (ours, reason) = match answer {
            Ok(()) => ("valid", ""),
            Err(Refusal::Ignore(reason) | Refusal::Known(reason)) => ("ignore", reason),
            Err(Refusal::Reject(reason)) => ("reject", reason),
        };
        let theirs = text(member(message, "expected")?)?;
        if ours != theirs {
            let why = match message.get("reason") {
                Some(why) => text(why)?,
                None => "",
            };
            case.go_on(Err(format!(
                "message {i}: {ours} ({reason}), not {theirs} ({why})"
            )))?;
        }
    }
    Ok(())
}

/// `beacon node` proves the columns of a block together.
fn check_columns_together(sidecar: DataColumnSidecar, setup: &Setup) -> Result<(), String> {
    let mut other = sidecar.clone();
    other.index ^= 1;
    let commitments = sidecar.kzg_commitments.to_vec();
    if are_columns_proved(setup, &[sidecar.clone(), sidecar.clone()], &commitments)
        && !are_columns_proved(setup, &[sidecar, other], &commitments)
    {
        Ok(())
    } else {
        Err("columns are proved wrongly together".to_string())
    }
}

/// The node keeps the signature of a vote as it was decoded for the check. This is whether that
/// is the one that `gossip` gives.
fn check_decoded(
    name: &str,
    message: Result<Unsettled, Refusal>,
    signature: &Signature,
) -> Result<(), String> {
    match message.map(|message| message.decoded()) {
        Ok(Some(decoded)) if decoded.to_bytes() != *signature => {
            Err(format!("{name}: another signature was decoded"))
        }
        // From Izar on there is none.
        _ => Ok(()),
    }
}

fn validate(
    case: &Case,
    s: &Spec,
    gate: &mut Gate,
    message: &Json,
    resources: &mut Resources,
) -> Result<gossip::Verdict, String> {
    let name = text(member(message, "message")?)?;
    let kind = name.split("_0x").next().unwrap_or(name);
    let subnet = match message.get("subnet_id") {
        Some(subnet) => number(subnet)?,
        None => 0,
    };
    Ok(match kind {
        "block" => {
            let mut signed: SignedBeaconBlock = case.value(s, name)?;
            let result = gate.block(&signed);
            if result.is_ok() {
                // `beacon node` asks this about blocks whose parent it doesn't know.
                let is_signed = gate.is_signed(&signed);
                signed.message.state_root[0] ^= 1;
                if !is_signed || gate.is_signed(&signed) {
                    return Err(format!("{name}: is_signed is wrong"));
                }
            }
            result
        }
        "attestation" => {
            let vote: Attestation = case.value(s, name)?;
            let checked = gate.attestation_unsettled(&vote, subnet);
            check_decoded(name, checked, &vote.signature)?;
            gate.attestation(&vote, subnet)
        }
        "single_attestation" => {
            let vote: SingleAttestation = case.value(s, name)?;
            let checked = gate.single_attestation_unsettled(&vote, subnet);
            check_decoded(name, checked, &vote.signature)?;
            gate.single_attestation(&vote, subnet)
        }
        "aggregate" => {
            let signed: SignedAggregateAndProof = case.value(s, name)?;
            let checked = gate.aggregate_unsettled(&signed);
            check_decoded(name, checked, &signed.message.aggregate.signature)?;
            gate.aggregate(&signed)
        }
        "voluntary_exit" => gate.voluntary_exit(&case.value::<SignedVoluntaryExit>(s, name)?),
        "proposer_slashing" => gate.proposer_slashing(&case.value::<ProposerSlashing>(s, name)?),
        "attester_slashing" => gate.attester_slashing(&case.value::<AttesterSlashing>(s, name)?),
        "bls_to_execution_change" => {
            gate.credentials_change(&case.value::<SignedBlsToExecutionChange>(s, name)?)
        }
        "sync_committee_message" => {
            let signed: SyncCommitteeMessage = case.value(s, name)?;
            let checked = gate.sync_message_unsettled(&signed, subnet);
            check_decoded(name, checked, &signed.signature)?;
            gate.sync_message(&signed, subnet)
        }
        "contribution" => {
            let signed: SignedContributionAndProof = case.value(s, name)?;
            let checked = gate.contribution_unsettled(&signed);
            check_decoded(name, checked, &signed.message.contribution.signature)?;
            gate.contribution(&signed)
        }
        "blob_sidecar" => {
            let sidecar: BlobSidecar = case.value(s, name)?;
            gate.blob(&sidecar, subnet, resources.setup()?)
        }
        "data_column_sidecar" => {
            let sidecar: DataColumnSidecar = case.value(s, name)?;
            let result = gate.column(&sidecar, subnet, resources.setup()?);
            if result.is_ok() && !s.has(Fork::Gloas) {
                check_columns_together(sidecar, resources.setup()?)?;
            }
            result
        }
        "partial_data_column_sidecar" => {
            let sidecar: PartialDataColumnSidecar = case.value(s, name)?;
            let group: PartialDataColumnGroupId =
                case.value(s, text(member(message, "group_id")?)?)?;
            let column = number(member(message, "column_index")?)?;
            gate.partial_column(&sidecar, &group, column, resources.setup()?)
        }
        "execution_payload_envelope" => {
            gate.envelope(&case.value::<SignedExecutionPayloadEnvelope>(s, name)?)
        }
        "execution_payload_bid" => gate.bid(&case.value::<SignedExecutionPayloadBid>(s, name)?),
        "proposer_preferences" => {
            gate.proposer_preferences(&case.value::<SignedProposerPreferences>(s, name)?)
        }
        "payload_attestation_message" => {
            let signed: PayloadAttestationMessage = case.value(s, name)?;
            let checked = gate.payload_attestation_unsettled(&signed);
            check_decoded(name, checked, &signed.signature)?;
            gate.payload_attestation(&signed)
        }
        _ => return Err(format!("no message {kind}")),
    })
}
