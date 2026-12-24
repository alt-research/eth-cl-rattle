// Fork choice, fast confirmation and optimistic sync: steps that change a
// store, and checks of what it thinks.

use crate::cases::{Case, fixed, member, number};
use crate::resources::Resources;
use crate::states;
use fork_choice::{Execution, FastConfirmation, Store, Verdict};
use json::Json;
use sidecars::{are_blobs_proved, are_columns_available, is_column_proved, is_column_whole};
use std::collections::{HashMap, HashSet};
use transition::{Outcome, Shared, Step, Totals};
use types::network::{DataColumnSidecar, PayloadAttestationMessage, PowBlock};
use types::*;

/// An execution layer that says what the case wants, and else that all is
/// fine.
struct Told {
    verdicts: HashMap<Root, Verdict>,
    pow_blocks: Vec<PowBlock>,
}

impl Execution for Told {
    fn new_payload(&mut self, _: &Spec, request: &NewPayloadRequest) -> Option<Verdict> {
        let verdict = self.verdicts.get(&request.execution_payload.block_hash);
        Some(verdict.copied().unwrap_or(Verdict::Valid))
    }

    fn pow_block(&self, hash: &Root) -> Option<PowBlock> {
        self.pow_blocks
            .iter()
            .find(|block| block.block_hash == *hash)
            .cloned()
    }
}

struct Chain<'a> {
    case: &'a Case,
    s: Spec,
    store: Store,
    confirmation: FastConfirmation,
    execution: Told,
    resources: &'a mut Resources,
    /// All blocks that were accepted. After pruning, the store may have
    /// forgotten some, and would refuse them if they came again.
    accepted: HashSet<Root>,
    /// New roots of blocks, when fuzzing.
    renamed: HashMap<Root, Root>,
}

/// Runs a case. If `prunes`, forgets what is final after each block, which must
/// not change any answer.
pub fn run(case: &Case, resources: &mut Resources, prunes: bool) -> Result<(), String> {
    let s = states::spec(case)?;
    let state = case.state(&s, "anchor_state")?;
    let block: BeaconBlock = case.value(&s, "anchor_block")?;
    let store = Store::new(&s, state, &block).map_err(|invalid| invalid.0.to_string())?;
    let mut chain = Chain {
        case,
        confirmation: FastConfirmation::new(&store),
        store,
        s,
        execution: Told {
            verdicts: HashMap::new(),
            pow_blocks: Vec::new(),
        },
        resources,
        accepted: HashSet::new(),
        renamed: HashMap::new(),
    };
    let steps = case.yaml("steps.yaml")?;
    for (i, step) in steps.items().iter().enumerate() {
        let outcome = chain.step(step);
        case.go_on(outcome.map_err(|error| format!("step {i}: {error}")))?;
        if prunes && step.get("block").is_some() {
            chain.store.prune();
        }
    }
    Ok(())
}

fn text(value: &Json) -> Result<&str, String> {
    value.text().ok_or_else(|| "expected a name".to_string())
}

fn checkpoint(value: &Json) -> Result<Checkpoint, String> {
    Ok(Checkpoint {
        epoch: number(member(value, "epoch")?)?,
        root: fixed(member(value, "root")?)?,
    })
}

fn same<T: PartialEq + std::fmt::Debug>(name: &str, ours: T, theirs: T) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!("{name} is {ours:?}, not {theirs:?}"))
    }
}

impl<'a> Chain<'a> {
    fn step(&mut self, step: &Json) -> Result<(), String> {
        let expects_success = match step.get("valid") {
            Some(valid) => valid.is_true(),
            None => true,
        };
        let outcome = self.apply(step)?;
        match outcome {
            Ok(()) if !expects_success => Err("accepted, but it's invalid".to_string()),
            Err(invalid) if expects_success => Err(format!("refused: {}", invalid.0)),
            _ => Ok(()),
        }
    }

    /// The first result is for what is wrong with the case or with a check.
    fn apply(&mut self, step: &Json) -> Result<Outcome, String> {
        let s = self.s.clone();
        if let Some(checks) = step.get("checks") {
            return self.check(checks).map(Ok);
        }
        if let Some(time) = step.get("tick") {
            // As a node does late in an epoch. It may not change what comes of any block.
            let _ = self.store.prepare_epoch();
            self.store.on_tick(number(time)?.saturating_mul(1000));
            return Ok(Ok(()));
        }
        if let Some(name) = step.get("block") {
            let mut signed: SignedBeaconBlock = self.case.value(&s, text(name)?)?;
            if self.case.noise.is_some() {
                self.repair(&mut signed)?;
            }
            let root = signed.message.root(&s);
            if self.accepted.contains(&root) && self.store.find(&root).is_none() {
                return Ok(Ok(()));
            }
            let is_available = self.is_available(step, &signed.message)?;
            let outcome = self.add(&signed, is_available);
            if outcome.is_ok() {
                self.accepted.insert(root);
                // A block also tells the store what is in it.
                self.store.take_votes(&signed.message, false);
                let place = self.store.find(&root).ok_or("a block is lost")?;
                let is_right = self.store.at_block(place, |step| step.has_right_totals());
                if !matches!(is_right, Ok(Ok(true))) {
                    return Err("the sums that are kept with a block are wrong".to_string());
                }
            }
            return Ok(outcome);
        }
        if let Some(name) = step.get("attestation") {
            let mut attestation: Attestation = self.case.value(&s, text(name)?)?;
            self.rename(&mut attestation.data.beacon_block_root);
            self.rename(&mut attestation.data.target.root);
            return Ok(self.store.on_attestation(&attestation, false));
        }
        if let Some(name) = step.get("attester_slashing") {
            let slashing: AttesterSlashing = self.case.value(&s, text(name)?)?;
            return Ok(self.store.on_attester_slashing(&slashing));
        }
        if let Some(name) = step.get("execution_payload") {
            let mut signed: SignedExecutionPayloadEnvelope = self.case.value(&s, text(name)?)?;
            self.rename(&mut signed.message.beacon_block_root);
            let is_available = self.is_payload_available(step, &signed)?;
            return Ok(self.store.on_execution_payload_envelope(
                &signed,
                is_available,
                &mut self.execution,
            ));
        }
        if let Some(name) = step.get("payload_attestation_message") {
            let mut message: PayloadAttestationMessage = self.case.value(&s, text(name)?)?;
            self.rename(&mut message.data.beacon_block_root);
            return Ok(self.store.on_payload_attestation_message(&message));
        }
        if let Some(name) = step.get("pow_block") {
            self.execution
                .pow_blocks
                .push(self.case.value(&s, text(name)?)?);
            return Ok(Ok(()));
        }
        if let Some(status) = step.get("payload_status") {
            let last_valid = match member(status, "latest_valid_hash")? {
                Json::Null => None,
                hash => Some(fixed(hash)?),
            };
            let verdict = match text(member(status, "status")?)? {
                "VALID" => Verdict::Valid,
                "SYNCING" | "ACCEPTED" => Verdict::Unknown,
                "INVALID" | "INVALID_BLOCK_HASH" => Verdict::Invalid(last_valid),
                other => return Err(format!("no status {other}")),
            };
            let hash = fixed(member(step, "block_hash")?)?;
            self.execution.verdicts.insert(hash, verdict);
            return Ok(Ok(()));
        }
        Err(format!("no step {}", json::write(step)))
    }

    /// Follows a block that was changed to its new root.
    fn rename(&self, root: &mut Root) {
        if let Some(new) = self.renamed.get(root) {
            *root = *new;
        }
    }

    /// Gives a block that was changed the right parent and state root, so that
    /// it can still be accepted.
    fn repair(&mut self, signed: &mut SignedBeaconBlock) -> Result<(), String> {
        let block = &mut signed.message;
        if self.case.is_too_late(block.slot, self.store.current_slot()) {
            return Err("too late".to_string());
        }
        let old = block.root(&self.s);
        self.rename(&mut block.parent_root);
        if self.s.has(Fork::Gloas) {
            let bid = &mut block.body.signed_execution_payload_bid.message;
            self.rename(&mut bid.parent_block_root);
        }
        for attestation in block.body.attestations.iter_mut() {
            self.rename(&mut attestation.data.beacon_block_root);
            self.rename(&mut attestation.data.target.root);
        }
        if let Some(parent) = self.store.find(&block.parent_root) {
            let state = self.store.state(parent);
            let mut state = state.map_err(|invalid| invalid.0.to_string())?.clone();
            let mut shared = Shared::new();
            let mut step = Step::new(&self.s, &mut state, &mut shared);
            if step.process_slots(block.slot).is_ok() && step.process_block(block).is_ok() {
                block.state_root = step.state_root();
            }
        }
        let new = block.root(&self.s);
        if new != old {
            self.renamed.insert(old, new);
        }
        Ok(())
    }

    /// Adds a block as a node does, which checks its signatures and its state's root on several
    /// threads.
    fn add(&mut self, signed: &SignedBeaconBlock, is_available: bool) -> Outcome {
        if let Some(mut ahead) = self.store.epoch_before(&signed.message) {
            let s = self.store.s.at(ahead.fork);
            let shared = &mut self.store.shared;
            ahead.fork = cores::start_epoch(&s, &mut ahead.state, shared, &ahead.totals, 3)?;
            ahead.totals = Totals::unknown();
            self.store.keep_ahead(ahead);
        }
        let Some(mut begun) = self.store.begin_block(signed, is_available)? else {
            return Ok(());
        };
        cores::check_block(
            &begun.s,
            &mut begun.state,
            &mut self.store.shared,
            &mut begun.unchecked,
            3,
        )?;
        self.store.finish_block(signed, begun, &mut self.execution)
    }

    /// Whether the blobs that come with a step are those of the block.
    fn is_available(&mut self, step: &Json, block: &BeaconBlock) -> Result<bool, String> {
        let commitments = &block.body.blob_kzg_commitments;
        if let Some(names) = step.get("columns") {
            let columns = self.columns(names)?;
            // An empty list means that they can't be found.
            return Ok(!columns.is_empty()
                && are_columns_available(
                    &self.s,
                    self.resources.setup()?,
                    &block.root(&self.s),
                    &columns,
                ));
        }
        if let Some(name) = step.get("blobs") {
            let blobs: Seq<Seq<u8, shape::Blob>, shape::BlobCommitments> =
                self.case.value(&self.s, text(name)?)?;
            let mut list: Vec<&[u8]> = Vec::new();
            for blob in blobs.iter() {
                list.push(blob);
            }
            let mut proofs = Vec::new();
            for proof in member(step, "proofs")?.items() {
                proofs.push(fixed(proof)?);
            }
            return Ok(are_blobs_proved(
                self.resources.setup()?,
                commitments,
                &list,
                &proofs,
            ));
        }
        // Without blobs, only a block without commitments can be complete.
        Ok(!self.s.has(Fork::Deneb) || self.s.has(Fork::Fulu) || commitments.is_empty())
    }

    fn columns(&self, names: &Json) -> Result<Vec<DataColumnSidecar>, String> {
        let mut columns = Vec::new();
        for name in names.items() {
            columns.push(self.case.value(&self.s, text(name)?)?);
        }
        Ok(columns)
    }

    fn is_payload_available(
        &mut self,
        step: &Json,
        signed: &SignedExecutionPayloadEnvelope,
    ) -> Result<bool, String> {
        let Some(names) = step.get("columns") else {
            return Ok(true);
        };
        let columns = self.columns(names)?;
        let Some(place) = self.store.find(&signed.message.beacon_block_root) else {
            return Ok(false);
        };
        let state = self.store.state(place);
        let state = state.map_err(|invalid| invalid.0.to_string())?;
        let bid = &state.latest_execution_payload_bid;
        let setup = self.resources.setup()?;
        Ok(!columns.is_empty()
            && columns.iter().all(|column| {
                is_column_whole(&self.s, column, &bid.blob_kzg_commitments)
                    && is_column_proved(setup, column, &bid.blob_kzg_commitments)
            }))
    }

    fn check(&mut self, checks: &Json) -> Result<(), String> {
        // These states come right after the rule has run.
        if checks.get("confirmed_root").is_some() {
            self.confirmation
                .on_slot(&mut self.store)
                .map_err(|invalid| invalid.0.to_string())?;
        }
        for (name, value) in checks.members() {
            let outcome = self.check_one(name, value);
            self.case.go_on(outcome)?;
        }
        Ok(())
    }

    fn check_one(&mut self, name: &str, value: &Json) -> Result<(), String> {
        let store = &mut self.store;
        match name {
            "head" => {
                let head = store.head().map_err(|invalid| invalid.0.to_string())?;
                let entry = &store.entries[head.place];
                same(
                    "the head's root",
                    entry.root,
                    fixed(member(value, "root")?)?,
                )?;
                same(
                    "the head's slot",
                    entry.slot,
                    number(member(value, "slot")?)?,
                )?;
                if let Some(status) = value.get("payload_status") {
                    let ours = head.status.index() as u64;
                    same("the head's status", ours, number(status)?)?;
                }
                Ok(())
            }
            "time" => same(name, store.time_ms / 1000, number(value)?),
            "genesis_time" => same(name, store.genesis_time_ms / 1000, number(value)?),
            "justified_checkpoint" => same(name, store.justified, checkpoint(value)?),
            "finalized_checkpoint" => same(name, store.finalized, checkpoint(value)?),
            "proposer_boost_root" => same(name, store.proposer_boost_root(), fixed(value)?),
            "get_proposer_head" => {
                let slot = store.current_slot();
                let head = store.head().map_err(|invalid| invalid.0.to_string())?;
                let found = store.proposer_head(head, slot);
                let found = found.map_err(|invalid| invalid.0.to_string())?;
                same(name, store.entries[found.place].root, fixed(value)?)
            }
            "viable_for_head_roots_and_weights" => self.check_leaves(value),
            "payload_timeliness_vote" => self.check_votes(value, |vote| vote.0),
            "payload_data_availability_vote" => self.check_votes(value, |vote| vote.1),
            "previous_epoch_observed_justified_checkpoint" => same(
                name,
                self.confirmation.previous_observed,
                checkpoint(value)?,
            ),
            "current_epoch_observed_justified_checkpoint" => {
                same(name, self.confirmation.current_observed, checkpoint(value)?)
            }
            "previous_epoch_greatest_unrealized_checkpoint" => same(
                name,
                self.confirmation.previous_greatest_unrealized,
                checkpoint(value)?,
            ),
            "previous_slot_head" => same(name, self.confirmation.previous_slot_head, fixed(value)?),
            "current_slot_head" => same(name, self.confirmation.current_slot_head, fixed(value)?),
            "confirmed_root" => same(name, self.confirmation.confirmed_root, fixed(value)?),
            "safe_execution_block_hash" => {
                let hash = self.confirmation.safe_block_hash(store);
                same(name, hash, Some(fixed(value)?))
            }
            other => Err(format!("no check {other}")),
        }
    }

    fn check_leaves(&mut self, value: &Json) -> Result<(), String> {
        let leaves = self.store.leaves();
        let mut ours = Vec::new();
        for leaf in leaves.map_err(|invalid| invalid.0.to_string())? {
            ours.push((leaf.root, leaf.status.index() as u64, leaf.weight));
        }
        let mut theirs = Vec::new();
        for leaf in value.items() {
            let status = match leaf.get("payload_status") {
                Some(status) => number(status)?,
                None => 2,
            };
            theirs.push((
                fixed(member(leaf, "root")?)?,
                status,
                number(member(leaf, "weight")?)?,
            ));
        }
        ours.sort();
        theirs.sort();
        same("the list of possible heads", ours, theirs)
    }

    fn check_votes(
        &mut self,
        value: &Json,
        pick: impl Fn((bool, bool)) -> bool,
    ) -> Result<(), String> {
        let root = fixed(member(value, "block_root")?)?;
        let place = self.store.find(&root).ok_or("no such block")?;
        let ours: Vec<Option<bool>> = self
            .store
            .payload_votes(place)
            .iter()
            .map(|vote| vote.map(&pick))
            .collect();
        let mut theirs = Vec::new();
        for vote in member(value, "votes")?.items() {
            theirs.push(match vote {
                Json::Null => None,
                vote => Some(vote.is_true()),
            });
        }
        same("the list of payload votes", ours, theirs)
    }
}
