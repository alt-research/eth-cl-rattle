// What this node does for the validators that work through it: it keeps what blocks are made
// from, has the execution client build a payload in time, and makes the block.
//
// From Gloas on, a block's payload is signed and published after it, so the payloads of the
// last blocks are kept here until then. The desk also notes when each payload came, for the
// committees that have to say so.

use crate::clock::{milliseconds, pause};
use crate::node::{Node, log};
use beacon_api::{NewBlock, Refusal, SyncWish};
use engine::{BlobsBundle, BuiltPayload};
use follow::Block;
use fork_choice::PayloadStatus;
use gossip::Gate;
use payload_hash::block_hash;
use pools::Pools;
use produce::{Errand, Next, Wish, make_block, parent_hash, payload_attributes};
use sidecars::Custody;
use table::Table;
use transition::Step;
use transition::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use types::network::{
    PayloadAttestationMessage, SignedProposerPreferences, SingleAttestation,
    SyncCommitteeContribution, SyncCommitteeMessage,
};
use types::{
    Address, Attestation, BeaconState, ExecutionPayloadEnvelope, ExecutionRequests, Fork, Root,
    Signature, Spec, Ssz,
};

/// For how many slots before a vote its subnet is joined, so that others know it by then.
const EARLY_SLOTS: u64 = 2;

/// For how many epochs a validator counts for custody after it was last heard of. Validator
/// clients say who they are in each epoch.
const ATTACHED_EPOCHS: u64 = 3;

/// How many subnets of how many slots are noted at most, which is two epochs of them.
const MOST_WISHES: usize = 64 * 64;

/// The longest wait before looking again whether a payload can be had.
const LOOK_MS: u64 = 25;

/// How often it is looked up whether the next block should build on the head's payload.
const LOOK_AT_VOTES_MS: u64 = 200;

/// How many payloads are kept that nobody has signed yet.
const MOST_DRAFTS: usize = 4;

/// For how many slots it's noted when a payload came.
const NOTED_SLOTS: u64 = 4;

/// How many preferences of proposers are kept. There are two epochs of proposers, and each
/// of their slots can have other ones in another branch.
const MOST_PREFERENCES: usize = 256;

/// A block of this node's validators, which has to get into the chain here, too.
pub struct Own {
    pub block: Block,
    /// The columns that this node keeps.
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// A payload of this node's validators, which has to get into the chain here, too.
pub struct OwnPayload {
    pub slot: u64,
    pub root: Root,
    /// The signed envelope, which has passed the checks of the gossip.
    pub ssz: Vec<u8>,
    /// The columns that this node keeps.
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// A payload that was built here, and whose block is or will be signed.
pub struct Draft {
    pub slot: u64,
    pub root: Root,
    pub envelope: ExecutionPayloadEnvelope,
    pub blobs: BlobsBundle,
}

/// When a block's payload came.
#[derive(Clone, Copy)]
struct Arrival {
    slot: u64,
    /// In milliseconds since 1970.
    payload_ms: Option<u64>,
    has_blobs: bool,
}

/// The state that a block starts from, which is that of its parent, moved on to its slot.
pub struct Ready {
    slot: u64,
    /// The block that it builds on.
    pub parent: Root,
    s: Spec,
    state: BeaconState,
    /// The same state, but from Gloas on it knows the parent's payload if the block builds on
    /// that. The pools need it like this.
    applied: BeaconState,
    /// What the parent's payload requested, from Gloas on, if the block builds on that.
    parent_requests: Option<ExecutionRequests>,
    proposer: u64,
    /// `None` if nobody has said who gets the fees.
    pub errand: Option<Errand>,
    built: Option<BuiltPayload>,
}

pub struct Desk {
    pub pools: Pools,
    /// The validators that work through this node, for the custody of columns.
    pub custody: Custody,
    /// Whether any validator works through this node. If not, nothing is collected.
    is_open: bool,
    recipients: Table<u64, Address>,
    /// The slots in which all votes of a subnet are needed.
    wishes: Vec<(u64, u64)>,
    /// For each subnet of the sync committee, the first epoch in which it isn't needed.
    sync_until: Vec<u64>,
    /// What the network was last told of the subnets.
    subnets: (u64, u8),
    pub ready: Option<Ready>,
    /// The slot and the head for which it makes no sense to try again.
    failed: Option<(u64, Root)>,
    /// The last block that was made here, whose blobs need no check.
    pub made: Option<Root>,
    /// The last block that a validator here has signed.
    pub published: Option<Root>,
    /// Blocks that are signed and published.
    pub blocks: Vec<Own>,
    /// The same for payloads.
    pub payloads: Vec<OwnPayload>,
    drafts: Vec<Draft>,
    arrivals: Table<Root, Arrival>,
    /// By the slot and the root that they depend on.
    preferences: Table<(u64, Root), SignedProposerPreferences>,
    /// When it was looked up last what a block after this head builds on, for which slot.
    pub looked: Option<(u64, Root, u64, (Root, PayloadStatus))>,
    /// The slot and the head for which its proposer was looked up last.
    asked: Option<(u64, Root)>,
}

impl Desk {
    pub fn new() -> Desk {
        Desk {
            pools: Pools::new(),
            custody: Custody::new(0),
            is_open: false,
            recipients: Table::new(),
            wishes: Vec::new(),
            sync_until: vec![0; SYNC_COMMITTEE_SUBNET_COUNT as usize],
            subnets: (0, 0),
            ready: None,
            failed: None,
            made: None,
            published: None,
            blocks: Vec::new(),
            payloads: Vec::new(),
            drafts: Vec::new(),
            arrivals: Table::new(),
            preferences: Table::new(),
            looked: None,
            asked: None,
        }
    }

    pub fn open(&mut self) {
        if !self.is_open {
            self.is_open = true;
            log("Validators work through this node now");
        }
    }

    /// Notes that a validator works through this node in an epoch. It counts for the custody
    /// of columns for a while after.
    pub fn attach(&mut self, validator: u64, epoch: u64) {
        self.custody
            .attach(validator, epoch.saturating_add(ATTACHED_EPOCHS));
    }

    /// Notes who gets the fees of a validator's blocks.
    pub fn pay(&mut self, validator: u64, recipient: Address) {
        if self.recipients.get(&validator) != Some(&recipient) {
            self.recipients.insert(validator, recipient);
            // It can be the next one's.
            self.ready = None;
            self.failed = None;
            self.asked = None;
        }
    }

    pub fn need_votes(&mut self, slot: u64, subnet: u64) {
        if !self.wishes.contains(&(slot, subnet)) && self.wishes.len() < MOST_WISHES {
            self.wishes.push((slot, subnet));
        }
    }

    pub fn need_sync(&mut self, s: &Spec, wish: &SyncWish) {
        let size = s.sync_committee_size / SYNC_COMMITTEE_SUBNET_COUNT;
        for position in &wish.positions {
            let subnet = position.checked_div(size).unwrap_or(0) as usize;
            if let Some(until) = self.sync_until.get_mut(subnet) {
                *until = wish.until_epoch.max(*until);
            }
        }
    }

    /// The subnets that are needed now, with one bit for each, if they are others than
    /// before.
    pub fn new_subnets(&mut self, slot: u64, epoch: u64) -> Option<(u64, u8)> {
        self.wishes.retain(|(wanted, _)| *wanted >= slot);
        let mut votes = 0u64;
        for (wanted, subnet) in &self.wishes {
            if *wanted <= slot.saturating_add(EARLY_SLOTS) && *subnet < 64 {
                votes |= 1u64.wrapping_shl(*subnet as u32);
            }
        }
        let mut sync = 0u8;
        let mut bit = 1u8;
        for until in &self.sync_until {
            if *until > epoch {
                sync |= bit;
            }
            bit = bit.wrapping_shl(1);
        }
        let subnets = (votes, sync);
        if subnets == self.subnets {
            return None;
        }
        self.subnets = subnets;
        Some(subnets)
    }

    pub fn on_slot(&mut self, s: &Spec, slot: u64) {
        self.pools.on_slot(s, slot);
        self.drafts
            .retain(|draft| draft.slot.saturating_add(NOTED_SLOTS) >= slot);
        self.payloads.retain(|own| {
            let is_new = own.slot.saturating_add(NOTED_SLOTS) >= slot;
            if !is_new {
                let (bytes, columns) = (own.ssz.len(), own.columns.len());
                let root = json::to_hex(&own.root);
                log(&format!(
                    "Our payload for {root} ({bytes} bytes, {columns} columns) was never added"
                ));
            }
            is_new
        });
        self.arrivals
            .retain(|_, arrival| arrival.slot.saturating_add(NOTED_SLOTS) >= slot);
        self.preferences.retain(|(wanted, _), _| *wanted >= slot);
    }

    pub fn on_finalized(&mut self, node: &mut Node) {
        if let Some(place) = node.store.find(&node.store.finalized.root) {
            let pools = &mut self.pools;
            let _ = node.store.at_block(place, |step| pools.on_finalized(step));
        }
    }

    // What the gossip has accepted goes into the pools. If that fails, a block or an
    // aggregate has less, which is no reason to refuse the message.

    pub fn keep_vote(&mut self, gate: &mut Gate, vote: &SingleAttestation) {
        if self.is_open {
            let votes = &mut self.pools.attestations;
            let _ = gate.at_duties(vote.data.target.epoch, |step| {
                Ok(votes.add_single(step, vote).is_ok())
            });
        }
    }

    pub fn keep_aggregate(&mut self, gate: &mut Gate, aggregate: &Attestation) {
        if self.is_open {
            let votes = &mut self.pools.attestations;
            let _ = gate.at_duties(aggregate.data.target.epoch, |step| {
                Ok(votes.add(step, aggregate).is_ok())
            });
        }
    }

    pub fn keep_sync(&mut self, gate: &mut Gate, message: &SyncCommitteeMessage, subnet: u64) {
        if self.is_open {
            let sync = &mut self.pools.sync;
            let _ = gate.at_head(|step| Ok(sync.add_message(step, message, subnet).is_ok()));
        }
    }

    pub fn keep_contribution(&mut self, s: &Spec, contribution: &SyncCommitteeContribution) {
        if self.is_open {
            let _ = self.pools.sync.add_contribution(s, contribution);
        }
    }

    pub fn keep_payload_vote(&mut self, gate: &mut Gate, message: &PayloadAttestationMessage) {
        if self.is_open {
            let votes = &mut self.pools.payloads;
            let _ = gate.at_head(|step| Ok(votes.add(step, message).is_ok()));
        }
    }

    /// Keeps what a proposer wants from builders. The node uses the gas limit for payloads
    /// of its own, too.
    pub fn keep_preferences(&mut self, signed: &SignedProposerPreferences) {
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        if self.preferences.len() < MOST_PREFERENCES || self.preferences.contains(&key) {
            self.preferences.insert(key, signed.clone());
            // Its proposer can be one of ours.
            self.asked = None;
        }
    }

    /// Those of a slot, with a dependent root, or all.
    pub fn preferences(
        &self,
        slot: Option<u64>,
        dependent_root: Option<&Root>,
    ) -> Vec<SignedProposerPreferences> {
        let mut found = Vec::new();
        for ((wanted, root), signed) in self.preferences.entries() {
            if slot.is_none_or(|slot| slot == *wanted)
                && dependent_root.is_none_or(|dependent| dependent == root)
            {
                found.push(signed.clone());
            }
        }
        found
    }

    /// Notes that a block's payload has come, whatever is in it, if that is new.
    pub fn see_payload(&mut self, slot: u64, root: &Root, time_ms: u64) {
        let mut arrival = self.arrival(slot, root);
        if arrival.payload_ms.is_none() {
            arrival.payload_ms = Some(time_ms);
            self.arrivals.insert(*root, arrival);
        }
    }

    /// Notes that all columns of a block's payload are here that this node keeps.
    pub fn see_blobs(&mut self, slot: u64, root: &Root) {
        let mut arrival = self.arrival(slot, root);
        if !arrival.has_blobs {
            arrival.has_blobs = true;
            self.arrivals.insert(*root, arrival);
        }
    }

    fn arrival(&self, slot: u64, root: &Root) -> Arrival {
        match self.arrivals.get(root) {
            Some(arrival) => *arrival,
            None => Arrival {
                slot,
                payload_ms: None,
                has_blobs: false,
            },
        }
    }

    /// Whether a block's payload came before a time, and whether its blobs are here.
    pub fn has_seen(&self, root: &Root, time_ms: u64) -> (bool, bool) {
        match self.arrivals.get(root) {
            Some(arrival) => (
                arrival.payload_ms.is_some_and(|came| came < time_ms),
                arrival.has_blobs,
            ),
            None => (false, false),
        }
    }

    /// Notes the payload of the head if the fork choice has it. It is only there once the
    /// execution client has checked it, so `see_payload` knows it earlier.
    pub fn look_at_head(&mut self, node: &Node) {
        let store = &node.store;
        let Some(place) = store.find(&node.head) else {
            return;
        };
        let Some(entry) = store.entries.get(place) else {
            return;
        };
        if entry.has_late_payload()
            && entry.slot == store.current_slot()
            && store.has_payload(place)
        {
            let (slot, root) = (entry.slot, entry.root);
            self.see_payload(slot, &root, milliseconds());
            self.see_blobs(slot, &root);
        }
    }

    /// The payload that was built here for a block.
    pub fn draft(&self, root: &Root) -> Option<&Draft> {
        self.drafts.iter().find(|draft| draft.root == *root)
    }

    /// Gets the state for the next block ready, and has the execution client begin with its
    /// payload, if that block is one of ours.
    pub fn prepare(&mut self, node: &mut Node) {
        self.look_at_head(node);
        self.look_for_proposer(node);
        if self.recipients.is_empty() && self.preferences.is_empty()
            || !node.has_engine()
            || node.is_engine_away()
        {
            return;
        }
        let duration = node.settings.spec.slot_duration_ms;
        let slot = node.store.current_slot().saturating_add(1);
        let start = start_of(node, slot);
        if milliseconds().saturating_add(duration / 3) < start {
            return;
        }
        if self.failed == Some((slot, node.head)) {
            return;
        }
        let is_fresh = match self.looked {
            Some((looked, _, _, _)) => milliseconds() < looked.saturating_add(LOOK_AT_VOTES_MS),
            None => false,
        };
        if !is_fresh {
            // The votes can have changed what the block should build on.
            self.looked = None;
        }
        if let Err(reason) = self.make_ready(node, slot) {
            self.failed = Some((slot, node.head));
            log(&format!(
                "Nothing is ready for the block of slot {slot}: {reason}"
            ));
            return;
        }
        if let Some(ready) = &mut self.ready {
            // The payload itself is only fetched when the block is asked for.
            if ready.next() == Some(Next::Order) {
                ready.order(node);
            }
        }
    }

    /// Tells the node whether the next slot's proposer is one of ours. From Fulu on, the
    /// head's state knows that.
    fn look_for_proposer(&mut self, node: &mut Node) {
        let slot = node.store.current_slot().saturating_add(1);
        if self.asked == Some((slot, node.head)) || !node.spec_at(slot).has(Fork::Fulu) {
            return;
        }
        self.asked = Some((slot, node.head));
        let Some(place) = node.store.find(&node.head) else {
            return;
        };
        let answer = node.store.at_block(place, |step| step.proposer_at(slot));
        let is_own = match answer {
            Ok(Ok(proposer)) => self.wishes_of(slot, proposer).0.is_some(),
            _ => false,
        };
        node.note_proposer(slot, is_own);
    }

    /// What the block of a slot builds on: the head, or the block before if this one can
    /// replace the head. From Gloas on, it also says whether to build on the payload.
    fn base(&mut self, node: &mut Node, slot: u64) -> Result<(Root, PayloadStatus), String> {
        if let Some((_, head, wanted, base)) = self.looked
            && head == node.head
            && wanted == slot
        {
            return Ok(base);
        }
        let head = head_node(node)?;
        let (place, status) = match node.replacing_parent(head, slot) {
            Some(parent) => (parent.place, parent.status),
            None if head.status == PayloadStatus::Pending => (head.place, head.status),
            None if node.store.should_build_on_full(head, slot) => {
                (head.place, PayloadStatus::Full)
            }
            None => (head.place, PayloadStatus::Empty),
        };
        let entry = node.store.entry(place).map_err(|e| e.0.to_string())?;
        let base = (entry.root, status);
        self.looked = Some((milliseconds(), node.head, slot, base));
        Ok(base)
    }

    /// Who gets the fees of a block, and its gas limit if the proposer has said that.
    fn wishes_of(&self, slot: u64, proposer: u64) -> (Option<Address>, Option<u64>) {
        for ((wanted, _), signed) in self.preferences.entries() {
            let preferences = &signed.message;
            if *wanted == slot && preferences.validator_index == proposer {
                return (
                    Some(preferences.fee_recipient),
                    Some(preferences.target_gas_limit),
                );
            }
        }
        (self.recipients.get(&proposer).copied(), None)
    }

    /// Moves the head's state on to a slot, unless that is done.
    pub fn make_ready(&mut self, node: &mut Node, slot: u64) -> Result<(), String> {
        let (parent, status) = self.base(node, slot)?;
        let is_full = status != PayloadStatus::Empty;
        if let Some(ready) = &self.ready
            && ready.slot == slot
            && ready.parent == parent
            && (!ready.s.has(Fork::Gloas) || ready.parent_requests.is_some() == is_full)
        {
            return Ok(());
        }
        self.ready = None;
        let start = start_of(node, slot);
        let store = &mut node.store;
        let Some(place) = store.find(&parent) else {
            return Err("there is no head".to_string());
        };
        let parent_gas_limit = store.gas_limit(place).unwrap_or(0);
        let Some(entry) = store.entries.get(place) else {
            return Err("there is no head".to_string());
        };
        if entry.slot >= slot {
            return Err("the head isn't older than the block".to_string());
        }
        // A block from before Gloas has had its requests already.
        let requests = if entry.has_late_payload() {
            entry.requests.clone()
        } else {
            Some(ExecutionRequests::zero(&store.s.at(Fork::Gloas)))
        };
        let mut state = entry.state().clone();
        let s = store.s.at(entry.fork);
        let mut step = Step::new(&s, &mut state, &mut store.shared);
        if step.state.slot < slot {
            step.process_slots(slot).map_err(|e| e.0.to_string())?;
        }
        let proposer = step.proposer().map_err(|e| e.0.to_string())?;
        let s = step.s.clone();
        let mut applied = state.clone();
        let mut step = Step::new(&s, &mut applied, &mut store.shared);
        let mut parent_requests = None;
        if s.has(Fork::Gloas) && is_full {
            let Some(requests) = requests else {
                return Err("the head's payload isn't here".to_string());
            };
            step.apply_parent_execution_payload(&requests)
                .map_err(|e| e.0.to_string())?;
            parent_requests = Some(requests);
        }
        let (recipient, gas_limit) = self.wishes_of(slot, proposer);
        let errand = match recipient {
            Some(recipient) => {
                let epoch = step.current_epoch();
                let gas_limit = gas_limit
                    .or(s.scheduled_gas_limit(epoch))
                    .unwrap_or(parent_gas_limit);
                let attributes = payload_attributes(&step, &recipient, gas_limit)
                    .map_err(|e| e.0.to_string())?;
                Some(Errand::new(
                    // Not from the block, since that of the genesis doesn't say it.
                    parent_hash(&step),
                    attributes,
                    start,
                    s.slot_duration_ms,
                ))
            }
            None => None,
        };
        self.ready = Some(Ready {
            slot,
            parent,
            s,
            state,
            applied,
            parent_requests,
            proposer,
            errand,
            built: None,
        });
        Ok(())
    }

    /// Makes the block of a slot that builds on the head. Waits for its payload, if that
    /// isn't there yet.
    pub fn new_block(
        &mut self,
        node: &mut Node,
        slot: u64,
        randao: &Signature,
        graffiti: &Root,
    ) -> Result<NewBlock, Refusal> {
        self.looked = None;
        self.make_ready(node, slot).map_err(Refusal::Failed)?;
        let Some(ready) = &mut self.ready else {
            return Err(Refusal::Failed("there is no state".to_string()));
        };
        if ready.errand.is_none() {
            let proposer = ready.proposer;
            return Err(Refusal::Bad(format!(
                "nobody has said who gets the fees of validator {proposer}'s blocks"
            )));
        }
        ready.fetch(node)?;
        let Some(built) = &ready.built else {
            return Err(Refusal::Failed("there is no payload".to_string()));
        };
        if !ready.s.has(Fork::Fulu) && !built.blobs.blobs.is_empty() {
            // Said before anything is signed, so that the client can ask another node.
            return Err(Refusal::Failed(
                "blobs from before Fulu aren't published here".to_string(),
            ));
        }
        let failed = |invalid: transition::Invalid| Refusal::Failed(invalid.0.to_string());
        let shared = &mut node.store.shared;
        let mut step = Step::new(&ready.s, &mut ready.applied, shared);
        let contents = self.pools.choose(&mut step).map_err(failed)?;
        let wish = Wish {
            randao_reveal: *randao,
            graffiti: *graffiti,
            eth1_data: None,
            deposits: Vec::new(),
            parent_requests: ready.parent_requests.clone(),
        };
        let made = make_block(&ready.s, &ready.state, shared, &wish, contents, Some(built))
            .map_err(failed)?;
        let root = made.block.root(&ready.s);
        self.made = Some(root);
        if let Some(envelope) = &made.envelope {
            let hash = block_hash(
                &ready.s,
                &envelope.payload,
                &envelope.parent_beacon_block_root,
                &envelope.execution_requests,
            );
            if hash != envelope.payload.block_hash {
                // Nobody would take it.
                return Err(Refusal::Failed(
                    "the execution client's payload has another hash".to_string(),
                ));
            }
            if self.drafts.len() >= MOST_DRAFTS {
                self.drafts.remove(0);
            }
            self.drafts.push(Draft {
                slot,
                root,
                envelope: envelope.clone(),
                blobs: built.blobs.clone(),
            });
        }
        Ok(NewBlock {
            fork: ready.s.fork,
            block: made.block,
            proofs: built.blobs.proofs.clone(),
            blobs: built.blobs.blobs.clone(),
            payload_value: built.value,
            envelope: made.envelope,
        })
    }
}

/// The head with the status of its payload.
pub fn head_node(node: &mut Node) -> Result<fork_choice::Node, String> {
    let head = node.store.head().map_err(|e| e.0.to_string())?;
    let place = node.store.find(&node.head);
    if place == Some(head.place) {
        return Ok(head);
    }
    // The execution client hasn't heard of the new head, so the old one counts.
    let Some(place) = place else {
        return Err("there is no head".to_string());
    };
    let entry = node.store.entry(place).map_err(|e| e.0.to_string())?;
    let status = if !entry.has_late_payload() {
        PayloadStatus::Pending
    } else if node.store.has_payload(place) {
        PayloadStatus::Full
    } else {
        PayloadStatus::Empty
    };
    Ok(fork_choice::Node { place, status })
}

/// When a slot starts, in milliseconds since 1970.
pub fn start_of(node: &Node, slot: u64) -> u64 {
    slot.saturating_mul(node.settings.spec.slot_duration_ms)
        .saturating_add(node.store.genesis_time_ms)
}

impl Ready {
    /// What there is to do for the payload, if it isn't here.
    fn next(&self) -> Option<Next> {
        match (&self.built, &self.errand) {
            (None, Some(errand)) => Some(errand.next(milliseconds())),
            _ => None,
        }
    }

    /// Has the execution client begin with the payload.
    fn order(&mut self, node: &mut Node) {
        let Some(errand) = &mut self.errand else {
            return;
        };
        let answer = node.order_payload(&self.s, &errand.parent_hash, &errand.attributes);
        match answer {
            Ok(Some(id)) => errand.ordered(milliseconds(), id),
            Ok(None) => errand.failed(milliseconds(), true),
            Err(reason) => {
                log(&format!("No payload is built: {reason}"));
                errand.failed(milliseconds(), false);
            }
        }
    }

    /// Waits until the payload is here, or it's too late.
    fn fetch(&mut self, node: &mut Node) -> Result<(), Refusal> {
        while let Some(next) = self.next() {
            match next {
                Next::Wait(time) => pause(time.clamp(1, LOOK_MS)),
                Next::Order => self.order(node),
                Next::Fetch(id) => match node.fetch_payload(&self.s, &id) {
                    Ok(built) => self.built = Some(built),
                    Err(reason) => {
                        log(&format!("No payload came: {reason}"));
                        if let Some(errand) = &mut self.errand {
                            // The code of the Engine API for a payload that isn't known.
                            errand.failed(milliseconds(), reason.contains("-38001"));
                        }
                    }
                },
                Next::GiveUp => {
                    return Err(Refusal::Failed("there was no payload in time".to_string()));
                }
            }
        }
        Ok(())
    }
}
