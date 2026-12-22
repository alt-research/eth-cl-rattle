// What this node does for the validators that work through it: it keeps what blocks are made
// from, has the execution client build a payload in time, and makes the block.
//
// From Gloas on, a block's payload is signed and published after it, so the payloads of the
// last blocks are kept here until then. The desk also notes when each payload came, for the
// committees that have to say so.
//
// Up to Fulu, a builder can bid for a block's payload, as `builders` says.

use crate::builders::Builders;
use crate::clock::{milliseconds, pause};
use crate::direct::Direct;
use crate::node::{Node, log};
use beacon_api::{NewBlock, Refusal, SyncWish, Wishes};
use builder::{Breaker, Choice, Expected, Wei, check_bid, choose};
use engine::{BlobsBundle, BuiltPayload};
use follow::Block;
use fork_choice::PayloadStatus;
use gossip::Gate;
use payload_hash::block_hash;
use pools::{Bids, Contents, Pools};
use produce::{
    Errand, Next, Offer, Wish, make_blinded_block, make_block, make_block_with_bid, parent_hash,
    payload_attributes,
};
use sidecars::Custody;
use table::Table;
use transition::Step;
use transition::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use types::SignedExecutionPayloadBid;
use types::builder::SignedBuilderBid;
use types::network::{
    PayloadAttestationMessage, SignedProposerPreferences, SingleAttestation,
    SyncCommitteeContribution, SyncCommitteeMessage,
};
use types::{
    Address, Attestation, BeaconState, ExecutionPayload, ExecutionPayloadEnvelope,
    ExecutionRequests, Fork, Root, Seq, Signature, Spec, Ssz,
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
    /// The builder that bids for payloads, if there is one.
    pub builders: Option<Builders>,
    /// The builders that the node asks itself, from Gloas on, if it has couriers for them.
    pub direct: Option<Direct>,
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
            builders: None,
            direct: None,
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
        if let Some(builders) = &mut self.builders {
            builders.on_slot(slot);
        }
        if let Some(direct) = &mut self.direct {
            direct.hear();
        }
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

    /// Keeps the bid of a builder, if it is the best one so far for its slot and parent.
    pub fn keep_bid(&mut self, bid: &SignedExecutionPayloadBid) {
        if self.is_open {
            self.pools.bids.add(bid);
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
    /// isn't there yet. Up to Fulu, a builder's payload can win, and then the block is blinded.
    pub fn new_block(
        &mut self,
        node: &mut Node,
        slot: u64,
        randao: &Signature,
        graffiti: &Root,
        wishes: &Wishes,
    ) -> Result<NewBlock, Refusal> {
        if self
            .builders
            .as_ref()
            .is_some_and(|builders| builders.has_signed_other(slot, None))
        {
            return Err(Refusal::Bad(format!(
                "a blinded block of slot {slot} is signed, and a second block would be slashable"
            )));
        }
        self.looked = None;
        self.make_ready(node, slot).map_err(Refusal::Failed)?;
        if let Some(ready) = &self.ready
            && ready.errand.is_none()
        {
            let proposer = ready.proposer;
            return Err(Refusal::Bad(format!(
                "nobody has said who gets the fees of validator {proposer}'s blocks"
            )));
        }
        let base = self.base(node, slot).map_err(Refusal::Failed)?;
        let recent = recent_slots(node, base, slot);
        // The builder works on its bid while the execution client finishes the payload.
        let asked = self.ask_builder(node, slot, wishes, &recent);
        let Some(ready) = &mut self.ready else {
            return Err(Refusal::Failed("there is no state".to_string()));
        };
        let local = ready.fetch(node);
        let bid = match (asked, &mut self.builders) {
            (Some((asked, expected)), Some(builders)) => {
                good_bid(builders, &ready.s, slot, asked, &expected)
            }
            _ => None,
        };
        let choice = match (&bid, &ready.built) {
            (None, _) => Choice::Local,
            (Some(_), None) => Choice::Builder,
            (Some(bid), Some(built)) => choose(
                &Wei::from_be(&built.value),
                &Wei::from_le(&bid.message.value),
                wishes.boost_factor,
                built.should_override_builder,
            ),
        };
        if bid.is_some() && choice == Choice::Local {
            log(&format!(
                "The node's own payload for slot {slot} is worth more than the builder's"
            ));
        }
        // From Gloas on, builders bid over the gossip.
        let late = if ready.s.has(Fork::Gloas) && wishes.boost_factor > 0 {
            let epoch = node.store.epoch_of(slot);
            let unfinalized = epoch.saturating_sub(node.store.finalized.epoch);
            late_bid(&self.pools.bids, ready, slot, wishes, &recent, unfinalized)
        } else {
            None
        };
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
        if let (Choice::Builder, Some(bid)) = (choice, &bid) {
            match blinded_block(ready, shared, &wish, contents.clone(), bid) {
                Ok(new) => return Ok(new),
                // Any doubt means the node's own payload.
                Err(reason) => log(&format!(
                    "The builder's payload can't go into the block of slot {slot}: {}",
                    reason.0
                )),
            }
        }
        if let Some(bid) = &late {
            match bid_block(ready, shared, &wish, contents.clone(), bid) {
                Ok(new) => {
                    self.made = Some(new.block.root(&ready.s));
                    return Ok(new);
                }
                Err(reason) => log(&format!(
                    "The builder's bid can't go into the block of slot {slot}: {}",
                    reason.0
                )),
            }
        }
        local?;
        let Some(built) = &ready.built else {
            return Err(Refusal::Failed("there is no payload".to_string()));
        };
        if !ready.s.has(Fork::Fulu) && !built.blobs.blobs.is_empty() {
            // Said before anything is signed, so that the client can ask another node.
            return Err(Refusal::Failed(
                "blobs from before Fulu aren't published here".to_string(),
            ));
        }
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
            blinded: None,
        })
    }

    /// Asks the builder for a bid, if it may bid for the block that is ready. Gives until when
    /// the bid may come, and what it has to be.
    fn ask_builder(
        &mut self,
        node: &mut Node,
        slot: u64,
        wishes: &Wishes,
        recent: &[builder::Slot],
    ) -> Option<((u64, u64), Expected)> {
        let ready = self.ready.as_ref()?;
        let s = &ready.s;
        if self.builders.is_none()
            || !s.has(Fork::Bellatrix)
            || s.has(Fork::Gloas)
            || wishes.boost_factor == 0
        {
            return None;
        }
        let errand = ready.errand.as_ref()?;
        let state = &ready.state;
        let parent = &state.latest_execution_payload_header;
        if parent.block_hash == [0; 32] {
            // Payloads haven't begun.
            return None;
        }
        let pubkey = state.validators.get(ready.proposer as usize)?.pubkey;
        let epoch = node.store.epoch_of(slot);
        let unfinalized = epoch.saturating_sub(node.store.finalized.epoch);
        let start = start_of(node, slot);
        let builders = self.builders.as_mut()?;
        let Some(registration) = builders.registry.of(&pubkey).copied() else {
            log(&format!(
                "No bid is asked for slot {slot}: its proposer isn't registered with the builder"
            ));
            return None;
        };
        let asked = builders
            .can_bid(recent, s.slots_per_epoch, unfinalized)
            .and_then(|()| builders.ask_header(slot, &errand.parent_hash, &pubkey, start));
        let asked = match asked {
            Ok(asked) => asked,
            Err(reason) => {
                log(&format!("No bid is asked for slot {slot}: {reason}"));
                return None;
            }
        };
        let mut payload = ExecutionPayload::zero(s);
        payload.withdrawals = Seq::new(errand.attributes.withdrawals.clone());
        let expected = Expected {
            fork: s.fork,
            parent_hash: errand.parent_hash,
            prev_randao: errand.attributes.prev_randao,
            timestamp: errand.attributes.timestamp,
            block_number: parent.block_number.saturating_add(1),
            withdrawals_root: payload.withdrawals.root(s),
            parent_gas_limit: parent.gas_limit,
            max_blobs: s.max_blobs(epoch),
            registration,
            relay_pubkey: builders.relay.pubkey,
            min_value: Wei::from_gwei(wishes.min_bid),
        };
        Some((asked, expected))
    }
}

/// The bid that was asked for, if it came in time and can go into the block.
fn good_bid(
    builders: &mut Builders,
    s: &Spec,
    slot: u64,
    (until, number): (u64, u64),
    expected: &Expected,
) -> Option<SignedBuilderBid> {
    let bid = match builders.bid(s, number, until) {
        Ok(Some(bid)) => bid,
        Ok(None) => {
            log(&format!("The builder has no bid for slot {slot}"));
            return None;
        }
        Err(reason) => {
            log(&format!("No bid came for slot {slot}: {reason}"));
            return None;
        }
    };
    if let Err(reason) = check_bid(s, &bid, expected) {
        log(&format!(
            "The builder's bid for slot {slot} is refused: {reason}"
        ));
        return None;
    }
    if !s.has(Fork::Fulu) && !bid.message.blob_kzg_commitments.is_empty() {
        log(&format!(
            "The builder's bid for slot {slot} is refused: blobs from before Fulu aren't published here"
        ));
        return None;
    }
    Some(bid)
}

/// The block with a builder's payload, blinded.
fn blinded_block(
    ready: &Ready,
    shared: &mut transition::Shared,
    wish: &Wish,
    contents: Contents,
    bid: &SignedBuilderBid,
) -> Result<NewBlock, transition::Invalid> {
    let offer = Offer {
        header: bid.message.header.clone(),
        commitments: bid.message.blob_kzg_commitments.to_vec(),
        requests: bid.message.execution_requests.clone(),
    };
    let (blinded, made) =
        make_blinded_block(&ready.s, &ready.state, shared, wish, contents, &offer)?;
    // The bid has the lowest byte first.
    let mut value = bid.message.value;
    value.reverse();
    let hash = json::to_hex(&offer.header.block_hash);
    log(&format!(
        "The block of slot {} has the builder's payload {hash}",
        blinded.slot
    ));
    Ok(NewBlock {
        fork: ready.s.fork,
        // It only stands in for the builder's payload, and is never signed.
        block: made.block,
        proofs: Vec::new(),
        blobs: Vec::new(),
        payload_value: value,
        envelope: None,
        blinded: Some(blinded),
    })
}

/// The best bid that builders have sent for the block that is ready, if it may go into the
/// block and is worth more than the node's own payload. From Gloas on.
fn late_bid(
    bids: &Bids,
    ready: &Ready,
    slot: u64,
    wishes: &Wishes,
    recent: &[builder::Slot],
    unfinalized: u64,
) -> Option<SignedExecutionPayloadBid> {
    let errand = ready.errand.as_ref()?;
    let parent_root = ready.state.latest_block_header.root(&ready.s);
    let bid = bids.best(slot, &errand.parent_hash, &parent_root)?.clone();
    let refuse = |reason: &str| {
        log(&format!(
            "The best bid for slot {slot}, of builder {}, is refused: {reason}",
            bid.message.builder_index
        ));
        None
    };
    if bid.message.value < wishes.min_bid {
        return refuse("it is less than the validator wants");
    }
    if bid.message.fee_recipient != errand.attributes.suggested_fee_recipient {
        return refuse("it pays someone else than the validator wants");
    }
    let s = &ready.s;
    if let Some(reason) = Breaker::new().trips(recent, s.slots_per_epoch, unfinalized) {
        return refuse(reason);
    }
    let value = Wei::from_gwei(bid.message.value);
    if let Some(built) = &ready.built
        && choose(
            &Wei::from_be(&built.value),
            &value,
            wishes.boost_factor,
            built.should_override_builder,
        ) == Choice::Local
    {
        return refuse("the node's own payload is worth more");
    }
    Some(bid)
}

/// The block with the bid of a builder, who publishes the payload after it. From Gloas on.
fn bid_block(
    ready: &Ready,
    shared: &mut transition::Shared,
    wish: &Wish,
    contents: Contents,
    bid: &SignedExecutionPayloadBid,
) -> Result<NewBlock, transition::Invalid> {
    let made = make_block_with_bid(&ready.s, &ready.state, shared, wish, contents, bid)?;
    let mut value = Wei::from_gwei(bid.message.value).to_le();
    value.reverse();
    log(&format!(
        "The block of slot {} has the bid of builder {}, of {} Gwei",
        bid.message.slot, bid.message.builder_index, bid.message.value
    ));
    Ok(NewBlock {
        fork: ready.s.fork,
        block: made.block,
        proofs: Vec::new(),
        blobs: Vec::new(),
        payload_value: value,
        envelope: None,
        blinded: None,
    })
}

/// Which of the slots before this one have blocks in the chain of the block that it builds on,
/// the latest first, for an epoch. From Gloas on, a block whose payload never came counts as missed, unless it is
/// the last one, whose payload can still come.
pub fn recent_slots(
    node: &Node,
    (parent, status): (Root, PayloadStatus),
    slot: u64,
) -> Vec<builder::Slot> {
    let store = &node.store;
    let Some(place) = store.find(&parent) else {
        return Vec::new();
    };
    let parent = fork_choice::Node { place, status };
    let mut recent = Vec::new();
    let mut at = slot;
    for _ in 0..store.s.slots_per_epoch {
        if at == 0 {
            break;
        }
        at = at.saturating_sub(1);
        let found = store.ancestor(parent, at);
        let entry = found.and_then(|node| store.entries.get(node.place).map(|e| (node, e)));
        recent.push(match entry {
            Some((node, entry)) if entry.slot == at => {
                if entry.has_late_payload()
                    && at.saturating_add(1) < slot
                    && !store.has_payload(node.place)
                {
                    builder::Slot::Withheld
                } else {
                    builder::Slot::Filled
                }
            }
            _ => builder::Slot::Missed,
        });
    }
    recent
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
