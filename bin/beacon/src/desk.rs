// What this node does for the validators that work through it: it keeps what blocks are made
// from, has the execution client build a payload in time, and makes the block.
//
// From Gloas on, a block's payload is signed and published after it, so the payloads of the
// last blocks are kept here until then. The desk also notes when each payload came, for the
// committees that have to say so.
//
// Up to Fulu, a builder can bid for a block's payload, as `builders` says. From Gloas on,
// builders bid by gossip, and those that the validator names are asked here, as `direct` says.
// The request for the block then waits for their bids, while the chain goes on.

use crate::builders::Builders;
use crate::clock::{milliseconds, pause};
use crate::direct::Direct;
use crate::node::{Node, log};
use crate::splitter::Splitting;
use crate::telling::Teller;
use beacon_api::{NewBlock, NextPayload, Refusal, SyncWish, Wishes};
use bls::Signature;
use builder::{
    BID_MS, Breaker, BuilderUrl, Choice, Expected, Wei, beats_local, bid_total, check_bid, choose,
    gas_limit_towards, read_direct_bid, weight,
};
use engine::{BlobsBundle, BuiltPayload};
use follow::Block;
use fork_choice::PayloadStatus;
use gossip::Gate;
use payload_hash::block_hash;
use pools::{Bids, Contents, Pools};
use produce::{
    Errand, Next, Offer, Wish, check_reveal, make_blinded_block, make_block, make_block_with_bid,
    parent_hash, payload_attributes,
};
use sidecars::Custody;
use table::Table;
use transition::Step;
use transition::constants::{
    INFINITY_SIGNATURE, PAYLOAD_BUILDER_VERSION, SYNC_COMMITTEE_SUBNET_COUNT,
};
use types::SignedExecutionPayloadBid;
use types::builder::{BuilderEntry, SignedBuilderBid};
use types::network::{
    PayloadAttestationMessage, SignedProposerPreferences, SingleAttestation,
    SyncCommitteeContribution, SyncCommitteeMessage,
};
use types::{
    Address, Attestation, BeaconState, ExecutionPayload, ExecutionPayloadEnvelope,
    ExecutionRequests, Fork, Reveal, Root, Seq, Spec, Ssz,
};

/// For how many slots before a vote its subnet is joined, so that others know it by then.
const EARLY_SLOTS: u64 = 2;

/// For how many epochs a validator counts for custody after it was last heard of. Validator
/// clients say who they are in each epoch.
const ATTACHED_EPOCHS: u64 = 3;

/// For how many epochs a validator's fee recipient is kept after it was last told, as Teku
/// does. Validator clients tell it in each epoch, and one that has gone elsewhere proposes
/// here no more.
const PREPARED_EPOCHS: u64 = 3;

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
    pub slot: u64,
    /// The block that it builds on.
    pub parent: Root,
    s: Spec,
    pub state: BeaconState,
    /// The same state, but from Gloas on it knows the parent's payload if the block builds on
    /// that. The pools need it like this.
    applied: BeaconState,
    /// What the parent's payload requested, from Gloas on, if the block builds on that.
    parent_requests: Option<ExecutionRequests>,
    proposer: u64,
    /// `None` if nobody has said who gets the fees.
    pub errand: Option<Errand>,
    /// Whether the Beacon API's clients have heard of that.
    is_told: bool,
    built: Option<BuiltPayload>,
    parent_gas_limit: u64,
}

/// The bids that the builders of a block's proposer were asked for, from Gloas on.
struct Asking {
    /// What the request for the block is asked again with.
    ticket: u64,
    slot: u64,
    parent: Root,
    /// Each builder's errand, address, and what the validator wants of it.
    asked: Vec<(u64, BuilderUrl, BuilderEntry)>,
    /// In milliseconds since 1970: the bids that haven't come by then don't count.
    deadline_ms: u64,
}

/// A bid of a builder that was asked here, which may go into the block.
struct DirectBid {
    bid: SignedExecutionPayloadBid,
    url: BuilderUrl,
    /// In Gwei, with the payment outside the chain, as far as it counts.
    total: u64,
    boost_factor: u64,
}

pub struct Desk {
    pub pools: Pools,
    /// The validators that work through this node, for the custody of columns.
    pub custody: Custody,
    /// Whether any validator works through this node. If not, nothing is collected.
    is_open: bool,
    /// Who gets the fees of a validator's blocks, and the epoch in which that was told last.
    recipients: Table<u64, (Address, u64)>,
    /// The epoch in which the recipients that weren't told for a while were forgotten.
    forgot_in: u64,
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
    /// The thread that makes the columns of these blocks and payloads, if there is one.
    pub splitting: Option<Splitting>,
    arrivals: Table<Root, Arrival>,
    /// By the slot and the root that they depend on.
    preferences: Table<(u64, Root), SignedProposerPreferences>,
    /// When it was looked up last what a block after this head builds on, for which slot.
    pub looked: Option<(u64, Root, u64, (Root, PayloadStatus))>,
    /// The slot and the head for which its proposer was looked up last.
    asked: Option<(u64, Root)>,
    /// Whether the next slot's proposer is known and doesn't work through this node.
    is_foreign: bool,
    /// The builder that bids for payloads, if there is one.
    pub builders: Option<Builders>,
    /// The builders that the node asks itself, from Gloas on, if it has couriers for them.
    pub direct: Option<Direct>,
    asking: Option<Asking>,
    /// The last block that took the bid of a builder that was asked here, and its address,
    /// which gets the block once it is signed.
    pub won: Option<(Root, BuilderUrl)>,
    /// How long before its slot a block may be asked for, in milliseconds, if not as long as
    /// clocks may differ. Some tests ask a slot early.
    pub(crate) early_ms: Option<u64>,
}

impl Desk {
    pub fn new() -> Desk {
        Desk {
            pools: Pools::new(),
            custody: Custody::new(0),
            is_open: false,
            recipients: Table::new(),
            forgot_in: 0,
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
            splitting: None,
            arrivals: Table::new(),
            preferences: Table::new(),
            looked: None,
            asked: None,
            is_foreign: false,
            builders: None,
            direct: None,
            asking: None,
            won: None,
            early_ms: None,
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

    /// Notes who gets the fees of a validator's blocks, as told in an epoch.
    pub fn pay(&mut self, validator: u64, recipient: Address, epoch: u64) {
        let known = self.recipients.get(&validator).map(|(address, _)| *address);
        self.recipients.insert(validator, (recipient, epoch));
        if known != Some(recipient) {
            // It can be the next one's.
            self.ready = None;
            self.failed = None;
            self.asked = None;
        }
    }

    /// Once in an epoch, forgets the recipients that weren't told for a while.
    pub fn forget_recipients(&mut self, epoch: u64) {
        if self.forgot_in == epoch {
            return;
        }
        self.forgot_in = epoch;
        let since = epoch.saturating_sub(PREPARED_EPOCHS);
        self.recipients.retain(|_, (_, told)| *told >= since);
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
            // A request for a block that nobody asks for again.
            if let Some(asking) = self.asking.take_if(|asking| asking.slot < slot) {
                for (number, _, _) in asking.asked {
                    direct.forget(number);
                }
            }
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
    // aggregate has less, which is no reason to refuse the message. `known` is the signature if
    // it was decoded before.

    pub fn keep_vote(
        &mut self,
        gate: &mut Gate,
        vote: &SingleAttestation,
        known: Option<Signature>,
    ) {
        if self.is_open {
            let pools = &mut self.pools;
            let _ = gate.at_duties(vote.data.target.epoch, |step| {
                Ok(pools.add_vote(step, vote, known).is_ok())
            });
        }
    }

    pub fn keep_aggregate(
        &mut self,
        gate: &mut Gate,
        aggregate: &Attestation,
        known: Option<Signature>,
    ) {
        if self.is_open {
            let votes = &mut self.pools.attestations;
            let _ = gate.at_duties(aggregate.data.target.epoch, |step| {
                Ok(votes.add(step, aggregate, known).is_ok())
            });
        }
    }

    pub fn keep_sync(
        &mut self,
        gate: &mut Gate,
        message: &SyncCommitteeMessage,
        subnet: u64,
        known: Option<Signature>,
    ) {
        if self.is_open {
            let sync = &mut self.pools.sync;
            let _ = gate.at_head(|step| Ok(sync.add_message(step, message, subnet, known).is_ok()));
        }
    }

    pub fn keep_contribution(
        &mut self,
        s: &Spec,
        contribution: &SyncCommitteeContribution,
        known: Option<Signature>,
    ) {
        if self.is_open {
            let _ = self.pools.sync.add_contribution(s, contribution, known);
        }
    }

    pub fn keep_payload_vote(
        &mut self,
        gate: &mut Gate,
        message: &PayloadAttestationMessage,
        known: Option<Signature>,
    ) {
        if self.is_open {
            let votes = &mut self.pools.payloads;
            let _ = gate.at_head(|step| Ok(votes.add(step, message, known).is_ok()));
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
        }
    }

    /// Notes that a proposer works through this node, as its preferences were handed in here. From
    /// Gloas on, a validator client may send nothing else, so they keep it known. They are for
    /// one slot: who gets the fees of the others stays as it was told.
    pub fn note_own_preferences(&mut self, signed: &SignedProposerPreferences, epoch: u64) {
        let wanted = &signed.message;
        let known = self.recipients.get(&wanted.validator_index);
        let recipient = known
            .map(|(address, _)| *address)
            .unwrap_or(wanted.fee_recipient);
        self.pay(wanted.validator_index, recipient, epoch);
    }

    /// Whether a validator proposes through this node.
    pub fn is_own(&self, validator: u64) -> bool {
        self.recipients.contains(&validator)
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

    /// Notes that a block's payload has come, whatever is in it. Gives whether that is new.
    pub fn see_payload(&mut self, slot: u64, root: &Root, time_ms: u64) -> bool {
        let mut arrival = self.arrival(slot, root);
        let is_new = arrival.payload_ms.is_none();
        if is_new {
            arrival.payload_ms = Some(time_ms);
            self.arrivals.insert(*root, arrival);
        }
        is_new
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
        self.forget_recipients(node.store.current_epoch());
        self.look_at_head(node);
        self.look_for_proposer(node);
        if self.recipients.is_empty()
            || self.is_foreign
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
        // If there was no block for some epochs, it can take a while until the state is here.
        let is_ready = self.ready.as_ref().is_some_and(|ready| ready.slot == slot);
        if !is_ready && node.awaits_state(slot) {
            return;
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

    /// Tells the Beacon API's clients what the next payload is built from, if that is new.
    pub fn tell(&mut self, node: &Node, teller: &Teller) {
        let Some(ready) = &mut self.ready else {
            return;
        };
        let Some(errand) = &ready.errand else {
            return;
        };
        if ready.is_told {
            return;
        }
        ready.is_told = true;
        let attributes = &errand.attributes;
        teller.payload_attributes(&ready.s, || NextPayload {
            slot: ready.slot,
            proposer: ready.proposer,
            parent_root: ready.parent,
            parent_number: ready.state.latest_execution_payload_header.block_number,
            parent_hash: errand.parent_hash,
            safe_hash: node.payload_of(&node.store.justified.root),
            finalized_hash: node.payload_of(&node.store.finalized.root),
            timestamp: attributes.timestamp,
            prev_randao: attributes.prev_randao,
            fee_recipient: attributes.suggested_fee_recipient,
            withdrawals: &attributes.withdrawals,
            target_gas_limit: attributes.target_gas_limit,
        });
    }

    /// Tells the node whether the next slot's proposer is one of ours. From Fulu on, the
    /// head's state knows that.
    fn look_for_proposer(&mut self, node: &mut Node) {
        let slot = node.store.current_slot().saturating_add(1);
        if self.asked == Some((slot, node.head)) || !node.spec_at(slot).has(Fork::Fulu) {
            return;
        }
        self.asked = Some((slot, node.head));
        self.is_foreign = false;
        let Some(place) = node.store.find(&node.head) else {
            return;
        };
        let is_izar = node.spec_at(slot).has(Fork::Izar);
        let answer = node.store.at_block(place, |step| {
            // Izar draws the proposers again when it starts.
            let is_known = step.s.has(Fork::Izar) || !is_izar;
            is_known.then(|| step.proposer_at(slot))
        });
        let is_own = match answer {
            // The preferences of all proposers come by gossip, so they don't say it.
            Ok(Some(Ok(proposer))) => {
                let is_own = self.is_own(proposer);
                self.is_foreign = !is_own;
                is_own
            }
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
        let recipient = self.recipients.get(&proposer).map(|(address, _)| *address);
        (recipient, None)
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
        // The start of an epoch takes long, so it is made once for all that need it.
        let per_epoch = node.settings.spec.slots_per_epoch;
        let is_next = slot == node.store.current_slot().saturating_add(1);
        if is_next && slot.checked_rem(per_epoch) == Some(0) && parent == node.head {
            node.prepare_epoch()
                .map_err(|invalid| invalid.0.to_string())?;
        }
        let start = start_of(node, slot);
        let store = &mut node.store;
        let Some(place) = store.find(&parent) else {
            return Err("there is no head".to_string());
        };
        // That of the payload that the block builds on. Without the parent's own, it is the
        // last one before, as gossip checks bids.
        let built_on = if is_full {
            Some(place)
        } else {
            store.last_payload_before(place)
        };
        let parent_gas_limit = store.gas_limit(built_on.unwrap_or(place)).unwrap_or(0);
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
        let (fork, mut state, _) = node.own_state_before(&parent, slot)?;
        let store = &mut node.store;
        let s = store.s.at(fork);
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
            is_told: false,
            built: None,
            parent_gas_limit,
        });
        Ok(())
    }

    /// Makes the block of a slot that builds on the head. Waits for its payload, if that
    /// isn't there yet. Up to Fulu, a builder's payload can win, and then the block is blinded.
    pub fn new_block(
        &mut self,
        node: &mut Node,
        slot: u64,
        reveal: Reveal,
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
        // From the last third of a slot on, the payload for the next one is on its way. The slot's
        // own can't come in time any more, so a late request doesn't take its place.
        if self.ready.as_ref().is_some_and(|ready| ready.slot > slot) {
            return Err(Refusal::Bad(format!(
                "it is too late for a block of slot {slot}"
            )));
        }
        // A block without a reveal only shows what it would be, and nobody can sign it. It
        // leaves nothing here, so that it takes the place of no block that will be signed.
        let is_sample =
            matches!(&reveal, Reveal::Signature(signature) if *signature == INFINITY_SIGNATURE);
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
        // Before anything is waited for, and before a builder is asked: only the proposer can
        // make the node do that.
        if let Some(ready) = &self.ready {
            check_reveal(&ready.s, &ready.state, &mut node.store.shared, &reveal)
                .map_err(|invalid| Refusal::Failed(invalid.0.to_string()))?;
        }
        let base = self.base(node, slot).map_err(Refusal::Failed)?;
        let recent = recent_slots(node, base, slot);
        // The builder works on its bid while the execution client finishes the payload.
        let asked = self.ask_builder(node, slot, wishes, &recent);
        // A sample would take the bids of the proposer's own request, which may still wait.
        let ticket = if is_sample {
            None
        } else {
            self.ask_direct(node, slot, wishes)
        };
        let Some(ready) = &mut self.ready else {
            return Err(Refusal::Failed("there is no state".to_string()));
        };
        let local = ready.fetch(node);
        // The request is asked again until the builders have answered, or it is too late.
        if let (Some(ticket), Some(direct), Some(asking)) = (ticket, &mut self.direct, &self.asking)
        {
            let numbers: Vec<u64> = asking.asked.iter().map(|(number, _, _)| *number).collect();
            if milliseconds() < asking.deadline_ms && !direct.has_answers(&numbers) {
                return Err(Refusal::Later(ticket));
            }
        }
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
        let epoch = node.store.epoch_of(slot);
        let unfinalized = epoch.saturating_sub(node.store.finalized.epoch);
        let late = if ready.s.has(Fork::Gloas) && wishes.boost_factor > 0 {
            late_bid(&self.pools.bids, ready, slot, wishes, &recent, unfinalized)
        } else {
            None
        };
        let failed = |invalid: transition::Invalid| Refusal::Failed(invalid.0.to_string());
        let shared = &mut node.store.shared;
        let asking = match ticket {
            Some(_) => self.asking.take(),
            None => None,
        };
        let direct = match (asking, &mut self.direct) {
            (Some(asking), Some(direct)) => {
                best_direct(direct, asking, ready, shared, slot, &recent, unfinalized)
            }
            _ => None,
        };
        // First the bid that pays most, as its boost factor weighs it, of gossip's and of the
        // builders that were asked here. Gossip's wins a tie.
        let mut bids = Vec::new();
        if let Some(bid) = late {
            let value = bid.message.value;
            bids.push((bid, None, value, weight(value, wishes.boost_factor)));
        }
        if let Some(found) = direct {
            let weighed = weight(found.total, found.boost_factor);
            let is_first = bids.first().is_none_or(|first| first.3 < weighed);
            let place = if is_first { 0 } else { bids.len() };
            let candidate = (found.bid, Some(found.url), found.total, weighed);
            bids.insert(place, candidate);
        }
        let mut step = Step::new(&ready.s, &mut ready.applied, shared);
        let contents = self.pools.choose(&mut step).map_err(failed)?;
        let wish = Wish {
            reveal,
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
        for (bid, url, total, _) in &bids {
            match bid_block(ready, shared, &wish, contents.clone(), bid, *total) {
                Ok(mut new) => {
                    let root = new.block.root(&ready.s);
                    if !is_sample {
                        self.made = Some(root);
                    }
                    if let Some(url) = url {
                        new.builder_url = Some(url.text.clone());
                        if !is_sample {
                            self.won = Some((root, url.clone()));
                        }
                    }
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
            return Err(Refusal::Bad(
                "blobs from before Fulu aren't published here".to_string(),
            ));
        }
        let made = make_block(&ready.s, &ready.state, shared, &wish, contents, Some(built))
            .map_err(failed)?;
        let root = made.block.root(&ready.s);
        if !is_sample {
            self.made = Some(root);
        }
        if let Some(splitting) = &self.splitting
            && !built.blobs.blobs.is_empty()
            && !is_sample
        {
            // There is time for it until the block is signed.
            splitting.begin(root, &built.blobs.blobs);
        }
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
            if !is_sample {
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
        }
        Ok(NewBlock {
            fork: ready.s.fork,
            block: made.block,
            proofs: built.blobs.proofs.clone(),
            blobs: built.blobs.blobs.clone(),
            payload_value: built.value,
            envelope: made.envelope,
            blinded: None,
            builder_url: None,
        })
    }

    /// Asks the builders that the validator names for bids, from Gloas on, if it hasn't for
    /// this request already. Gives the ticket of the request while their bids are awaited.
    /// A request that was asked before, but for another block, gets no bids of them.
    fn ask_direct(&mut self, node: &Node, slot: u64, wishes: &Wishes) -> Option<u64> {
        let ready = self.ready.as_ref()?;
        let direct = self.direct.as_mut()?;
        let forget = |direct: &mut Direct, asking: Asking| {
            for (number, _, _) in asking.asked {
                direct.forget(number);
            }
        };
        if let Some(asking) = self
            .asking
            .take_if(|asking| wishes.ticket == Some(asking.ticket))
        {
            if asking.slot == slot && asking.parent == ready.parent {
                let ticket = asking.ticket;
                self.asking = Some(asking);
                return Some(ticket);
            }
            // The head moved, and the bids are for another block.
            forget(direct, asking);
            return None;
        }
        // One that was asked before, but whose bids another request has taken over.
        if wishes.ticket.is_some() || wishes.builders.is_empty() || !ready.s.has(Fork::Gloas) {
            return None;
        }
        // From Izar on, they can't tell the validator by its signature any more.
        if ready.s.has(Fork::Izar) {
            return None;
        }
        let errand = ready.errand.as_ref()?;
        let now = milliseconds();
        // A block that is asked for so late has no time for builders.
        let late = start_of(node, slot).saturating_add(node.settings.spec.slot_duration_ms / 6);
        if now > late {
            log(&format!(
                "No builder is asked for a bid for slot {slot}: it is too late"
            ));
            return None;
        }
        let pubkey = ready.state.validators.get(ready.proposer as usize)?.pubkey;
        let parent_root = ready.state.latest_block_header.root(&ready.s);
        let deadline = now.saturating_add(BID_MS);
        let mut asked: Vec<(u64, BuilderUrl, BuilderEntry)> = Vec::new();
        for entry in &wishes.builders {
            let url = std::str::from_utf8(&entry.url)
                .map_err(|_| "its address isn't text".to_string())
                .and_then(BuilderUrl::parse);
            let refused = match (&url, &entry.auth.message) {
                (Err(reason), _) => Some(reason.clone()),
                (_, auth) if auth.slot != slot => Some(format!("it is for slot {}", auth.slot)),
                (_, auth) if auth.data.is_empty() => Some("it has no auth data".to_string()),
                (Ok(url), _) if asked.iter().any(|(_, known, _)| known == url) => {
                    Some("it is named twice".to_string())
                }
                _ => None,
            };
            if let Some(reason) = refused {
                log(&format!(
                    "A builder isn't asked for a bid for slot {slot}: {reason}"
                ));
                continue;
            }
            let Ok(url) = url else {
                continue;
            };
            let request = url.ask_bid(
                &ready.s,
                slot,
                &errand.parent_hash,
                &parent_root,
                &pubkey,
                &entry.auth,
                now,
                BID_MS,
            );
            match direct.ask(&url, request, deadline) {
                Some(number) => asked.push((number, url, entry.clone())),
                None => log(&format!(
                    "{} isn't asked for a bid: too many errands wait",
                    url.text
                )),
            }
        }
        if asked.is_empty() {
            return None;
        }
        // Another request's bids don't count any more.
        if let Some(old) = self.asking.take() {
            forget(direct, old);
        }
        let ticket = direct.ticket();
        self.asking = Some(Asking {
            ticket,
            slot,
            parent: ready.parent,
            asked,
            deadline_ms: deadline,
        });
        Some(ticket)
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
        builder_url: None,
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

/// The best of the bids that the builders of the block's proposer were asked for, if it may go
/// into the block and is worth more than the node's own payload. Each is checked as gossip
/// checks bids, against the state that the block starts from, and against what the validator
/// wants of its builder.
fn best_direct(
    direct: &mut Direct,
    asking: Asking,
    ready: &mut Ready,
    shared: &mut transition::Shared,
    slot: u64,
    recent: &[builder::Slot],
    unfinalized: u64,
) -> Option<DirectBid> {
    direct.hear();
    let mut best: Option<DirectBid> = None;
    for (number, url, entry) in asking.asked {
        let answer = direct.answer(number);
        direct.forget(number);
        let found = match answer {
            None => Err("it didn't answer in time".to_string()),
            Some(Err(reason)) => Err(reason),
            Some(Ok(answer)) => read_direct_bid(&ready.s, &answer),
        };
        let checked = match found {
            Ok(None) => {
                log(&format!("{} has no bid for slot {slot}", url.text));
                continue;
            }
            Ok(Some(bid)) => {
                check_direct(ready, shared, slot, &entry, &bid).map(|total| (bid, total))
            }
            Err(reason) => Err(reason),
        };
        let (bid, total) = match checked {
            Ok(checked) => checked,
            Err(reason) => {
                log(&format!(
                    "The bid of {} for slot {slot} is refused: {reason}",
                    url.text
                ));
                continue;
            }
        };
        let boost_factor = entry.builder_boost_factor;
        let is_better = best.as_ref().is_none_or(|known| {
            weight(known.total, known.boost_factor) < weight(total, boost_factor)
        });
        if is_better {
            best = Some(DirectBid {
                bid,
                url,
                total,
                boost_factor,
            });
        }
    }
    let found = best?;
    let refuse = |reason: &str| {
        log(&format!(
            "The best bid of the builders that were asked for slot {slot}, of {}, is refused: \
             {reason}",
            found.url.text
        ));
        None
    };
    if let Some(reason) = Breaker::new().trips(recent, ready.s.slots_per_epoch, unfinalized) {
        return refuse(reason);
    }
    // The node's own payload is weighed as 100, and wins a tie.
    if let Some(built) = &ready.built {
        if built.should_override_builder {
            return refuse("the execution client advises against builders");
        }
        if !beats_local(&Wei::from_be(&built.value), found.total, found.boost_factor) {
            return refuse("the node's own payload is worth more");
        }
    }
    Some(found)
}

/// Whether a bid of a builder that was asked here may go into the block that is ready. Gives
/// what it pays in all, in Gwei.
fn check_direct(
    ready: &mut Ready,
    shared: &mut transition::Shared,
    slot: u64,
    entry: &BuilderEntry,
    signed: &SignedExecutionPayloadBid,
) -> Result<u64, String> {
    let bid = &signed.message;
    let Some(errand) = &ready.errand else {
        return Err("nobody has said who gets the fees".to_string());
    };
    let attributes = &errand.attributes;
    let s = &ready.s;
    let parent_root = ready.state.latest_block_header.root(s);
    let epoch = slot.checked_div(s.slots_per_epoch).unwrap_or(0);
    let gas_limit = ready.wanted_gas_limit(attributes.target_gas_limit);
    let wrong = if bid.slot != slot {
        Some("it is for another slot")
    } else if bid.parent_block_hash != errand.parent_hash {
        Some("it builds on another payload")
    } else if bid.parent_block_root != parent_root {
        Some("it builds on another block")
    } else if bid.block_hash == bid.parent_block_hash {
        Some("its payload is its own parent")
    } else if bid.prev_randao != attributes.prev_randao {
        Some("it has the wrong randomness")
    } else if bid.fee_recipient != attributes.suggested_fee_recipient {
        Some("it pays someone else than the validator wants")
    } else if bid.gas_limit != gas_limit {
        Some("it has another gas limit than the validator wants")
    } else if bid.blob_kzg_commitments.len() as u64 > s.max_blobs(epoch) {
        Some("it has too many blobs")
    } else {
        None
    };
    if let Some(reason) = wrong {
        return Err(reason.to_string());
    }
    let exits = match &ready.parent_requests {
        Some(requests) => requests.builder_exits.to_vec(),
        None => Vec::new(),
    };
    let s = ready.s.clone();
    let mut step = Step::new(&s, &mut ready.applied, shared);
    let told = |invalid: transition::Invalid| invalid.0.to_string();
    let builder = step
        .builder(bid.builder_index)
        .map_err(|_| "its builder isn't known".to_string())?
        .clone();
    if !entry.builder_pubkeys.is_empty() && !entry.builder_pubkeys.contains(&builder.pubkey) {
        return Err("it isn't of a key that the validator named".to_string());
    }
    if builder.version != PAYLOAD_BUILDER_VERSION {
        return Err("its builder isn't for payloads".to_string());
    }
    if !step.is_active_builder(&builder) {
        return Err("its builder isn't active".to_string());
    }
    let is_leaving = exits.iter().any(|request| {
        request.pubkey == builder.pubkey && request.source_address == builder.execution_address
    });
    if is_leaving {
        return Err("its builder is about to leave".to_string());
    }
    if !step.can_cover(bid.builder_index, bid.value).map_err(told)? {
        return Err("its builder can't pay it".to_string());
    }
    step.expect_bid_signature(signed).map_err(told)?;
    step.settle().map_err(told)?;
    let total = bid_total(
        bid.value,
        bid.execution_payment,
        entry.max_execution_payment,
    );
    if total < entry.min_bid {
        return Err("it is less than the validator wants".to_string());
    }
    Ok(total)
}

/// The block with the bid of a builder, who publishes the payload after it. From Gloas on.
/// `total` is what the bid pays the proposer, in Gwei.
fn bid_block(
    ready: &Ready,
    shared: &mut transition::Shared,
    wish: &Wish,
    contents: Contents,
    bid: &SignedExecutionPayloadBid,
    total: u64,
) -> Result<NewBlock, transition::Invalid> {
    let made = make_block_with_bid(&ready.s, &ready.state, shared, wish, contents, bid)?;
    let mut value = Wei::from_gwei(total).to_le();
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
        builder_url: None,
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

#[cfg(test)]
impl Desk {
    /// The gas limit that a builder's payload has to have for the block that is ready.
    pub(crate) fn wanted_gas_limit(&self) -> Option<u64> {
        let ready = self.ready.as_ref()?;
        let target = ready.errand.as_ref()?.attributes.target_gas_limit;
        Some(ready.wanted_gas_limit(target))
    }
}

impl Ready {
    /// The gas limit that a builder's payload has to have, as near as it may come to the
    /// proposer's target.
    fn wanted_gas_limit(&self, target: u64) -> u64 {
        gas_limit_towards(self.parent_gas_limit, target)
    }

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
        let until = errand.gives_up_at();
        let answer = node.order_payload(&self.s, &errand.parent_hash, &errand.attributes, until);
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
            let until = self.errand.as_ref().map_or(0, Errand::gives_up_at);
            match next {
                Next::Wait(time) => pause(time.clamp(1, LOOK_MS)),
                Next::Order => self.order(node),
                Next::Fetch(id) => match node.fetch_payload(&self.s, &id, until) {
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
