// What this node does for the validators that work through it: it keeps what blocks are made
// from, has the execution client build a payload in time, and makes the block.

use crate::clock::{milliseconds, pause};
use crate::node::{Node, log};
use beacon_api::{NewBlock, Refusal, SyncWish};
use engine::BuiltPayload;
use follow::Block;
use gossip::Gate;
use pools::Pools;
use produce::{Errand, Next, Wish, make_block, payload_attributes};
use table::Table;
use transition::Step;
use transition::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use types::network::{SingleAttestation, SyncCommitteeContribution, SyncCommitteeMessage};
use types::{Address, Attestation, BeaconState, Fork, Root, Signature, Spec, Ssz};

/// For how many slots before a vote its subnet is joined, so that others know it by then.
const EARLY_SLOTS: u64 = 2;

/// How many subnets of how many slots are noted at most, which is two epochs of them.
const MOST_WISHES: usize = 64 * 64;

/// The longest wait before looking again whether a payload can be had.
const LOOK_MS: u64 = 25;

/// A block of this node's validators, which has to get into the chain here, too.
pub struct Own {
    pub block: Block,
    /// The columns that this node keeps.
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// The state that a block starts from, which is that of its parent, moved on to its slot.
pub struct Ready {
    slot: u64,
    head: Root,
    s: Spec,
    state: BeaconState,
    proposer: u64,
    /// `None` if nobody has said who gets the fees.
    pub errand: Option<Errand>,
    built: Option<BuiltPayload>,
}

pub struct Desk {
    pub pools: Pools,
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
}

impl Desk {
    pub fn new() -> Desk {
        Desk {
            pools: Pools::new(),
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
        }
    }

    pub fn open(&mut self) {
        if !self.is_open {
            self.is_open = true;
            log("Validators work through this node now");
        }
    }

    /// Notes who gets the fees of a validator's blocks.
    pub fn pay(&mut self, validator: u64, recipient: Address) {
        if self.recipients.get(&validator) != Some(&recipient) {
            self.recipients.insert(validator, recipient);
            // It can be the next one's.
            self.ready = None;
            self.failed = None;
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

    /// Gets the state for the next block ready, and has the execution client begin with its
    /// payload, if that block is one of ours.
    pub fn prepare(&mut self, node: &mut Node) {
        if self.recipients.is_empty() || !node.has_engine() || node.is_engine_away() {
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

    /// Moves the head's state on to a slot, unless that is done.
    pub fn make_ready(&mut self, node: &mut Node, slot: u64) -> Result<(), String> {
        if let Some(ready) = &self.ready
            && ready.slot == slot
            && ready.head == node.head
        {
            return Ok(());
        }
        self.ready = None;
        let start = start_of(node, slot);
        let store = &mut node.store;
        let Some(entry) = store.find(&node.head).and_then(|i| store.entries.get(i)) else {
            return Err("there is no head".to_string());
        };
        if entry.slot >= slot {
            return Err("the head isn't older than the block".to_string());
        }
        let mut state = entry.state().clone();
        let s = store.s.at(entry.fork);
        let mut step = Step::new(&s, &mut state, &mut store.shared);
        if step.state.slot < slot {
            step.process_slots(slot).map_err(|e| e.0.to_string())?;
        }
        let proposer = step.proposer().map_err(|e| e.0.to_string())?;
        let s = step.s.clone();
        let errand = match self.recipients.get(&proposer) {
            Some(recipient) => {
                let attributes =
                    payload_attributes(&step, recipient, 0).map_err(|e| e.0.to_string())?;
                Some(Errand::new(
                    // Not from the block, since that of the genesis doesn't say it.
                    step.state.latest_execution_payload_header.block_hash,
                    attributes,
                    start,
                    s.slot_duration_ms,
                ))
            }
            None => None,
        };
        self.ready = Some(Ready {
            slot,
            head: node.head,
            s,
            state,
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
        self.make_ready(node, slot).map_err(Refusal::Failed)?;
        let Some(ready) = &mut self.ready else {
            return Err(Refusal::Failed("there is no state".to_string()));
        };
        if ready.s.has(Fork::Gloas) {
            return Err(Refusal::Failed(
                "blocks from Gloas on aren't made here".to_string(),
            ));
        }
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
        let mut step = Step::new(&ready.s, &mut ready.state, shared);
        let contents = self.pools.choose(&mut step).map_err(failed)?;
        let wish = Wish {
            randao_reveal: *randao,
            graffiti: *graffiti,
            eth1_data: None,
            deposits: Vec::new(),
            parent_requests: None,
        };
        let made = make_block(&ready.s, &ready.state, shared, &wish, contents, Some(built))
            .map_err(failed)?;
        self.made = Some(made.block.root(&ready.s));
        Ok(NewBlock {
            fork: ready.s.fork,
            block: made.block,
            proofs: built.blobs.proofs.clone(),
            blobs: built.blobs.blobs.clone(),
            payload_value: built.value,
        })
    }
}

/// When a slot starts, in milliseconds since 1970.
fn start_of(node: &Node, slot: u64) -> u64 {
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
