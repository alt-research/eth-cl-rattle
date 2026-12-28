// What a node knows about the chain.

use crate::execution::Payload;
use crate::resting::{RESTING, Wanted};
use crate::tree::{PayloadStatus, Scores};
use std::sync::Arc;
use table::Table;
use transition::math::{divide, remainder};
use transition::{Invalid, Outcome, Shared, Step, Totals, ensure};
use types::{
    BeaconBlock, BeaconState, Checkpoint, ExecutionPayloadBid, ExecutionRequests, Fork, Root, Spec,
    Ssz,
};

/// For a place that no block has.
pub(crate) const UNKNOWN: Invalid = Invalid("a block isn't in the store");

/// What no block has as its root.
pub(crate) const NO_ROOT: Root = [0; 32];

/// The last vote of a validator. There is one for each, and they are looked at in no order, so
/// they are small: 16 bytes.
#[derive(Clone, Copy)]
pub(crate) struct Message {
    pub slot: u64,
    /// `GONE` if the block is no longer in the store.
    place: u32,
    pub payload_present: bool,
}

const GONE: u32 = u32::MAX;

impl Message {
    pub fn new(slot: u64, place: Option<usize>, payload_present: bool) -> Message {
        let mut message = Message {
            slot,
            place: GONE,
            payload_present,
        };
        message.set_place(place);
        message
    }

    /// Where the block is that it is for.
    pub fn place(&self) -> Option<usize> {
        if self.place == GONE {
            None
        } else {
            Some(self.place as usize)
        }
    }

    pub fn set_place(&mut self, place: Option<usize>) {
        self.place = match place {
            // No store has nearly as many blocks.
            Some(place) if place < GONE as usize => place as u32,
            _ => GONE,
        };
    }
}

/// A vote of a member of the payload timeliness committee.
#[derive(Clone, Copy)]
pub(crate) struct PayloadVote {
    pub is_present: bool,
    pub is_available: bool,
}

/// A block, and what came of it.
pub struct Entry {
    pub root: Root,
    pub parent: Option<usize>,
    pub parent_root: Root,
    /// Which node of the parent it builds on.
    pub parent_status: PayloadStatus,
    pub slot: u64,
    pub proposer_index: u64,
    /// The hash of the block's payload, whether it came or not.
    pub block_hash: Root,
    /// The hash of the payload that this one builds on.
    pub parent_hash: Root,
    /// What is justified in the block's state, and what would be if its epoch
    /// ended with it.
    pub justified: Checkpoint,
    pub unrealized_justified: Checkpoint,
    /// What is final in the block's state.
    pub finalized: Checkpoint,
    /// The bid for the block's payload, from Gloas on.
    pub bid: ExecutionPayloadBid,
    /// The gas limit of the payload, whether it came or not.
    pub(crate) gas_limit: u64,
    /// Whether it came in time for attesters, and for the payload committee.
    pub(crate) is_timely: bool,
    pub(crate) is_timely_for_ptc: bool,
    /// The fork of the state.
    pub fork: Fork,
    /// `None` if it has left the memory.
    pub(crate) state: Option<BeaconState>,
    /// Sums over the state's validators, as far as they are known.
    pub(crate) totals: Totals,
    pub(crate) payload: Payload,
    /// What the next block has to do for the execution layer, if the payload
    /// comes apart from the block.
    pub requests: Option<ExecutionRequests>,
    /// Whether it builds on an invalid payload.
    pub(crate) is_invalid: bool,
    /// By the place in the payload committee.
    pub(crate) payload_votes: Vec<Option<PayloadVote>>,
}

/// The state at the start of an epoch, if a block is the last one before.
pub struct CheckpointState {
    pub checkpoint: Checkpoint,
    pub fork: Fork,
    pub state: BeaconState,
    pub totals: Totals,
}

/// How much validators count, as of a checkpoint.
pub(crate) struct Balances {
    pub checkpoint: Checkpoint,
    /// The effective balance, or 0 if the validator is slashed or not active.
    pub each: Vec<u64>,
    /// The balances of those who are active and yet slashed, by their numbers.
    pub slashed: Table<u64, u64>,
    /// What all count together, with the slashed ones.
    pub total: u64,
    /// What a hundredth of a slot's committees has, times a hundred.
    pub per_slot: u64,
}

pub struct Store {
    pub s: Spec,
    pub shared: Shared,
    pub time_ms: u64,
    pub genesis_time_ms: u64,
    /// All signatures of the chain depend on it.
    pub genesis_validators_root: Root,
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
    pub unrealized_justified: Checkpoint,
    pub unrealized_finalized: Checkpoint,
    /// The block that counts for more because it came in time.
    pub(crate) boosted: Option<usize>,
    /// Validators who signed what excludes each other. Their votes don't count.
    pub(crate) equivocating: Vec<bool>,
    /// The slot of the newest block.
    pub(crate) newest_slot: u64,
    /// All blocks, after those that they build on.
    pub entries: Vec<Entry>,
    pub(crate) places: Table<Root, usize>,
    pub(crate) checkpoint_states: Vec<CheckpointState>,
    /// One more of them, which someone made for a block. Whether anyone needs it as that of a
    /// checkpoint isn't known yet, so there is never more than one.
    pub(crate) ahead: Option<CheckpointState>,
    /// Those of the justified checkpoint.
    pub(crate) balances: Option<Arc<Balances>>,
    pub(crate) messages: Vec<Option<Message>>,
    /// What votes for each node itself, with the balances above. It changes with each vote,
    /// since counting all of them takes long. `None` if they have to be counted again.
    pub(crate) tally: Option<Scores>,
    /// How many votes have come since all were counted for it.
    pub(crate) moved: usize,
    /// The attesters in the last block that was added, for `take_votes`.
    pub(crate) voters: Option<(Root, Vec<Vec<u64>>)>,
    /// Whether states that few will need leave the memory. The caller has to bring back those
    /// that are needed after all.
    pub rests: bool,
    /// The states that were needed and weren't here.
    pub(crate) wanted: Vec<Wanted>,
    /// Those that came back last, the oldest first.
    pub(crate) back: Vec<Wanted>,
}

impl Store {
    /// Starts with a block that is trusted, and the state after it. The state may
    /// have gone through empty slots since, as that of a checkpoint does if there
    /// is no block in the epoch's first slot.
    pub fn new(s: &Spec, state: BeaconState, block: &BeaconBlock) -> Outcome<Store> {
        let epoch = divide(state.slot, s.slots_per_epoch);
        let s = s.at(s.fork_at(epoch));
        if state.slot > block.slot {
            // An entry has one fork for its block and its state.
            ensure(
                s.fork_at(divide(block.slot, s.slots_per_epoch)) == s.fork,
                "the first block is of another fork than its state",
            )?;
            // The next slot has put the state's root into the header.
            ensure(
                state.latest_block_header.root(&s) == block.root(&s),
                "the first state has another block",
            )?;
        } else {
            ensure(
                block.state_root == state.root(&s),
                "the first block has another state",
            )?;
        }
        let checkpoint = Checkpoint {
            epoch,
            root: block.root(&s),
        };
        let genesis_time_ms = state.genesis_time.saturating_mul(1000);
        let since_genesis = state.slot.saturating_mul(s.slot_duration_ms);
        let mut store = Store {
            shared: Shared::new(),
            time_ms: genesis_time_ms.saturating_add(since_genesis),
            genesis_time_ms,
            genesis_validators_root: state.genesis_validators_root,
            justified: checkpoint,
            finalized: checkpoint,
            unrealized_justified: checkpoint,
            unrealized_finalized: checkpoint,
            boosted: None,
            equivocating: Vec::new(),
            newest_slot: block.slot,
            entries: Vec::new(),
            places: Table::new(),
            checkpoint_states: Vec::new(),
            ahead: None,
            balances: None,
            messages: Vec::new(),
            tally: None,
            moved: 0,
            voters: None,
            rests: false,
            wanted: Vec::new(),
            back: Vec::new(),
            s,
        };
        let mut entry = store.new_entry(checkpoint.root, block, state, None);
        entry.justified = checkpoint;
        entry.unrealized_justified = checkpoint;
        entry.is_timely = true;
        entry.is_timely_for_ptc = true;
        if !entry.has_late_payload() {
            entry.payload = Payload::Valid;
        }
        store.insert(entry);
        Ok(store)
    }

    pub(crate) fn new_entry(
        &self,
        root: Root,
        block: &BeaconBlock,
        state: BeaconState,
        parent: Option<usize>,
    ) -> Entry {
        let fork = self.s.fork_at(self.epoch_of(block.slot));
        let body = &block.body;
        let bid = &body.signed_execution_payload_bid.message;
        let (block_hash, parent_hash) = if fork >= Fork::Gloas {
            (bid.block_hash, bid.parent_block_hash)
        } else {
            let payload = &body.execution_payload;
            (payload.block_hash, payload.parent_hash)
        };
        let votes = if fork >= Fork::Gloas {
            vec![None; self.s.at(fork).ptc_seats() as usize]
        } else {
            Vec::new()
        };
        Entry {
            root,
            parent,
            parent_root: block.parent_root,
            parent_status: match parent {
                Some(parent) => self.status_of_parent(parent, &parent_hash),
                None => PayloadStatus::Pending,
            },
            slot: block.slot,
            proposer_index: block.proposer_index,
            block_hash,
            parent_hash,
            justified: state.current_justified_checkpoint,
            unrealized_justified: state.current_justified_checkpoint,
            finalized: state.finalized_checkpoint,
            bid: state.latest_execution_payload_bid.clone(),
            gas_limit: if fork >= Fork::Gloas {
                state.latest_execution_payload_bid.gas_limit
            } else {
                state.latest_execution_payload_header.gas_limit
            },
            is_timely: false,
            is_timely_for_ptc: false,
            fork,
            state: Some(state),
            totals: Totals::unknown(),
            payload: Payload::Missing,
            requests: None,
            is_invalid: false,
            payload_votes: votes,
        }
    }

    /// Which node of a block is built on by one that follows the payload
    /// `parent_hash`.
    pub fn status_of_parent(&self, parent: usize, parent_hash: &Root) -> PayloadStatus {
        match self.entries.get(parent) {
            Some(parent) if parent.has_late_payload() => {
                if parent.block_hash == *parent_hash {
                    PayloadStatus::Full
                } else {
                    PayloadStatus::Empty
                }
            }
            _ => PayloadStatus::Pending,
        }
    }

    pub(crate) fn insert(&mut self, entry: Entry) -> usize {
        let place = self.entries.len();
        self.places.insert(entry.root, place);
        self.newest_slot = self.newest_slot.max(entry.slot);
        self.entries.push(entry);
        if let Some(tally) = &mut self.tally {
            tally.push([0; 3]);
        }
        place
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        divide(slot, self.s.slots_per_epoch)
    }

    /// The slot at some time, in milliseconds.
    pub(crate) fn slot_at(&self, time_ms: u64) -> u64 {
        let since_genesis = time_ms.saturating_sub(self.genesis_time_ms);
        divide(since_genesis, self.s.slot_duration_ms)
    }

    pub fn current_slot(&self) -> u64 {
        self.slot_at(self.time_ms)
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch_of(self.current_slot())
    }

    pub fn time_into_slot_ms(&self) -> u64 {
        let since_genesis = self.time_ms.saturating_sub(self.genesis_time_ms);
        remainder(since_genesis, self.s.slot_duration_ms)
    }

    pub(crate) fn is_epoch_start(&self, slot: u64) -> bool {
        slot.is_multiple_of(self.s.slots_per_epoch)
    }

    /// The moment in a slot that is some ten thousandths into it.
    pub fn moment_ms(&self, basis_points: u64) -> u64 {
        let parts = basis_points.saturating_mul(self.s.slot_duration_ms);
        parts.saturating_add(5000) / 10_000
    }

    /// The root of the block that counts for more, or zeros.
    pub fn proposer_boost_root(&self) -> Root {
        match self.boosted {
            Some(place) => self.root_of(place).unwrap_or(NO_ROOT),
            None => NO_ROOT,
        }
    }

    /// What is known about a block.
    pub fn entry(&self, place: usize) -> Outcome<&Entry> {
        self.entries.get(place).ok_or(UNKNOWN)
    }

    pub(crate) fn root_of(&self, place: usize) -> Option<Root> {
        Some(self.entries.get(place)?.root)
    }

    /// The state after a block, if it is here.
    pub fn state(&self, place: usize) -> Outcome<&BeaconState> {
        self.entry(place)?.state().ok_or(RESTING)
    }

    /// Looks at the state after a block with the rules of its fork.
    pub fn at_block<T>(&mut self, place: usize, look: impl FnOnce(&mut Step) -> T) -> Outcome<T> {
        let Some(entry) = self.entries.get_mut(place) else {
            return Err(UNKNOWN);
        };
        let s = self.s.at(entry.fork);
        let Some(state) = &mut entry.state else {
            return Err(self.want(place, 0));
        };
        let mut step = Step::new(&s, state, &mut self.shared);
        step.recall(&entry.totals);
        let seen = look(&mut step);
        entry.totals = step.totals();
        Ok(seen)
    }

    /// Looks at the state after a block as messages of now are checked with it. Izar changes
    /// all keys, so once it has started, a state from before is first moved on to it. That
    /// isn't done for a chain that is far behind.
    pub fn at_block_now<T>(
        &mut self,
        place: usize,
        look: impl FnOnce(&mut Step) -> T,
    ) -> Outcome<T> {
        let start = self.s.start_of(Fork::Izar);
        let entry = self.entry(place)?;
        if entry.fork >= Fork::Izar || self.current_epoch() < start {
            return self.at_block(place, look);
        }
        let checkpoint = Checkpoint {
            epoch: start,
            root: entry.root,
        };
        ensure(self.counts_core(), "the chain isn't known up to Izar")?;
        self.at_checkpoint(&checkpoint, look)
    }

    /// Whether the state of a checkpoint was made already.
    pub(crate) fn has_state_of(&self, checkpoint: &Checkpoint) -> bool {
        for known in &self.checkpoint_states {
            if known.checkpoint == *checkpoint {
                return true;
            }
        }
        match &self.ahead {
            Some(ahead) => ahead.checkpoint == *checkpoint,
            None => false,
        }
    }

    /// Where the state of a checkpoint is. Makes it if it isn't there yet.
    pub(crate) fn checkpoint_state(&mut self, checkpoint: &Checkpoint) -> Outcome<usize> {
        let mut i = 0;
        while i < self.checkpoint_states.len() {
            if self.checkpoint_states[i].checkpoint == *checkpoint {
                return Ok(i);
            }
            i += 1;
        }
        if let Some(ahead) = self.ahead.take_if(|ahead| ahead.checkpoint == *checkpoint) {
            self.checkpoint_states.push(ahead);
            return Ok(i);
        }
        let Some(place) = self.find(&checkpoint.root) else {
            return Err(Invalid("a checkpoint's block isn't known"));
        };
        let start = checkpoint.epoch.checked_mul(self.s.slots_per_epoch);
        let Some(start) = start else {
            return Err(Invalid("a checkpoint is too far away"));
        };
        let entry = self.entry(place)?;
        let mut fork = entry.fork;
        let Some(mut state) = entry.state.clone() else {
            return Err(self.want(place, start));
        };
        // Who counts is needed at once, and isn't asked again for each vote.
        let is_justified = *checkpoint == self.counted(&self.justified);
        if !is_justified && self.is_far(state.slot, checkpoint.epoch) {
            return Err(self.want(place, start));
        }
        if state.slot < start {
            let mut step = Step::new(&self.s.at(fork), &mut state, &mut self.shared);
            step.process_slots(start)?;
            fork = step.s.fork;
        }
        let place = self.checkpoint_states.len();
        self.checkpoint_states.push(CheckpointState {
            checkpoint: *checkpoint,
            fork,
            state,
            totals: Totals::unknown(),
        });
        Ok(place)
    }

    pub(crate) fn at_checkpoint<T>(
        &mut self,
        checkpoint: &Checkpoint,
        look: impl FnOnce(&mut Step) -> T,
    ) -> Outcome<T> {
        let place = self.checkpoint_state(checkpoint)?;
        let Some(found) = self.checkpoint_states.get_mut(place) else {
            return Err(UNKNOWN);
        };
        let s = self.s.at(found.fork);
        let mut step = Step::new(&s, &mut found.state, &mut self.shared);
        step.recall(&found.totals);
        let seen = look(&mut step);
        found.totals = step.totals();
        Ok(seen)
    }
}
