// What has come already. Only accepted messages are noted, so that a wrong one
// can't keep the right one out.

use table::{Key, Set, Table};
use transition::Totals;
use types::network::{PartialDataColumnHeader, ProposerPreferences};
use types::{BeaconState, Bits, Fork, IndexedAttestation, Root, SignedBeaconBlockHeader};

/// A message whose signature is right, for a slasher.
#[derive(Clone)]
pub enum Signed {
    Header(SignedBeaconBlockHeader),
    Vote(IndexedAttestation),
}

/// How many signed messages wait for a slasher at most. Later ones are left out.
const MOST_SIGNED: usize = 1 << 16;

/// How many votes of validators that voted already for their target have their signatures
/// checked, for a slasher, between two prunings. Without one, they are never checked.
const MOST_KNOWN_CHECKS: u64 = 1024;

/// The votes in an aggregate, eight to a byte, and how many there could be.
#[derive(Clone)]
pub(crate) struct Votes {
    pub bits: Vec<u8>,
    pub length: usize,
}

impl Votes {
    /// Whether these have all votes that others have.
    fn include(&self, others: &Votes) -> bool {
        if self.length != others.length || self.bits.len() != others.bits.len() {
            return false;
        }
        let mut i = 0;
        while i < self.bits.len() && i < others.bits.len() {
            if others.bits[i] & !self.bits[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

pub(crate) fn has_all(list: Option<&Vec<Votes>>, votes: &Votes) -> bool {
    let Some(list) = list else {
        return false;
    };
    for known in list {
        if known.include(votes) {
            return true;
        }
    }
    false
}

/// The slot of a bid, and the payload and the block that it builds on.
pub(crate) type BidPlace = (u64, Root, Root);

/// A state after a block, moved on to a later slot.
pub(crate) struct Advanced {
    pub root: Root,
    pub fork: Fork,
    pub state: BeaconState,
    pub totals: Totals,
}

pub struct Seen {
    /// Blocks that turned out to be invalid, with their slots. If true, the
    /// execution layer had checked the payload.
    pub(crate) failed: Table<Root, (u64, bool)>,
    /// The slots and proposers of blocks.
    pub(crate) blocks: Set<(u64, u64)>,
    /// Headers with a right proposer and signature, by their roots.
    pub(crate) headers: Table<Root, SignedBeaconBlockHeader>,
    /// How many more blocks of a slot and a proposer were looked at.
    pub(crate) more_blocks: Table<(u64, u64), u64>,
    /// By the target's epoch and the validator.
    pub(crate) attesters: Set<(u64, u64)>,
    pub(crate) aggregators: Set<(u64, u64)>,
    /// By the slot, the root of the data, and the committee.
    pub(crate) aggregates: Table<(u64, Root, u64), Vec<Votes>>,
    pub(crate) exits: Set<u64>,
    pub(crate) proposer_slashings: Set<u64>,
    pub(crate) attester_slashings: Set<u64>,
    pub(crate) credentials_changes: Set<u64>,
    /// By the slot, the validator and the subnet.
    pub(crate) sync_messages: Set<(u64, u64, u64)>,
    pub(crate) contributors: Set<(u64, u64, u64)>,
    /// By the slot, the block and the subcommittee.
    pub(crate) contributions: Table<(u64, Root, u64), Vec<Votes>>,
    /// By the slot, the proposer and the number of the blob or column.
    pub(crate) blobs: Set<(u64, u64, u64)>,
    pub(crate) columns: Set<(u64, u64, u64)>,
    /// From Gloas on, by the slot, the block and the number.
    pub(crate) block_columns: Set<(u64, Root, u64)>,
    /// What came before the parts of columns, by the block.
    pub(crate) partial_headers: Table<Root, PartialDataColumnHeader>,
    /// The slots and builders of payloads, by the block.
    pub(crate) envelopes: Set<(u64, Root, u64)>,
    /// The gas limits of payloads, by their hashes, with their slots.
    pub(crate) payloads: Table<Root, (u64, u64)>,
    /// By the slot and the validator.
    pub(crate) payload_attesters: Set<(u64, u64)>,
    /// What the best bid is worth.
    pub(crate) best_bids: Table<BidPlace, u64>,
    /// How many bids a builder made.
    pub(crate) bid_counts: Table<(BidPlace, u64), u64>,
    /// By the slot and the block that decided who proposes.
    pub(crate) preferences: Table<(u64, Root), ProposerPreferences>,
    pub(crate) advanced: Option<Advanced>,
    /// What a slasher gets, if one watches.
    pub(crate) signed: Option<Vec<Signed>>,
    pub(crate) known_checks: u64,
}

impl Default for Seen {
    fn default() -> Seen {
        Seen::new()
    }
}

/// Notes the votes of another aggregate.
pub(crate) fn note<K: Key>(lists: &mut Table<K, Vec<Votes>>, key: K, votes: Votes) {
    match lists.get_mut(&key) {
        Some(list) => list.push(votes),
        None => lists.insert(key, vec![votes]),
    }
}

/// The members that have a bit.
pub(crate) fn chosen<T: Copy, C>(members: &[T], bits: &Bits<C>) -> Vec<T> {
    let mut list = Vec::new();
    let mut i = 0;
    while i < members.len() {
        if bits.get(i) {
            list.push(members[i]);
        }
        i += 1;
    }
    list
}

impl Seen {
    pub fn new() -> Seen {
        Seen {
            failed: Table::new(),
            blocks: Table::new(),
            headers: Table::new(),
            more_blocks: Table::new(),
            attesters: Table::new(),
            aggregators: Table::new(),
            aggregates: Table::new(),
            exits: Table::new(),
            proposer_slashings: Table::new(),
            attester_slashings: Table::new(),
            credentials_changes: Table::new(),
            sync_messages: Table::new(),
            contributors: Table::new(),
            contributions: Table::new(),
            blobs: Table::new(),
            columns: Table::new(),
            block_columns: Table::new(),
            partial_headers: Table::new(),
            envelopes: Table::new(),
            payloads: Table::new(),
            payload_attesters: Table::new(),
            best_bids: Table::new(),
            bid_counts: Table::new(),
            preferences: Table::new(),
            advanced: None,
            signed: None,
            known_checks: 0,
        }
    }

    /// From now on, notes headers and votes whose signatures are right for a slasher, and
    /// checks the signatures of a few votes that are known to come from validators that
    /// voted already.
    pub fn watch(&mut self) {
        if self.signed.is_none() {
            self.signed = Some(Vec::new());
        }
    }

    pub fn is_watched(&self) -> bool {
        self.signed.is_some()
    }

    /// What was noted for the slasher since it last took them.
    pub fn take_signed(&mut self) -> Vec<Signed> {
        match &mut self.signed {
            Some(signed) => std::mem::take(signed),
            None => Vec::new(),
        }
    }

    pub(crate) fn note_signed(&mut self, one: Signed) {
        if let Some(signed) = &mut self.signed
            && signed.len() < MOST_SIGNED
        {
            signed.push(one);
        }
    }

    /// Whether a vote that came too often may have its signature checked for the slasher.
    pub(crate) fn may_check_known(&mut self) -> bool {
        if self.signed.is_none() || self.known_checks >= MOST_KNOWN_CHECKS {
            return false;
        }
        self.known_checks = self.known_checks.saturating_add(1);
        true
    }

    /// Notes a block that the node couldn't import because it is invalid.
    /// `has_checked_payload` says whether the execution layer gave a verdict on
    /// its payload.
    pub fn on_failed_block(&mut self, root: Root, slot: u64, has_checked_payload: bool) {
        self.failed.insert(root, (slot, has_checked_payload));
    }

    /// Notes a header that is known to be right, for the parts of columns.
    pub fn on_partial_header(&mut self, block_root: Root, header: PartialDataColumnHeader) {
        self.partial_headers.insert(block_root, header);
    }

    /// Notes a payload that came in another way, so that bids can build on it.
    pub fn on_payload(&mut self, block_hash: Root, slot: u64, gas_limit: u64) {
        self.payloads.insert(block_hash, (slot, gas_limit));
    }

    /// What a proposer wants from builders, by its slot and the block that
    /// decided who proposes.
    pub fn preferences(&self, slot: u64, dependent_root: &Root) -> Option<&ProposerPreferences> {
        self.preferences.get(&(slot, *dependent_root))
    }

    /// Forgets messages from before a slot. They are too old to be accepted
    /// again if that is the start of the epoch before the last one, or of the
    /// last final epoch if that is earlier. Votes and bids are also forgotten
    /// from before the epoch before the last one at the slot `now`, since none
    /// is accepted that is older, even if nothing becomes final for long.
    pub fn prune(&mut self, slot: u64, now: u64, slots_per_epoch: u64) {
        let epoch = slot.checked_div(slots_per_epoch).unwrap_or(0);
        let now_epoch = now.checked_div(slots_per_epoch).unwrap_or(0);
        let vote_epoch = now_epoch.saturating_sub(2).max(epoch);
        let vote_slot = vote_epoch.saturating_mul(slots_per_epoch).max(slot);
        self.failed.retain(|_, failed| failed.0 >= slot);
        self.blocks.retain(|key, _| key.0 >= slot);
        self.headers.retain(|_, header| header.message.slot >= slot);
        self.more_blocks.retain(|key, _| key.0 >= slot);
        self.attesters.retain(|key, _| key.0 >= vote_epoch);
        self.aggregators.retain(|key, _| key.0 >= vote_epoch);
        self.aggregates.retain(|key, _| key.0 >= vote_slot);
        self.sync_messages.retain(|key, _| key.0 >= vote_slot);
        self.contributors.retain(|key, _| key.0 >= vote_slot);
        self.contributions.retain(|key, _| key.0 >= vote_slot);
        self.blobs.retain(|key, _| key.0 >= slot);
        self.columns.retain(|key, _| key.0 >= slot);
        self.block_columns.retain(|key, _| key.0 >= slot);
        self.partial_headers
            .retain(|_, header| header.signed_block_header.message.slot >= slot);
        self.envelopes.retain(|key, _| key.0 >= slot);
        self.payloads.retain(|_, payload| payload.0 >= slot);
        self.payload_attesters.retain(|key, _| key.0 >= vote_slot);
        self.best_bids.retain(|key, _| key.0 >= vote_slot);
        self.bid_counts.retain(|key, _| key.0.0 >= vote_slot);
        self.preferences.retain(|key, _| key.0 >= vote_slot);
        self.advanced = None;
        self.known_checks = 0;
    }
}
