// The bids of builders for the payloads of blocks, from Gloas on (EIP-7732). The gossip has
// checked each one. For each slot and parent, only the highest is kept, as the gossip passes
// on only higher ones too.

use table::Table;
use types::{Root, SignedExecutionPayloadBid};

/// How many bids are kept at most. A slot can have bids for several parents.
const MOST_BIDS: usize = 256;

/// By the slot, the parent's payload, and the parent block.
type Key = (u64, Root, Root);

pub struct Bids {
    best: Table<Key, SignedExecutionPayloadBid>,
}

impl Default for Bids {
    fn default() -> Bids {
        Bids::new()
    }
}

impl Bids {
    pub fn new() -> Bids {
        Bids { best: Table::new() }
    }

    pub fn len(&self) -> usize {
        self.best.len()
    }

    pub fn is_empty(&self) -> bool {
        self.best.is_empty()
    }

    /// Keeps a bid if it is higher than the best one for its slot and parent so far. Gives
    /// whether it was kept.
    pub fn add(&mut self, signed: &SignedExecutionPayloadBid) -> bool {
        let bid = &signed.message;
        let key = (bid.slot, bid.parent_block_hash, bid.parent_block_root);
        match self.best.get(&key) {
            Some(best) if best.message.value >= bid.value => return false,
            None if self.best.len() >= MOST_BIDS => return false,
            _ => {}
        }
        self.best.insert(key, signed.clone());
        true
    }

    /// The highest bid for a block of a slot on a parent.
    pub fn best(
        &self,
        slot: u64,
        parent_hash: &Root,
        parent_root: &Root,
    ) -> Option<&SignedExecutionPayloadBid> {
        self.best.get(&(slot, *parent_hash, *parent_root))
    }

    /// Forgets the bids for slots before this one.
    pub fn prune(&mut self, slot: u64) {
        self.best.retain(|(wanted, _, _), _| *wanted >= slot);
    }
}
