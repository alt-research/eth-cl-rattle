// The blocks from before the first state of `beacon follow`, from the node that it follows.
//
// While the node has the head, it walks down the chain from the oldest block that it has, by
// the parents that blocks name, and fetches each one by its root through the Beacon API. So
// each block is the one that the block after it names. As backfill.rs does for `beacon node`,
// it checks the proposers' signatures with the keys of the newest state. From Gloas on, it
// fetches a payload only if the bid of the block after it builds on it, and checks it against
// its own block's bid. Neither the execution client nor the fork choice hears of any of this.
// Blobs and columns aren't fetched, as `follow` takes none for new blocks either. It goes
// back as far as the specs want blocks kept, or to the genesis.
//
// Batches begin only from 40 to 80 % into a slot, as the head's block comes at its start. After
// each one, the history notes the oldest block, as for `beacon node`, so that a restart of
// either command goes on from there. A block that is on the disk already, since a
// crash came before the history noted it, is read from there.

use crate::backfill::{
    Backfiller, HEAD_TIME, genesis_root, good_signatures, is_right_payload, needs_of, read_block,
};
use crate::files::{parse_block, parse_envelope};
use crate::node::{Node, log};
use crate::source::Source;
use follow::{Block, Place};
use json::to_hex;
use peers::Link;
use store::{History, Record};
use types::{Root, Spec};

const NO_ROOT: Root = [0; 32];

/// How many blocks are fetched before they are checked and saved, and the head is looked at
/// again.
const BATCH: usize = 32;

/// How long it waits after the node didn't give what it was asked for, in milliseconds.
pub const REST_MS: u64 = 60_000;

/// Until when in a slot a batch may begin, in percent, so that it ends before the next
/// slot's block comes. Before `HEAD_TIME`, the head has the node to itself.
const END_TIME: u64 = 80;

/// Where older blocks come from.
pub trait Blocks {
    /// A block by its root, if the node has it.
    fn block_of(&mut self, spec: &Spec, root: &Root) -> Result<Option<Block>, String>;
    /// The envelope of a block's payload, in SSZ, if the node has it.
    fn envelope_of(&mut self, root: &Root) -> Result<Option<Vec<u8>>, String>;
}

impl Blocks for Source {
    fn block_of(&mut self, spec: &Spec, root: &Root) -> Result<Option<Block>, String> {
        Source::block_of(self, spec, root)
    }

    fn envelope_of(&mut self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        Source::envelope_of(self, root)
    }
}

pub struct Older {
    /// The oldest block such that all after it are on the disk, up to the anchor's, and its
    /// parent, which comes next.
    oldest: Link,
    /// From Gloas on, the hash of the payload that the oldest block's bid builds on.
    child_hash: Option<Root>,
    is_over: bool,
    /// Until when it waits, by the store's clock, after the node didn't give what it was
    /// asked for.
    rest_until: u64,
    /// What went wrong last, which is said only once.
    trouble: String,
}

/// A block that came, with its payload if the chain has it.
struct Came {
    block: Block,
    payload: Option<Vec<u8>>,
    /// Whether the block is on the disk already.
    is_saved: bool,
}

impl Older {
    /// Goes on from what is on the disk.
    pub fn new(node: &Node) -> Older {
        let anchor = node.anchor;
        let mut older = Older {
            oldest: Link {
                slot: anchor.slot,
                root: anchor.root,
                parent: NO_ROOT,
            },
            child_hash: None,
            is_over: true,
            rest_until: 0,
            trouble: String::new(),
        };
        if anchor.slot == 0
            || node
                .first_block
                .as_ref()
                .is_some_and(|first| first.original)
        {
            return older;
        }
        let (link, signed) = match node.database.index().history() {
            Some(history) => {
                let link = Link {
                    slot: history.oldest.slot,
                    root: history.oldest.root,
                    parent: history.parent,
                };
                (link, read_block(node, &link.root).map(|(_, signed)| signed))
            }
            None => match read_block(node, &anchor.root) {
                Some((link, signed)) => (link, Some(signed)),
                None => return older,
            },
        };
        older.oldest = link;
        if let Some(signed) = signed {
            let bid = needs_of(&node.spec_at(link.slot), &signed).bid;
            older.child_hash = bid.map(|bid| bid.parent_hash);
        }
        older.is_over = false;
        log(&format!(
            "Older blocks are asked for once the head is here, from slot {} back to slot {}",
            link.slot,
            Backfiller::target(node)
        ));
        older
    }

    /// Fetches a batch of older blocks, checks them and saves them, unless it waits. Gives
    /// how many were saved.
    pub fn run<B: Blocks>(&mut self, node: &mut Node, source: &mut B) -> usize {
        let store = &node.store;
        let now = store.time_ms;
        let slot_ms = store.s.slot_duration_ms;
        let in_slot = now
            .saturating_sub(store.genesis_time_ms)
            .checked_rem(slot_ms)
            .unwrap_or(0);
        let is_time = in_slot >= slot_ms.saturating_mul(HEAD_TIME) / 100
            && in_slot < slot_ms.saturating_mul(END_TIME) / 100;
        if self.is_over || now < self.rest_until || !is_time {
            return 0;
        }
        let target = Backfiller::target(node);
        let genesis = genesis_root(node);
        let mut came = Vec::new();
        let mut next = self.oldest;
        let mut child_hash = self.child_hash;
        let mut trouble = None;
        let mut is_done = false;
        while came.len() < BATCH {
            if next.slot <= target || next.parent == NO_ROOT || genesis == Some(next.parent) {
                is_done = true;
                break;
            }
            let one = match fetch(node, source, &next, child_hash) {
                Ok(one) => one,
                Err(reason) => {
                    trouble = Some(reason);
                    break;
                }
            };
            let block = &one.block;
            let bid = needs_of(&node.spec_at(block.place.slot), &block.signed).bid;
            child_hash = bid.map(|bid| bid.parent_hash);
            next = Link {
                slot: block.place.slot,
                root: block.place.root,
                parent: block.signed.message.parent_root,
            };
            came.push(one);
        }
        let saved = self.save(node, came, &mut trouble);
        match trouble {
            Some(reason) => {
                self.rest_until = now.saturating_add(REST_MS);
                if reason != self.trouble {
                    log(&format!("Older blocks wait: {reason}"));
                    self.trouble = reason;
                }
            }
            None if is_done => {
                self.is_over = true;
                log(&format!(
                    "The blocks are here from slot {} on",
                    self.oldest.slot
                ));
            }
            None => {}
        }
        saved
    }

    /// Saves the blocks, from the newest on, as long as their proposers signed them, and
    /// notes the oldest in the history.
    fn save(&mut self, node: &mut Node, came: Vec<Came>, trouble: &mut Option<String>) -> usize {
        let mut blocks = Vec::new();
        for one in &came {
            blocks.push(&one.block);
        }
        let good = good_signatures(node, &blocks);
        let mut records = Vec::new();
        let mut oldest = None;
        let mut count = 0usize;
        for (place, one) in came.into_iter().enumerate() {
            let Came {
                block,
                payload,
                is_saved,
            } = one;
            let Place { slot, root } = block.place;
            if place >= good {
                *trouble = Some(format!(
                    "the block of slot {slot} isn't signed by its proposer"
                ));
                break;
            }
            if let Some(ssz) = payload {
                records.push(Record::envelope(slot, root, ssz));
            }
            let parent = block.signed.message.parent_root;
            let bid = needs_of(&node.spec_at(slot), &block.signed).bid;
            if !is_saved && let Some(record) = Record::block(root, block.ssz) {
                records.push(record);
            }
            let link = Link { slot, root, parent };
            oldest = Some((link, bid.map(|bid| bid.parent_hash)));
            count = count.saturating_add(1);
        }
        if !records.is_empty()
            && let Err(reason) = node.database.save(&records)
        {
            *trouble = Some(format!("they can't be saved: {reason}"));
            return 0;
        }
        let Some((link, child_hash)) = oldest else {
            return 0;
        };
        node.retry_genesis(link.slot);
        self.oldest = link;
        self.child_hash = child_hash;
        let history = History {
            oldest: store::Place {
                slot: link.slot,
                root: link.root,
            },
            parent: link.parent,
        };
        if node.database.save_history(&history).is_err() {
            log("The history of older blocks can't be noted");
        }
        count
    }
}

/// The parent of a block, from the disk or from the node, with its payload if the block's
/// bid builds on it.
fn fetch<B: Blocks>(
    node: &mut Node,
    source: &mut B,
    child: &Link,
    child_hash: Option<Root>,
) -> Result<Came, String> {
    let spec = node.settings.spec;
    let root = child.parent;
    let name = to_hex(&root);
    let (block, is_saved) = match node.database.block_or_blinded(&root)? {
        Some(ssz) => {
            let (_, signed) = parse_block(spec, &ssz, "a saved block")?;
            let place = Place {
                slot: signed.message.slot,
                root,
            };
            (Block { place, signed, ssz }, true)
        }
        None => match source.block_of(spec, &root)? {
            Some(block) => (block, false),
            None => return Err(format!("the node doesn't have the block {name}")),
        },
    };
    // Its root is that of what came, so it is the block that the one after it names.
    if block.place.root != root || block.place.slot >= child.slot {
        return Err(format!(
            "for {name}, the parent of the block of slot {}, another block came",
            child.slot
        ));
    }
    let s = node.spec_at(block.place.slot);
    let mut payload = None;
    if let Some(bid) = needs_of(&s, &block.signed).bid
        && child_hash == Some(bid.block_hash)
        && !node.database.index().has_envelope(&root)
    {
        let Some(ssz) = source.envelope_of(&root)? else {
            return Err(format!("the node doesn't have the payload of {name}"));
        };
        let envelope = parse_envelope(&s, &ssz, "the node's payload")?;
        if envelope.message.beacon_block_root != root
            || !is_right_payload(node, &block.signed.message, &envelope)
        {
            return Err(format!(
                "the payload of {name} isn't the one that its bid promised"
            ));
        }
        payload = Some(ssz);
    }
    Ok(Came {
        block,
        payload,
        is_saved,
    })
}
