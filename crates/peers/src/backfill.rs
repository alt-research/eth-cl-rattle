// The blocks from before the state that a node started with, fetched backwards.
//
// The anchor's block is trusted, and each older block is the parent that the one after it
// names. So a block counts only once its root is what that one said, and nobody can slip
// in another. Blocks are asked for by ranges of slots, newest first. Where an answer leaves
// the awaited parent out, it is asked for by its root, which also shows who left it out.
//
// The blobs, columns and payloads of the blocks come after them, from any node that has
// them. A block is done once all of that is here, and blocks are done newest first, so
// whatever is saved always reaches the anchor without a gap. What is checked, beyond
// roots, is up to the caller: it knows the forks.
//
// A plan made by `for_columns` fetches no blocks. It is given blocks that are on the disk,
// newest first, and fetches the columns that they lack, as after a node keeps more of them.

use crate::pool::{Ask, Blame};
use follow::Block;
use reqresp::{BlocksByRange, ColumnsByRange, Request, SlotRange, StatusV2};
use types::{Root, Seq};

/// How many slots a request for blocks covers, and how many such requests may be open.
const BATCH: u64 = 32;
const MOST_BATCHES: usize = 4;

/// How many blocks may wait for their data or to be saved.
const MOST_LINKED: usize = 256;

/// How many slots a request for data covers at most. All that comes in one answer is checked
/// together, and the more that is, the less each column and each signature takes. Lighthouse and
/// Prysm also take 32 slots of older blocks at a time, and Teku takes 50.
const DATA_SPAN: u64 = 32;

/// How many columns such a request asks for at most, if it is for more than one block. An answer
/// stays in memory until it is checked, so a node that keeps all 128 columns asks for those of 16
/// slots.
const MOST_COLUMNS: u64 = 2048;

/// How many requests are open at once, for all kinds together. One node gets one at a time.
const MOST_OPEN: usize = 4;

/// How long a node is left alone after it has failed, and how long to wait after all nodes
/// were tried.
const REST: u64 = 10_000;
const AGAIN: u64 = 10_000;

/// After this many faults, a node isn't left alone for longer.
const MOST_FAULTS: u64 = 6;

/// The numbers of requests begin here, so that they aren't those of the pool.
const FIRST_NUMBER: u64 = 1 << 62;

/// Those of a plan that only fetches columns begin here.
const FILL_NUMBER: u64 = FIRST_NUMBER + (1 << 61);

const NO_ROOT: Root = [0; 32];

/// What fetching older blocks needs to know of a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Link {
    pub slot: u64,
    pub root: Root,
    pub parent: Root,
}

/// From Gloas on, what a block's bid promises.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bid {
    /// The hash of the payload that the block promises.
    pub block_hash: Root,
    /// The hash of the payload that it builds on.
    pub parent_hash: Root,
    /// Whether that payload has blobs.
    pub has_blobs: bool,
}

/// What else a block has, by its fork.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Needs {
    /// How many blobs come as sidecars, as in Deneb and Electra.
    pub blobs: u64,
    /// Whether it has blobs that come as columns, as in Fulu.
    pub columns: bool,
    /// From Gloas on, its bid. Its payload is in the chain if the block after it builds on it.
    pub bid: Option<Bid>,
}

/// From which slots on data has to come with the blocks, as the specs want nodes to keep it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Windows {
    pub blobs_from: u64,
    pub columns_from: u64,
}

/// A block with all that has to be saved with it.
pub struct Done {
    pub block: Block,
    /// The blobs or the columns, by their numbers.
    pub data: Vec<(u64, Vec<u8>)>,
    /// From Gloas on, its payload's envelope, if the payload is in the chain.
    pub payload: Option<Vec<u8>>,
    /// The node that sent the block.
    pub from: u64,
}

/// What a request was for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DataKind {
    Blobs,
    Columns,
    Payloads,
}

struct Helper {
    peer: u64,
    status: StatusV2,
    columns: Vec<u64>,
    is_busy: bool,
    wait_until: u64,
    /// The number of the last request that it got.
    last: u64,
    /// How often it was to blame.
    faults: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Asked,
    Answered,
}

/// A range of slots whose blocks are asked for.
struct Batch {
    first: u64,
    count: u64,
    state: State,
    number: u64,
    peer: u64,
    tried: Vec<u64>,
    retry_at: u64,
    blocks: Vec<(Block, Needs)>,
}

/// The block that is awaited, asked for by its root.
struct Lookup {
    root: Root,
    number: u64,
    peer: u64,
    is_asked: bool,
    tried: Vec<u64>,
    retry_at: u64,
    found: Option<(Block, Needs)>,
}

/// A range that a node said had no blocks.
struct Empty {
    peer: u64,
    first: u64,
    last: u64,
}

/// A block whose root is right, which waits for its data.
struct Linked {
    block: Block,
    from: u64,
    needs: Needs,
    /// The blobs or columns that aren't here yet.
    missing: Vec<u64>,
    data: Vec<(u64, Vec<u8>)>,
    needs_payload: bool,
    payload: Option<Vec<u8>>,
    tried: Vec<u64>,
    is_asked: bool,
    ask_at: u64,
}

impl Linked {
    fn is_done(&self) -> bool {
        self.missing.is_empty() && (!self.needs_payload || self.payload.is_some())
    }

    /// What it waits for first.
    fn lacks(&self) -> Option<DataKind> {
        if !self.missing.is_empty() {
            if self.needs.blobs > 0 {
                return Some(DataKind::Blobs);
            }
            return Some(DataKind::Columns);
        }
        if self.needs_payload && self.payload.is_none() {
            return Some(DataKind::Payloads);
        }
        None
    }
}

struct DataAsk {
    number: u64,
    peer: u64,
    kind: DataKind,
    roots: Vec<Root>,
}

pub struct Backfill {
    /// The oldest block whose root is known to be right. All newer ones are saved or linked.
    oldest: Link,
    /// The hash of the payload that the oldest block builds on, from Gloas on.
    child_hash: Option<Root>,
    /// Blocks at or before this slot aren't needed.
    target: u64,
    /// The root of the genesis block, if it is known. It is never asked for.
    genesis: Option<Root>,
    /// The columns that this node keeps.
    columns: Vec<u64>,
    helpers: Vec<Helper>,
    /// The newest first.
    batches: Vec<Batch>,
    /// All slots from this one on were asked for.
    bottom: u64,
    lookup: Option<Lookup>,
    empties: Vec<Empty>,
    /// The newest first.
    linked: Vec<Linked>,
    data_asks: Vec<DataAsk>,
    number: u64,
    blames: Vec<(u64, Blame)>,
    /// The time of the last call that told it.
    now: u64,
}

/// The highest slot of a range.
fn last_of(first: u64, count: u64) -> u64 {
    first.saturating_add(count.saturating_sub(1))
}

impl Backfill {
    /// Starts below a block that is on the disk with all after it. `child_hash` is what it
    /// builds on from Gloas on. Blocks at or before `target` are the last that are needed.
    pub fn new(
        oldest: Link,
        child_hash: Option<Root>,
        target: u64,
        genesis: Option<Root>,
        columns: Vec<u64>,
    ) -> Backfill {
        Backfill {
            oldest,
            child_hash,
            target,
            genesis,
            columns,
            helpers: Vec::new(),
            batches: Vec::new(),
            bottom: oldest.slot,
            lookup: None,
            empties: Vec::new(),
            linked: Vec::new(),
            data_asks: Vec::new(),
            number: FIRST_NUMBER,
            blames: Vec::new(),
            now: 0,
        }
    }

    /// Fetches only the columns of blocks that `add_wanted` gives it, which are on the disk.
    /// Its requests have other numbers than those of `new`, and than those of an earlier plan
    /// for columns, whose last one is `after`. So what still comes for that one isn't taken for
    /// an answer to this one.
    pub fn for_columns(columns: Vec<u64>, after: u64) -> Backfill {
        let none = Link {
            slot: 0,
            root: NO_ROOT,
            parent: NO_ROOT,
        };
        let mut plan = Backfill::new(none, None, 0, None, columns);
        plan.number = FILL_NUMBER.max(after);
        plan
    }

    /// The number of the newest request.
    pub fn last_number(&self) -> u64 {
        self.number
    }

    /// Whether the answer to a request belongs to a plan, of either kind.
    pub fn owns(number: u64) -> bool {
        number >= FIRST_NUMBER
    }

    /// Whether the answer to a request belongs to a plan of `for_columns`.
    pub fn is_for_columns(number: u64) -> bool {
        number >= FILL_NUMBER
    }

    /// The oldest block whose root is right.
    pub fn oldest(&self) -> Link {
        self.oldest
    }

    /// Whether all needed blocks are linked. They may still wait for their data.
    pub fn is_linked(&self) -> bool {
        let parent = self.oldest.parent;
        self.oldest.slot <= self.target || parent == NO_ROOT || self.genesis == Some(parent)
    }

    /// Whether there is nothing left to do.
    pub fn is_done(&self) -> bool {
        self.is_linked() && self.linked.is_empty()
    }

    /// Also fetches what the oldest block lacks of its blobs or columns, as the first that
    /// is done. That block is on the disk already.
    pub fn add_data_of(&mut self, block: Block, needs: Needs, missing: Vec<u64>) {
        if missing.is_empty() || block.place.root != self.oldest.root || !self.linked.is_empty() {
            return;
        }
        self.linked.push(Linked {
            block,
            from: 0,
            needs,
            missing,
            data: Vec::new(),
            needs_payload: false,
            payload: None,
            tried: Vec::new(),
            is_asked: false,
            ask_at: 0,
        });
    }

    /// A block on the disk whose columns are fetched, older than those before. Those that
    /// lack nothing are done at once, after the newer ones.
    pub fn add_wanted(&mut self, block: Block, needs: Needs, missing: Vec<u64>) {
        self.linked.push(Linked {
            block,
            from: 0,
            needs,
            missing,
            data: Vec::new(),
            needs_payload: false,
            payload: None,
            tried: Vec::new(),
            is_asked: false,
            ask_at: 0,
        });
    }

    /// The node keeps other columns now. The blocks that wait for columns wait for those
    /// that are new as well, and so do blocks that come later.
    pub fn keep_columns(&mut self, columns: Vec<u64>) {
        for linked in self.linked.iter_mut() {
            let has_columns = !linked.missing.is_empty() || !linked.data.is_empty();
            if linked.needs.blobs > 0 || !has_columns {
                continue;
            }
            for column in &columns {
                let is_here = linked.data.iter().any(|(index, _)| index == column);
                if !is_here && !linked.missing.contains(column) {
                    linked.missing.push(*column);
                }
            }
        }
        self.columns = columns;
    }

    /// Starts again below a block that is on the disk, as after a block whose signature was
    /// wrong. What the nodes have stays known, but nothing that was asked for is awaited.
    /// `culprit` sent what was wrong.
    pub fn start_again(&mut self, oldest: Link, child_hash: Option<Root>, culprit: Option<u64>) {
        let helpers = std::mem::take(&mut self.helpers);
        let (number, blames, now) = (self.number, std::mem::take(&mut self.blames), self.now);
        *self = Backfill::new(
            oldest,
            child_hash,
            self.target,
            self.genesis,
            self.columns.clone(),
        );
        self.helpers = helpers;
        for helper in self.helpers.iter_mut() {
            helper.is_busy = false;
        }
        self.number = number;
        self.blames = blames;
        self.now = now;
        if let Some(peer) = culprit {
            self.blame_peer(peer, Blame::BadBlock);
        }
    }

    /// The slot after which the chain needs no more blocks. It only grows.
    pub fn set_target(&mut self, target: u64) {
        self.target = self.target.max(target);
    }

    pub fn take_blames(&mut self) -> Vec<(u64, Blame)> {
        std::mem::take(&mut self.blames)
    }

    /// Notes what a node has. `columns` are those that it keeps.
    pub fn update(&mut self, peer: u64, status: StatusV2, columns: Vec<u64>) {
        for helper in self.helpers.iter_mut() {
            if helper.peer == peer {
                helper.status = status;
                helper.columns = columns;
                return;
            }
        }
        self.helpers.push(Helper {
            peer,
            status,
            columns,
            is_busy: false,
            wait_until: 0,
            last: 0,
            faults: 0,
        });
    }

    /// A node is gone, and so are the answers that it still owed.
    pub fn remove(&mut self, peer: u64, now: u64) {
        let mut numbers = Vec::new();
        for batch in &self.batches {
            if batch.state == State::Asked && batch.peer == peer {
                numbers.push(batch.number);
            }
        }
        if let Some(lookup) = &self.lookup
            && lookup.is_asked
            && lookup.peer == peer
        {
            numbers.push(lookup.number);
        }
        for ask in &self.data_asks {
            if ask.peer == peer {
                numbers.push(ask.number);
            }
        }
        for number in numbers {
            self.end(number, false, now);
        }
        self.helpers.retain(|helper| helper.peer != peer);
    }

    /// A node did something wrong, so it is left alone for longer each time.
    fn blame_peer(&mut self, peer: u64, blame: Blame) {
        self.blames.push((peer, blame));
        let now = self.now;
        if let Some(helper) = self.helper(peer) {
            helper.faults = helper.faults.saturating_add(1);
            let rest = REST.saturating_mul(helper.faults.min(MOST_FAULTS));
            helper.wait_until = helper.wait_until.max(now.saturating_add(rest));
        }
    }

    fn helper(&mut self, peer: u64) -> Option<&mut Helper> {
        for helper in self.helpers.iter_mut() {
            if helper.peer == peer {
                return Some(helper);
            }
        }
        None
    }

    /// A block that came as the answer to a request. It is of use if it was asked for.
    pub fn take_block(&mut self, number: u64, block: Block, needs: Needs) {
        let slot = block.place.slot;
        let mut wrong = None;
        for batch in self.batches.iter_mut() {
            if batch.number == number && batch.state == State::Asked {
                let is_in = slot >= batch.first && slot <= last_of(batch.first, batch.count);
                if is_in && (batch.blocks.len() as u64) < batch.count {
                    batch.blocks.push((block, needs));
                    return;
                }
                wrong = Some(batch.peer);
                break;
            }
        }
        if wrong.is_none()
            && let Some(lookup) = &mut self.lookup
            && lookup.is_asked
            && lookup.number == number
        {
            if block.place.root == lookup.root && lookup.found.is_none() {
                lookup.found = Some((block, needs));
                return;
            }
            wrong = Some(lookup.peer);
        }
        if let Some(peer) = wrong {
            self.blame_peer(peer, Blame::BadBlock);
        }
    }

    /// A block that waits for its data, so that the caller can check what comes for it.
    pub fn block(&self, root: &Root) -> Option<&Block> {
        for linked in &self.linked {
            if linked.block.place.root == *root {
                return Some(&linked.block);
            }
        }
        None
    }

    fn data_ask(&self, number: u64, kind: DataKind, root: &Root) -> Option<u64> {
        for ask in &self.data_asks {
            if ask.number == number && ask.kind == kind && ask.roots.contains(root) {
                return Some(ask.peer);
            }
        }
        None
    }

    /// The request for data that an answer belongs to.
    pub fn kind_of(&self, number: u64) -> Option<DataKind> {
        for ask in &self.data_asks {
            if ask.number == number {
                return Some(ask.kind);
            }
        }
        None
    }

    /// A blob or a column that was checked against its block. Gives whether it was of use.
    pub fn take_data(
        &mut self,
        number: u64,
        kind: DataKind,
        root: &Root,
        index: u64,
        ssz: Vec<u8>,
    ) -> bool {
        if kind == DataKind::Payloads || self.data_ask(number, kind, root).is_none() {
            return false;
        }
        for linked in self.linked.iter_mut() {
            if linked.block.place.root == *root && linked.missing.contains(&index) {
                linked.missing.retain(|other| *other != index);
                linked.data.push((index, ssz));
                return true;
            }
        }
        false
    }

    /// A payload's envelope that was checked against its block.
    pub fn take_payload(&mut self, number: u64, root: &Root, ssz: Vec<u8>) -> bool {
        if self.data_ask(number, DataKind::Payloads, root).is_none() {
            return false;
        }
        for linked in self.linked.iter_mut() {
            if linked.block.place.root == *root && linked.needs_payload && linked.payload.is_none()
            {
                linked.payload = Some(ssz);
                return true;
            }
        }
        false
    }

    /// Something that an answer had was wrong.
    pub fn blame(&mut self, number: u64) {
        let mut peer = None;
        for ask in &self.data_asks {
            if ask.number == number {
                peer = Some(ask.peer);
            }
        }
        for batch in &self.batches {
            if batch.number == number {
                peer = Some(batch.peer);
            }
        }
        if let Some(lookup) = &self.lookup
            && lookup.number == number
        {
            peer = Some(lookup.peer);
        }
        if let Some(peer) = peer {
            self.blame_peer(peer, Blame::BadBlock);
        }
    }

    /// The answer to a request is over. `is_good` says whether it ended as it should.
    pub fn end(&mut self, number: u64, is_good: bool, now: u64) {
        self.now = self.now.max(now);
        let mut peer = None;
        for batch in self.batches.iter_mut() {
            if batch.number == number && batch.state == State::Asked {
                peer = Some(batch.peer);
                if is_good {
                    batch.state = State::Answered;
                } else {
                    batch.state = State::Waiting;
                    batch.tried.push(batch.peer);
                    batch.blocks.clear();
                }
            }
        }
        if let Some(lookup) = &mut self.lookup
            && lookup.is_asked
            && lookup.number == number
        {
            peer = Some(lookup.peer);
            lookup.is_asked = false;
            if lookup.found.is_none() {
                lookup.tried.push(lookup.peer);
            }
        }
        let mut ask = None;
        let all = std::mem::take(&mut self.data_asks);
        for one in all {
            if ask.is_none() && one.number == number {
                ask = Some(one);
            } else {
                self.data_asks.push(one);
            }
        }
        if let Some(ask) = ask {
            peer = Some(ask.peer);
            for linked in self.linked.iter_mut() {
                if ask.roots.contains(&linked.block.place.root) {
                    linked.is_asked = false;
                    if linked.lacks() == Some(ask.kind) {
                        linked.tried.push(ask.peer);
                    }
                }
            }
        }
        if let Some(peer) = peer
            && let Some(helper) = self.helper(peer)
        {
            helper.is_busy = false;
            if !is_good {
                helper.wait_until = now.saturating_add(REST);
            }
        }
    }

    /// The blocks that have all they need, newest first, up to the first that doesn't.
    pub fn take_done(&mut self) -> Vec<Done> {
        let mut count = 0usize;
        for linked in &self.linked {
            if !linked.is_done() {
                break;
            }
            count = count.saturating_add(1);
        }
        let rest = self.linked.split_off(count.min(self.linked.len()));
        let done = std::mem::replace(&mut self.linked, rest);
        let mut all = Vec::with_capacity(done.len());
        for linked in done {
            all.push(Done {
                block: linked.block,
                data: linked.data,
                payload: linked.payload,
                from: linked.from,
            });
        }
        all
    }

    /// A block whose root is right becomes the oldest.
    fn link(&mut self, block: Block, needs: Needs, from: u64, windows: &Windows) {
        let slot = block.place.slot;
        let mut missing = Vec::new();
        let mut needs_payload = false;
        match needs.bid {
            Some(bid) => {
                needs_payload = self.child_hash == Some(bid.block_hash);
                if needs_payload && bid.has_blobs && slot >= windows.columns_from {
                    missing = self.columns.clone();
                }
            }
            None => {
                if needs.blobs > 0 && slot >= windows.blobs_from {
                    for index in 0..needs.blobs {
                        missing.push(index);
                    }
                } else if needs.columns && slot >= windows.columns_from {
                    missing = self.columns.clone();
                }
            }
        }
        self.child_hash = needs.bid.map(|bid| bid.parent_hash);
        self.oldest = Link {
            slot,
            root: block.place.root,
            parent: block.signed.message.parent_root,
        };
        // Whoever said that there was nothing between this block and the one after it was
        // right.
        self.empties.clear();
        self.linked.push(Linked {
            block,
            from,
            needs,
            missing,
            data: Vec::new(),
            needs_payload,
            payload: None,
            tried: Vec::new(),
            is_asked: false,
            ask_at: 0,
        });
    }

    /// What to ask for now. `may_ask` is false while the head needs the other nodes more.
    pub fn next(&mut self, now: u64, windows: &Windows, may_ask: bool) -> Vec<Ask> {
        let mut asks = Vec::new();
        self.now = self.now.max(now);
        self.forget_old_data(windows);
        self.resolve(windows);
        self.advance(windows);
        if !may_ask {
            return asks;
        }
        self.ask_for_data(now, &mut asks);
        self.ask_for_blocks(now, &mut asks);
        self.ask_for_lookup(now, &mut asks);
        asks
    }

    /// Data that the specs don't want kept any more needn't come.
    fn forget_old_data(&mut self, windows: &Windows) {
        for linked in self.linked.iter_mut() {
            let slot = linked.block.place.slot;
            let from = if linked.needs.blobs > 0 && linked.needs.bid.is_none() {
                windows.blobs_from
            } else {
                windows.columns_from
            };
            if slot < from {
                linked.missing.clear();
            }
        }
    }

    /// The awaited block came by its root. Whoever left it out of a range is to blame, and
    /// so is whoever sent another block in its place.
    fn resolve(&mut self, windows: &Windows) {
        let Some(lookup) = &mut self.lookup else {
            return;
        };
        if lookup.is_asked {
            return;
        }
        let Some((block, needs)) = lookup.found.take() else {
            return;
        };
        let from = lookup.peer;
        self.lookup = None;
        let slot = block.place.slot;
        if block.place.root != self.oldest.parent || slot >= self.oldest.slot {
            return;
        }
        // Ranges that were said to be empty, but weren't, are asked for again, from others.
        let mut again = Vec::new();
        let mut blamed = Vec::new();
        for empty in &self.empties {
            if empty.first <= slot && slot <= empty.last {
                blamed.push((empty.peer, Blame::Withheld));
                let last = empty.last.min(slot.saturating_sub(1));
                if empty.first <= last {
                    again.push(Batch {
                        first: empty.first,
                        count: last.saturating_sub(empty.first).saturating_add(1),
                        state: State::Waiting,
                        number: 0,
                        peer: 0,
                        tried: vec![empty.peer],
                        retry_at: 0,
                        blocks: Vec::new(),
                    });
                }
            }
        }
        if let Some(batch) = self.batches.first_mut() {
            let mut has_older = false;
            let mut is_wrong = false;
            for (other, _) in &batch.blocks {
                let other_slot = other.place.slot;
                has_older = has_older || other_slot < slot;
                is_wrong = is_wrong || (other_slot >= slot && other_slot < self.oldest.slot);
            }
            let is_in = batch.first <= slot && slot <= last_of(batch.first, batch.count);
            // A block that isn't in the chain, or a range with one left out between others,
            // where the specs want them all from the first slot on.
            let blame = if is_wrong {
                Some(Blame::BadBlock)
            } else if is_in && has_older {
                Some(Blame::Withheld)
            } else {
                None
            };
            if let Some(blame) = blame {
                blamed.push((batch.peer, blame));
                batch.tried.push(batch.peer);
                batch.state = State::Waiting;
                batch.blocks.clear();
            }
        }
        again.append(&mut self.batches);
        self.batches = again;
        for (peer, blame) in blamed {
            self.blame_peer(peer, blame);
        }
        self.link(block, needs, from, windows);
    }

    /// Links the blocks of the answers in the order of their slots, newest first.
    fn advance(&mut self, windows: &Windows) {
        for _ in 0..self.batches.len() {
            if self.lookup.is_some() || self.is_linked() {
                return;
            }
            let Some(batch) = self.batches.first_mut() else {
                return;
            };
            if batch.state != State::Answered {
                return;
            }
            let (peer, first, top) = (batch.peer, batch.first, last_of(batch.first, batch.count));
            let mut blocks = std::mem::take(&mut batch.blocks);
            blocks.sort_by_key(|(block, _)| block.place.slot);
            let mut kept = Vec::new();
            let mut is_stuck = false;
            blocks.reverse();
            for (block, needs) in blocks {
                if is_stuck {
                    kept.push((block, needs));
                } else if block.place.slot >= self.oldest.slot {
                    // The awaited block was found by its root after this was asked for.
                } else if block.place.root == self.oldest.parent && !self.is_linked() {
                    self.link(block, needs, peer, windows);
                } else if self.is_linked() {
                    // Nothing more is needed.
                } else {
                    is_stuck = true;
                    kept.push((block, needs));
                }
            }
            if is_stuck {
                kept.reverse();
                if let Some(batch) = self.batches.first_mut() {
                    batch.blocks = kept;
                }
                self.lookup = Some(Lookup {
                    root: self.oldest.parent,
                    number: 0,
                    peer: 0,
                    is_asked: false,
                    tried: Vec::new(),
                    retry_at: 0,
                    found: None,
                });
                return;
            }
            let last = self.oldest.slot.saturating_sub(1).min(top);
            if first <= last {
                self.empties.push(Empty { peer, first, last });
            }
            if !self.batches.is_empty() {
                self.batches.remove(0);
            }
        }
        // Below the last range there may still be the parent, before the target.
        let is_open = self.batches.is_empty() && self.bottom <= self.lowest();
        if is_open && self.lookup.is_none() && !self.is_linked() {
            self.lookup = Some(Lookup {
                root: self.oldest.parent,
                number: 0,
                peer: 0,
                is_asked: false,
                tried: Vec::new(),
                retry_at: 0,
                found: None,
            });
        }
    }

    /// The lowest slot that ranges ask for. The genesis block has no signature, so it only
    /// comes by its root.
    fn lowest(&self) -> u64 {
        self.target.max(1)
    }

    fn open_count(&self) -> usize {
        let mut count = self.data_asks.len();
        for batch in &self.batches {
            if batch.state == State::Asked {
                count = count.saturating_add(1);
            }
        }
        if self.lookup.as_ref().is_some_and(|lookup| lookup.is_asked) {
            count = count.saturating_add(1);
        }
        count
    }

    /// The node to ask next: of those that suit, the one that wasn't asked for longest.
    fn choose(&self, now: u64, suits: &impl Fn(&Helper) -> bool) -> Option<u64> {
        if self.open_count() >= MOST_OPEN {
            return None;
        }
        let mut best: Option<&Helper> = None;
        for helper in &self.helpers {
            if helper.is_busy || helper.wait_until > now || !suits(helper) {
                continue;
            }
            if best.is_none_or(|best| helper.last < best.last) {
                best = Some(helper);
            }
        }
        best.map(|helper| helper.peer)
    }

    fn ask(&mut self, peer: u64, request: Request, asks: &mut Vec<Ask>) -> u64 {
        self.number = self.number.saturating_add(1);
        let number = self.number;
        if let Some(helper) = self.helper(peer) {
            helper.is_busy = true;
            helper.last = number;
        }
        asks.push(Ask {
            peer,
            number,
            request,
        });
        number
    }

    fn ask_for_blocks(&mut self, now: u64, asks: &mut Vec<Ask>) {
        if self.lookup.is_some() || self.is_linked() {
            return;
        }
        // New ranges, as long as there is room.
        for _ in 0..MOST_BATCHES {
            let held = self
                .linked
                .len()
                .saturating_add(self.batches.len().saturating_mul(BATCH as usize));
            if self.batches.len() >= MOST_BATCHES || held >= MOST_LINKED {
                break;
            }
            let lowest = self.lowest();
            if self.bottom <= lowest {
                break;
            }
            let last = self.bottom.saturating_sub(1);
            let first = last.saturating_sub(BATCH.saturating_sub(1)).max(lowest);
            self.bottom = first;
            self.batches.push(Batch {
                first,
                count: last.saturating_sub(first).saturating_add(1),
                state: State::Waiting,
                number: 0,
                peer: 0,
                tried: Vec::new(),
                retry_at: 0,
                blocks: Vec::new(),
            });
        }
        for place in 0..self.batches.len() {
            let Some(batch) = self.batches.get(place) else {
                break;
            };
            if batch.state != State::Waiting || batch.retry_at > now {
                continue;
            }
            let (first, count) = (batch.first, batch.count);
            let tried = batch.tried.clone();
            let last = last_of(first, count);
            let suits = |helper: &Helper| {
                helper.status.earliest_available_slot <= first
                    && helper.status.head_slot >= last
                    && !tried.contains(&helper.peer)
            };
            let Some(peer) = self.choose(now, &suits) else {
                if self.open_count() >= MOST_OPEN {
                    return;
                }
                // All were tried, so they are asked again later.
                if let Some(batch) = self.batches.get_mut(place)
                    && !batch.tried.is_empty()
                {
                    batch.tried.clear();
                    batch.retry_at = now.saturating_add(AGAIN);
                }
                continue;
            };
            let request = Request::BlocksByRange(BlocksByRange {
                start_slot: first,
                count,
                step: 1,
            });
            let number = self.ask(peer, request, asks);
            if let Some(batch) = self.batches.get_mut(place) {
                batch.state = State::Asked;
                batch.number = number;
                batch.peer = peer;
            }
        }
    }

    fn ask_for_lookup(&mut self, now: u64, asks: &mut Vec<Ask>) {
        let Some(lookup) = &self.lookup else {
            return;
        };
        if lookup.is_asked || lookup.found.is_some() || lookup.retry_at > now {
            return;
        }
        let (root, tried) = (lookup.root, lookup.tried.clone());
        let Some(peer) = self.choose(now, &|helper: &Helper| !tried.contains(&helper.peer)) else {
            let has_tried_all = self
                .helpers
                .iter()
                .all(|helper| tried.contains(&helper.peer));
            if let Some(lookup) = &mut self.lookup
                && has_tried_all
                && !lookup.tried.is_empty()
            {
                lookup.tried.clear();
                lookup.retry_at = now.saturating_add(AGAIN);
            }
            return;
        };
        let request = Request::BlocksByRoot(Seq::new(vec![root]));
        let number = self.ask(peer, request, asks);
        if let Some(lookup) = &mut self.lookup {
            lookup.is_asked = true;
            lookup.number = number;
            lookup.peer = peer;
        }
    }

    /// Asks for the data of blocks that are linked, a span of slots at a time.
    fn ask_for_data(&mut self, now: u64, asks: &mut Vec<Ask>) {
        for _ in 0..MOST_OPEN {
            if !self.ask_for_some_data(now, asks) {
                return;
            }
        }
    }

    /// Whether a node can be asked for the data of a block now.
    fn can_give(helper: &Helper, linked: &Linked, kind: DataKind, now: u64) -> bool {
        let slot = linked.block.place.slot;
        if linked.is_asked
            || linked.ask_at > now
            || linked.tried.contains(&helper.peer)
            || linked.lacks() != Some(kind)
            || helper.status.earliest_available_slot > slot
            || helper.status.head_slot < slot
        {
            return false;
        }
        kind != DataKind::Columns
            || linked
                .missing
                .iter()
                .any(|column| helper.columns.contains(column))
    }

    fn ask_for_some_data(&mut self, now: u64, asks: &mut Vec<Ask>) -> bool {
        // The newest block that lacks something decides what is asked for.
        let mut kind = None;
        for linked in &self.linked {
            if !linked.is_asked && linked.ask_at <= now && linked.lacks().is_some() {
                kind = linked.lacks();
                break;
            }
        }
        let Some(kind) = kind else {
            return false;
        };
        let suits = |helper: &Helper| {
            self.linked
                .iter()
                .any(|linked| Backfill::can_give(helper, linked, kind, now))
        };
        let Some(peer) = self.choose(now, &suits) else {
            self.rest_data(now, kind);
            return false;
        };
        let Some(helper) = self.helpers.iter().find(|helper| helper.peer == peer) else {
            return false;
        };
        let mut roots = Vec::new();
        let mut columns: Vec<u64> = Vec::new();
        let (mut newest, mut oldest) = (0u64, u64::MAX);
        for linked in &self.linked {
            let slot = linked.block.place.slot;
            if !Backfill::can_give(helper, linked, kind, now) {
                continue;
            }
            if !roots.is_empty() {
                let before = newest.saturating_sub(slot);
                let asked = before
                    .saturating_add(1)
                    .saturating_mul(columns.len() as u64);
                if before >= DATA_SPAN || asked > MOST_COLUMNS {
                    break;
                }
            }
            if roots.is_empty() {
                newest = slot;
            }
            oldest = slot;
            roots.push(linked.block.place.root);
            for column in &linked.missing {
                if helper.columns.contains(column) && !columns.contains(column) {
                    columns.push(*column);
                }
            }
        }
        if roots.is_empty() {
            return false;
        }
        columns.sort_unstable();
        let range = SlotRange {
            start_slot: oldest,
            count: newest.saturating_sub(oldest).saturating_add(1),
        };
        let request = match kind {
            DataKind::Blobs => Request::BlobsByRange(range),
            DataKind::Payloads => Request::PayloadsByRange(range),
            DataKind::Columns => Request::ColumnsByRange(ColumnsByRange {
                start_slot: range.start_slot,
                count: range.count,
                columns: Seq::new(columns),
            }),
        };
        let number = self.ask(peer, request, asks);
        for linked in self.linked.iter_mut() {
            if roots.contains(&linked.block.place.root) {
                linked.is_asked = true;
            }
        }
        self.data_asks.push(DataAsk {
            number,
            peer,
            kind,
            roots,
        });
        true
    }

    /// Lets all nodes be asked again for data that none of them had, after a while.
    fn rest_data(&mut self, now: u64, kind: DataKind) {
        let helpers = &self.helpers;
        for linked in self.linked.iter_mut() {
            if linked.is_asked || linked.ask_at > now || linked.lacks() != Some(kind) {
                continue;
            }
            let has_tried_all = helpers
                .iter()
                .all(|helper| linked.tried.contains(&helper.peer));
            if has_tried_all && !linked.tried.is_empty() {
                linked.tried.clear();
                linked.ask_at = now.saturating_add(AGAIN);
            }
        }
    }

    /// How many blocks wait for their data.
    pub fn waiting(&self) -> usize {
        self.linked.len()
    }
}
