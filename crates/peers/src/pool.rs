// The blocks that wait for something, and what to ask other nodes for.
//
// All blocks go through here, whether they came by gossip, for a range of slots, or by
// their roots. A block is ready once its parent is in the chain and its columns are here,
// or before Fulu its blobs.
// From Gloas on, it is the payload that needs the columns, and the block needs the payload
// that it builds on. The `Shelf` has the payloads.
// Far behind the others, blocks are asked for by their slots. A parent that is missing
// after that is asked for by its root, so whoever leaves blocks out, or is on another
// fork, only makes more requests necessary.

use crate::pace::{Kind, Pace};
use crate::shares::{OWN, Room, Waiting, without};
use crate::shelf::{ReadyPayload, Shelf, WholePayload};
use follow::{Block, Place};
use reqresp::{BlocksByRange, ColumnIds, Request, StatusV2};
use types::network::{BlobIdentifier, DataColumnsByRootIdentifier};
use types::{BeaconBlock, Root, Seq, Spec};

/// How many slots are asked for at once, and how many blocks may wait while there are
/// more to ask for.
const BATCH: u64 = 32;
const BUFFER: usize = 160;

/// How close a node should be to join gossip. This is not a download threshold.
const NEAR: u64 = 32;

/// If so many slots are empty before a block whose parent is missing, a node may have left out
/// the end of its answer, as the specs allow. Then the blocks of all these slots are asked for
/// at once, and not one after the other by their roots.
const GAP: u64 = 4;

/// A node that is so many slots behind most others has fallen behind, such as after its
/// computer slept. This is more than `NEAR`, so that it doesn't change its mind all the time.
const FALLEN: u64 = 128;

/// More blocks than this never wait.
const MOST_HELD: usize = 512;

/// So many blocks of one node may wait that it has sent without being asked, and so many bytes of
/// them. One key of any validator can sign such blocks for all slots. A block has at most 10 MiB,
/// but hardly any has one.
const MOST_GIFTS: usize = 16;
const MOST_GIFT_BYTES: usize = 16 << 20;

/// The same for all nodes together, so that these blocks never fill the pool, as Lodestar keeps
/// them apart from those that it asked for. With more, whoever has the most gives way.
const GIFTS: Room = Room {
    places: MOST_HELD / 4,
    bytes: 64 << 20,
};

/// How many blobs are asked for at once, of `MAX_REQUEST_BLOB_SIDECARS`.
const MOST_BLOBS: usize = 128;

/// How many columns may wait for their blocks.
const MOST_EARLY: usize = 1024;

/// How many requests of each kind a node gets at a time, `MAX_CONCURRENT_REQUESTS` in the
/// specs.
const MOST_OPEN: u64 = 2;

/// Others are asked, too, for what a node owes for longer than so many times what the
/// quickest takes, and this many milliseconds.
const SLOW: u64 = 2;
const LEEWAY: u64 = 200;

/// Before any speed is known, give an idle helper a turn on a stalled first range.
const FIRST_RANGE_WAIT: u64 = 2_000;

/// Distinct ranges to try before the first fast answer, apart from a backup.
const PROBES: usize = 3;

/// An answer that lacks something counts as so much slower, or whoever has nothing would be
/// the quickest.
const LACK: u64 = 2000;

/// The most blocks whose columns or payloads are asked for in a request. Nodes take their
/// time over payloads, so a few come from each of many nodes, the oldest first.
const MOST_IDS: usize = 8;

/// How long a node is left alone after it has failed.
const REST: u64 = 10_000;

/// How long columns have to come by gossip, before anyone is asked for them, and how long
/// to wait after all nodes were asked.
const GRACE: u64 = 1500;
const AGAIN: u64 = 2000;

/// How many bad blocks are remembered, and how many bad copies of good ones.
const MOST_BAD: usize = 512;

/// After so many nodes had no block with a root, it is given up.
const MOST_TRIES: usize = 12;

/// How long to wait before a block that nobody had is asked for again.
const PAUSE: u64 = 10_000;

/// A request to a node, with a number for its answer.
pub struct Ask {
    pub peer: u64,
    pub number: u64,
    pub request: Request,
}

/// What a node did wrong, as far as this shows here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Blame {
    /// It left out a block, or something that it said it had.
    Withheld,
    /// It sent a block that can't be right.
    BadBlock,
}

/// What is wrong with a block that was ready.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flaw {
    /// Its proposer hasn't signed it. The root doesn't say which signature is with it, so
    /// this may be a bad copy of a good block.
    Signature,
    /// It breaks the rules.
    Block,
    /// The execution client refuses its payload, which whoever sent it may not know.
    Payload,
}

/// A block that can be added to the chain.
pub struct Ready {
    pub block: Block,
    pub from: u64,
    /// Whether nobody asked for it.
    pub is_gift: bool,
    /// The numbers of its columns, and their SSZ.
    pub columns: Vec<(u64, Vec<u8>)>,
}

struct Helper {
    peer: u64,
    status: StatusV2,
    columns: Vec<u64>,
    pace: Pace,
    wait_until: u64,
    /// The number of the last request that it got.
    last: u64,
}

#[derive(Clone, PartialEq)]
enum Goal {
    /// The first slot, and how many.
    Range(u64, u64),
    Block(Root),
    Columns(Vec<Root>),
    /// The payloads of these blocks.
    Payloads(Vec<Root>),
}

impl Goal {
    fn kind(&self) -> Kind {
        match self {
            Goal::Range(..) | Goal::Block(_) => Kind::Blocks,
            Goal::Columns(_) => Kind::Columns,
            Goal::Payloads(_) => Kind::Payloads,
        }
    }
}

struct Asked {
    number: u64,
    peer: u64,
    goal: Goal,
    /// When.
    at: u64,
    /// Only new blocks count as progress. A range may run for many slots.
    last_block: u64,
    blocks: u64,
    /// Whether others were asked for the same since.
    is_late: bool,
}

/// Whom to ask.
enum Choice {
    Ask(u64),
    /// It is quickest to wait until a node is done with what it was asked for.
    Wait,
    Nobody,
}

struct Held {
    block: Block,
    /// Those that came later have a higher number.
    order: u64,
    from: u64,
    is_gift: bool,
    missing: Vec<u64>,
    /// Whether what is missing are blobs, which all nodes have, rather than columns.
    is_blobs: bool,
    columns: Vec<(u64, Vec<u8>)>,
    /// Who was asked for its columns.
    tried: Vec<u64>,
    is_asked: bool,
    /// Nobody is asked for columns before this time.
    ask_at: u64,
    /// It isn't ready before this time.
    ready_at: u64,
    /// The slot after which the blocks before this one were asked for by their slots.
    filled_from: Option<u64>,
}

struct Wanted {
    root: Root,
    /// Who should have it.
    hint: u64,
    tried: Vec<u64>,
    is_asked: bool,
}

struct Early {
    root: Root,
    index: u64,
    ssz: Vec<u8>,
}

pub struct Pool {
    helpers: Vec<Helper>,
    held: Vec<Held>,
    wanted: Vec<Wanted>,
    asked: Vec<Asked>,
    early: Vec<Early>,
    shelf: Shelf,
    /// Ranges whose requests have failed.
    again: Vec<(u64, u64)>,
    /// All slots before this one were asked for.
    next_slot: u64,
    /// After a burst of interrupted ranges, give the oldest gap the bandwidth.
    last_failure: Option<u64>,
    recover_until: u64,
    number: u64,
    /// Blocks that nobody had, and when to ask for them again.
    lost: Vec<(Root, u64)>,
    /// Who has sent bad copies of a block.
    doubts: Vec<(Root, u64)>,
    /// How many blocks have come.
    count: u64,
    bad: Vec<Root>,
    blames: Vec<(u64, Blame)>,
}

/// Whose block it is, for sharing out places: that of its proposer, or this node's own.
fn signer_of(from: u64, block: &Block) -> u64 {
    if from == OWN {
        OWN
    } else {
        // No proposer has the number of this node's own things.
        block.signed.message.proposer_index.saturating_add(1)
    }
}

impl Pool {
    /// `slot` is that of the newest block in the chain.
    pub fn new(slot: u64) -> Pool {
        Pool {
            helpers: Vec::new(),
            held: Vec::new(),
            wanted: Vec::new(),
            asked: Vec::new(),
            early: Vec::new(),
            shelf: Shelf::new(),
            again: Vec::new(),
            next_slot: slot.saturating_add(1),
            last_failure: None,
            recover_until: 0,
            number: 0,
            lost: Vec::new(),
            doubts: Vec::new(),
            count: 0,
            bad: Vec::new(),
            blames: Vec::new(),
        }
    }

    /// How many blocks wait.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// The slot of the oldest block that waits, and how many columns it lacks.
    pub fn oldest(&self) -> Option<(u64, usize)> {
        let mut oldest: Option<(u64, usize)> = None;
        for held in &self.held {
            let slot = held.block.place.slot;
            if oldest.is_none_or(|(other, _)| slot < other) {
                oldest = Some((slot, held.missing.len()));
            }
        }
        oldest
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// How many payloads are waited for, or wait.
    pub fn payload_count(&self) -> usize {
        self.shelf.len()
    }

    /// A block that waits.
    /// The block that waits for these, from before Fulu, needs blobs rather than columns.
    pub fn needs_blobs(&mut self, root: &Root) {
        for held in self.held.iter_mut() {
            if held.block.place.root == *root {
                held.is_blobs = true;
            }
        }
    }

    pub fn block(&self, root: &Root) -> Option<&BeaconBlock> {
        for held in &self.held {
            if held.block.place.root == *root {
                return Some(&held.block.signed.message);
            }
        }
        None
    }

    /// The blocks that wait, and who sent them.
    pub fn blocks(&self) -> Vec<(Root, u64, &BeaconBlock)> {
        let mut blocks = Vec::with_capacity(self.held.len());
        for held in &self.held {
            blocks.push((held.block.place.root, held.from, &held.block.signed.message));
        }
        blocks
    }

    /// Whether anything that was asked for isn't here yet.
    pub fn is_busy(&self) -> bool {
        self.helpers.iter().any(|helper| helper.pace.is_busy())
    }

    pub fn helper_count(&self) -> usize {
        self.helpers.len()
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
            pace: Pace::default(),
            wait_until: 0,
            last: 0,
        });
    }

    /// A node is gone, and so are the answers that it still owed.
    pub fn remove(&mut self, peer: u64, now: u64) {
        let mut numbers = Vec::new();
        for asked in &self.asked {
            if asked.peer == peer {
                numbers.push(asked.number);
            }
        }
        for number in numbers {
            self.end(number, false, now);
        }
        let helpers = std::mem::take(&mut self.helpers);
        for helper in helpers {
            if helper.peer != peer {
                self.helpers.push(helper);
            }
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

    fn is_held(&self, root: &Root) -> bool {
        for held in &self.held {
            if held.block.place.root == *root {
                return true;
            }
        }
        false
    }

    pub fn is_bad(&self, root: &Root) -> bool {
        self.bad.contains(root)
    }

    /// Asks for a block that somebody has mentioned.
    pub fn want(&mut self, root: Root, hint: u64) {
        if self.is_held(&root) || self.is_bad(&root) || self.wanted.len() >= MOST_HELD {
            return;
        }
        for (lost, _) in &self.lost {
            if *lost == root {
                return;
            }
        }
        if self.is_wanted(&root) {
            return;
        }
        let mut tried = Vec::new();
        for (other, peer) in &self.doubts {
            if *other == root {
                tried.push(*peer);
            }
        }
        self.wanted.push(Wanted {
            root,
            hint,
            tried,
            is_asked: false,
        });
    }

    fn is_wanted(&self, root: &Root) -> bool {
        for wanted in &self.wanted {
            if wanted.root == *root {
                return true;
            }
        }
        false
    }

    fn unwant(&mut self, root: &Root) {
        let all = std::mem::take(&mut self.wanted);
        for wanted in all {
            if wanted.root != *root {
                self.wanted.push(wanted);
            }
        }
    }

    /// Whether a block that came as an answer was asked for.
    fn is_expected(&self, number: u64, block: &Block) -> bool {
        for asked in &self.asked {
            if asked.number == number {
                return match &asked.goal {
                    Goal::Range(first, count) => {
                        let slot = block.place.slot;
                        slot >= *first && slot.saturating_sub(*first) < *count
                    }
                    Goal::Block(root) => block.place.root == *root,
                    Goal::Columns(_) | Goal::Payloads(_) => false,
                };
            }
        }
        false
    }

    /// Takes a block that isn't in the chain. `number` is that of the request, or `None`
    /// if the node sent the block by itself. `needs` are the columns that have to be here
    /// first. Gives whether the block is of use.
    pub fn take_block(
        &mut self,
        number: Option<u64>,
        from: u64,
        block: Block,
        needs: Vec<u64>,
        now: u64,
    ) -> bool {
        let is_gift = match number {
            Some(number) => {
                if !self.is_expected(number, &block) {
                    self.blames.push((from, Blame::BadBlock));
                    return false;
                }
                false
            }
            None => true,
        };
        let root = block.place.root;
        if self.is_bad(&root) {
            self.blames.push((from, Blame::BadBlock));
            return false;
        }
        let is_own = is_gift && from == OWN;
        if self.is_held(&root)
            || self.held.len() >= MOST_HELD && !is_own
            || is_gift && !self.make_room_for_gift(from, &block)
        {
            return false;
        }
        if let Some(number) = number
            && let Some(asked) = self
                .asked
                .iter_mut()
                .find(|a| a.number == number && a.peer == from)
            && matches!(asked.goal, Goal::Range(..))
        {
            asked.last_block = now;
            asked.blocks = asked.blocks.saturating_add(1);
        }
        self.unwant(&root);
        self.count = self.count.saturating_add(1);
        let mut held = Held {
            block,
            order: self.count,
            from,
            is_gift,
            missing: needs,
            is_blobs: false,
            columns: Vec::new(),
            tried: Vec::new(),
            is_asked: false,
            ask_at: if is_gift {
                now.saturating_add(GRACE)
            } else {
                0
            },
            ready_at: 0,
            filled_from: None,
        };
        let all = std::mem::take(&mut self.early);
        for early in all {
            if early.root == root {
                put_column(&mut held, early.index, early.ssz);
            } else {
                self.early.push(early);
            }
        }
        self.keep(held);
        true
    }

    /// Keeps the blocks in the order of their slots, so that the columns of the oldest are
    /// asked for first.
    fn keep(&mut self, held: Held) {
        let slot = held.block.place.slot;
        let mut waiting = vec![held];
        let all = std::mem::take(&mut self.held);
        for other in all {
            if other.block.place.slot > slot {
                self.held.append(&mut waiting);
            }
            self.held.push(other);
        }
        self.held.append(&mut waiting);
    }

    /// Makes room for a block that a node has sent without being asked, if there is some for it.
    /// Whose key has signed the most gives way first, as honest validators sign one block in a slot
    /// that is theirs. If all have signed about as much, it is the node that has sent the most, but
    /// only for a block of somebody of whom none waits here.
    fn make_room_for_gift(&mut self, from: u64, block: &Block) -> bool {
        let size = block.ssz.len();
        let mut of_one = 0usize;
        let mut bytes_of_one = size;
        let signer = signer_of(from, block);
        let mut has_signed = false;
        let mut by_node = Vec::new();
        let mut by_proposer = Vec::new();
        for (place, held) in self.held.iter().enumerate() {
            if !held.is_gift {
                continue;
            }
            let bytes = held.block.ssz.len();
            if held.from == from {
                of_one = of_one.saturating_add(1);
                bytes_of_one = bytes_of_one.saturating_add(bytes);
            }
            let mut waiting = Waiting {
                place,
                owner: held.from,
                bytes,
                order: held.order,
            };
            by_node.push(waiting);
            waiting.owner = signer_of(held.from, &held.block);
            has_signed = has_signed || waiting.owner == signer;
            by_proposer.push(waiting);
        }
        if from != OWN && (of_one >= MOST_GIFTS || bytes_of_one > MOST_GIFT_BYTES) {
            return false;
        }
        let gone = match GIFTS.make(&by_proposer, signer, size) {
            Some(gone) => gone,
            None => {
                // No other node has a say in what this one makes.
                if from == OWN {
                    return true;
                }
                if has_signed {
                    return false;
                }
                match GIFTS.make(&by_node, from, size) {
                    Some(gone) => gone,
                    None => return false,
                }
            }
        };
        self.held = without(std::mem::take(&mut self.held), &gone);
        true
    }

    /// Whether the payload of a block is waited for.
    pub fn expects_payload(&self, root: &Root) -> bool {
        self.shelf.is_expected(root)
    }

    /// The payload of a block will come in an envelope. `needs` are the columns that have to
    /// be here before it can be added.
    pub fn expect_payload(&mut self, root: Root, slot: u64, needs: Vec<u64>) {
        self.shelf.expect(root, slot, needs);
    }

    /// A block builds on this payload, so it is asked for at once.
    pub fn need_payload(&mut self, root: &Root, now: u64) {
        self.shelf.need(root, now);
    }

    /// If this payload isn't here at a time, other nodes are asked for it.
    pub fn ask_for_payload_from(&mut self, root: &Root, due: u64) {
        self.shelf.ask_from(root, due);
    }

    /// Takes a payload that came by gossip or was made here. It can come before its block.
    /// `is_checked` says whether it is surely that of its block. Gives whether it is of use.
    pub fn take_payload(
        &mut self,
        root: &Root,
        slot: u64,
        from: u64,
        ssz: Vec<u8>,
        is_checked: bool,
        now: u64,
    ) -> bool {
        self.shelf
            .take_payload(root, slot, from, ssz, is_checked, now)
    }

    /// Takes a payload that came as the answer to a request.
    pub fn take_asked_payload(
        &mut self,
        number: u64,
        root: &Root,
        slot: u64,
        ssz: Vec<u8>,
        now: u64,
    ) {
        let mut from = None;
        for asked in &self.asked {
            if asked.number == number
                && let Goal::Payloads(roots) = &asked.goal
            {
                if roots.contains(root) {
                    from = Some(asked.peer);
                } else {
                    self.blames.push((asked.peer, Blame::BadBlock));
                }
            }
        }
        if let Some(from) = from
            && self.shelf.is_expected(root)
        {
            self.shelf.take_payload(root, slot, from, ssz, false, now);
        }
    }

    /// A payload that can be added now, if there is one. It stays expected until
    /// `forget_payload` says that it is done.
    pub fn take_ready_payload(
        &mut self,
        is_known: &impl Fn(&Root) -> bool,
        now: u64,
    ) -> Option<ReadyPayload> {
        self.shelf.take_ready(is_known, now)
    }

    /// Keeps a payload that was ready. It is ready again at a time.
    pub fn put_payload_back(&mut self, ready: ReadyPayload, ready_at: u64) {
        self.shelf.put_back(ready, ready_at);
    }

    /// A payload isn't that of its block, so whoever sent it is to blame.
    pub fn refuse_payload(&mut self, ready: ReadyPayload, now: u64) {
        self.blames.push((ready.from, Blame::BadBlock));
        self.shelf.refuse(ready, now);
    }

    /// Notes that a payload that came by request passed the checks.
    pub fn check_payload(&mut self, root: &Root) {
        self.shelf.check(root);
    }

    /// The payloads that came by request and still have to be checked, with their slots and
    /// envelopes. Their blocks are those that `is_known` knows.
    pub fn unchecked_payloads(
        &self,
        is_known: &impl Fn(&Root) -> bool,
    ) -> Vec<(Root, u64, Vec<u8>)> {
        self.shelf.unchecked(is_known)
    }

    /// The blocks of the same payloads.
    pub fn unchecked_roots(&self, is_known: &impl Fn(&Root) -> bool) -> Vec<Root> {
        self.shelf.unchecked_roots(is_known)
    }

    /// A payload that came by request isn't that of its block, so whoever sent it is to
    /// blame, and others are asked.
    pub fn refuse_unchecked(&mut self, root: &Root, now: u64) {
        if let Some(from) = self.shelf.refuse_unchecked(root, now) {
            self.blames.push((from, Blame::BadBlock));
        }
    }

    /// A payload that passed its checks and now has all of its columns, to be announced and
    /// saved. It is only given once.
    pub fn save_payload(&mut self, root: &Root) -> Option<WholePayload> {
        self.shelf.save(root)
    }

    /// A payload was saved, so that it can be added once it is judged.
    pub fn payload_saved(&mut self, root: &Root) {
        self.shelf.note_saved(root);
    }

    /// The oldest payload that passed its checks and that the execution client should look
    /// at now, with its envelope.
    pub fn next_to_execute(
        &self,
        is_known: &impl Fn(&Root) -> bool,
        now: u64,
    ) -> Option<(Root, Vec<u8>)> {
        self.shelf.next_to_execute(is_known, now)
    }

    pub fn start_execution(&mut self, root: &Root) {
        self.shelf.start_execution(root);
    }

    /// The execution client has judged a payload, or else it is handed over again from
    /// `again` on.
    pub fn end_execution(&mut self, root: &Root, is_judged: bool, again: u64) {
        self.shelf.end_execution(root, is_judged, again);
    }

    /// A payload is in the chain, or never can be.
    pub fn forget_payload(&mut self, root: &Root) {
        self.shelf.remove(root);
    }

    /// Takes a column that was checked. It can come before its block. Gives whether it was missing.
    pub fn take_column(&mut self, root: &Root, index: u64, ssz: Vec<u8>) -> bool {
        if self.shelf.is_expected(root) {
            return self.shelf.take_column(root, index, ssz);
        }
        for held in self.held.iter_mut() {
            if held.block.place.root == *root {
                return put_column(held, index, ssz);
            }
        }
        for early in &self.early {
            if early.root == *root && early.index == index {
                return false;
            }
        }
        if self.early.len() >= MOST_EARLY {
            // The oldest came first.
            let all = std::mem::take(&mut self.early);
            for early in all.into_iter().skip(MOST_EARLY / 4) {
                self.early.push(early);
            }
        }
        self.early.push(Early {
            root: *root,
            index,
            ssz,
        });
        true
    }

    /// Whether all columns of a payload are here that this node keeps.
    pub fn has_columns(&self, root: &Root) -> bool {
        self.shelf.has_columns(root)
    }

    /// Whether a block that waits here lacks a column, or a payload.
    pub fn needs_column(&self, root: &Root, index: u64) -> bool {
        if self.shelf.needs_column(root, index) {
            return true;
        }
        for held in &self.held {
            if held.block.place.root == *root {
                return held.missing.contains(&index);
            }
        }
        false
    }

    /// The answer to a request is over. `is_good` says whether it ended as it should.
    pub fn end(&mut self, number: u64, is_good: bool, now: u64) {
        let Some(asked) = self.take_asked(number) else {
            return;
        };
        let kind = asked.goal.kind();
        let mut took = now.saturating_sub(asked.at);
        // Compare a range with a single block by the cost of each useful
        // block. A reset after a prefix still tells us how fast it arrived.
        if let Some(per_block) = asked
            .last_block
            .saturating_sub(asked.at)
            .checked_div(asked.blocks)
        {
            took = per_block;
        } else if is_good && (matches!(asked.goal, Goal::Range(..)) || self.lacks(&asked)) {
            took = took.saturating_add(LACK);
        }
        if let Some(helper) = self.helper(asked.peer) {
            helper
                .pace
                .line_mut(kind)
                .end(took, is_good || asked.blocks > 0);
            if !is_good {
                helper.wait_until = now.saturating_add(REST);
            }
        }
        match asked.goal {
            // Someone else was asked for the same since.
            _ if asked.is_late => {}
            Goal::Range(first, count) => {
                if !is_good {
                    if self
                        .last_failure
                        .is_some_and(|at| now.saturating_sub(at) <= REST)
                    {
                        self.recover_until = now.saturating_add(3 * REST);
                    }
                    self.last_failure = Some(now);
                    self.again.push((first, count));
                }
            }
            Goal::Block(root) => {
                let mut is_its_head = false;
                if let Some(helper) = self.helper(asked.peer) {
                    is_its_head = helper.status.head_root == root;
                }
                if is_good && is_its_head && self.is_wanted(&root) {
                    self.blames.push((asked.peer, Blame::Withheld));
                }
                for wanted in self.wanted.iter_mut() {
                    // It is still here, so the node didn't have it.
                    if wanted.root == root {
                        wanted.is_asked = false;
                        wanted.tried.push(asked.peer);
                    }
                }
            }
            goal => self.end_search(&goal, asked.peer),
        }
    }

    fn take_asked(&mut self, number: u64) -> Option<Asked> {
        let mut found = None;
        let all = std::mem::take(&mut self.asked);
        for asked in all {
            if asked.number == number {
                found = Some(asked);
            } else {
                self.asked.push(asked);
            }
        }
        found
    }

    /// A block that can be added now, if there is one. `is_next` says whether the block and
    /// the payload that one builds on are in the chain.
    pub fn take_ready(
        &mut self,
        is_next: &impl Fn(&BeaconBlock) -> bool,
        now: u64,
    ) -> Option<Ready> {
        let mut best: Option<(u64, Root)> = None;
        for held in &self.held {
            let place = &held.block.place;
            let is_older = match &best {
                Some((slot, _)) => place.slot < *slot,
                None => true,
            };
            if is_older
                && held.missing.is_empty()
                && held.ready_at <= now
                && is_next(&held.block.signed.message)
            {
                best = Some((place.slot, place.root));
            }
        }
        let (_, root) = best?;
        let held = self.take_held(&root)?;
        Some(Ready {
            block: held.block,
            from: held.from,
            is_gift: held.is_gift,
            columns: held.columns,
        })
    }

    /// Keeps a block that was ready, since it can't be added yet for a reason that has nothing
    /// to do with it. It is ready again at a time.
    pub fn put_back(&mut self, ready: Ready, ready_at: u64) {
        self.count = self.count.saturating_add(1);
        self.keep(Held {
            block: ready.block,
            order: self.count,
            from: ready.from,
            is_gift: ready.is_gift,
            missing: Vec::new(),
            is_blobs: false,
            columns: ready.columns,
            tried: Vec::new(),
            is_asked: false,
            ask_at: 0,
            ready_at,
            filled_from: None,
        });
    }

    /// What was missing for some of the blocks that were put back is here, so all of them can be
    /// tried again now.
    pub fn retry_now(&mut self) {
        for held in self.held.iter_mut() {
            held.ready_at = 0;
        }
    }

    fn take_held(&mut self, root: &Root) -> Option<Held> {
        let mut found = None;
        let all = std::mem::take(&mut self.held);
        for held in all {
            if found.is_none() && held.block.place.root == *root {
                found = Some(held);
            } else {
                self.held.push(held);
            }
        }
        found
    }

    /// A block that was ready can't be added.
    pub fn refuse(&mut self, root: Root, from: u64, flaw: Flaw) {
        if flaw != Flaw::Payload {
            self.blames.push((from, Blame::BadBlock));
        }
        if flaw != Flaw::Signature {
            self.note_bad(root);
            return;
        }
        if self.doubts.len() >= MOST_BAD {
            let all = std::mem::take(&mut self.doubts);
            for old in all.into_iter().skip(MOST_BAD / 4) {
                self.doubts.push(old);
            }
        }
        self.doubts.push((root, from));
        // Somebody else may have it with the right signature.
        self.want(root, 0);
    }

    fn note_bad(&mut self, root: Root) {
        if self.bad.len() >= MOST_BAD {
            let all = std::mem::take(&mut self.bad);
            for old in all.into_iter().skip(MOST_BAD / 4) {
                self.bad.push(old);
            }
        }
        self.bad.push(root);
    }

    /// Drops blocks that can't be added any more: those that build on bad ones, and those
    /// that are too old for the chain.
    fn clean(&mut self, newest: u64, final_slot: u64, is_known: &impl Fn(&Root) -> bool) {
        let all = std::mem::take(&mut self.held);
        for held in all {
            let place = held.block.place;
            let parent = held.block.signed.message.parent_root;
            if self.is_bad(&parent) || self.is_bad(&place.root) {
                self.note_bad(place.root);
            } else if is_known(&place.root) {
                // It was added in another way.
            } else if place.slot > final_slot {
                self.held.push(held);
            } else {
                // It isn't in the final chain, so what builds on it can't be either.
                self.note_bad(place.root);
            }
        }
        let bad = &self.bad;
        self.shelf.retain(newest, &|root, slot| {
            !bad.contains(root) && (slot > final_slot || is_known(root))
        });
    }

    /// Notes which payloads the waiting blocks build on, as far as their parents wait, too.
    fn need_payloads(&mut self, now: u64) {
        let mut needed = Vec::new();
        for held in &self.held {
            let block = &held.block.signed.message;
            if self.shelf.is_expected(&block.parent_root)
                && !self.shelf.has_payload(&block.parent_root)
                && let Some(parent) = self.block(&block.parent_root)
            {
                let bid = &block.body.signed_execution_payload_bid.message;
                let last = &parent.body.signed_execution_payload_bid.message;
                if bid.parent_block_hash == last.block_hash {
                    needed.push(block.parent_root);
                }
            }
        }
        for root in needed {
            self.shelf.need(&root, now);
        }
    }

    /// The blocks that nobody has are given up, with all that build on them.
    fn give_up(&mut self, now: u64) {
        let all = std::mem::take(&mut self.lost);
        for (root, until) in all {
            if until > now {
                self.lost.push((root, until));
            }
        }
        let all = std::mem::take(&mut self.wanted);
        let mut lost = Vec::new();
        for wanted in all {
            if wanted.tried.len() >= MOST_TRIES && !wanted.is_asked {
                lost.push(wanted.root);
                self.lost.push((wanted.root, now.saturating_add(PAUSE)));
            } else {
                self.wanted.push(wanted);
            }
        }
        for _ in 0..self.held.len() {
            if lost.is_empty() {
                return;
            }
            let mut more = Vec::new();
            let all = std::mem::take(&mut self.held);
            for held in all {
                if lost.contains(&held.block.signed.message.parent_root) {
                    more.push(held.block.place.root);
                } else {
                    self.held.push(held);
                }
            }
            lost = more;
        }
    }

    /// The last slot to ask for by its number, or zero if roots will do. The final part of
    /// the other nodes' chain comes first.
    fn target(&self, newest: u64, slots_per_epoch: u64) -> u64 {
        let mut last_final = 0;
        let mut head = 0;
        for helper in &self.helpers {
            let slot = helper
                .status
                .finalized_epoch
                .saturating_mul(slots_per_epoch);
            last_final = last_final.max(slot.min(helper.status.head_slot));
            head = head.max(helper.status.head_slot);
        }
        // What was asked for already is on its way. The slots after that are few, but one by
        // one they would take as many round trips.
        let last = newest.max(self.next_slot.saturating_sub(1));
        if last_final > last {
            last_final
        } else if head > last && head >= newest.saturating_add(GAP) {
            head
        } else {
            0
        }
    }

    /// How many of the others are ahead of this node by more than some slots, and how many
    /// are about where it is. Those that are far behind it themselves say nothing about
    /// where the chain is.
    fn compare(&self, newest: u64, slots: u64) -> (usize, usize) {
        let mut ahead = 0usize;
        let mut level = 0usize;
        for helper in &self.helpers {
            let head = helper.status.head_slot;
            if head > newest.saturating_add(slots) {
                ahead = ahead.saturating_add(1);
            } else if head.saturating_add(NEAR) >= newest {
                level = level.saturating_add(1);
            }
        }
        (ahead, level)
    }

    /// Whether this node is so far behind most of the others that messages about now are
    /// of no use to it.
    pub fn is_far_behind(&self, newest: u64) -> bool {
        let (ahead, level) = self.compare(newest, NEAR);
        ahead > level
    }

    /// Allow for a block still propagating and a missed slot.
    pub const HEAD_TOLERANCE: u64 = 2;

    /// Readiness follows the canonical head, not the newest block on a side
    /// branch. A missed slot or an empty stretch shared by the network is
    /// different from a majority of peers reporting blocks we haven't seen.
    pub fn is_catching_up(&self, head: u64, now: u64) -> bool {
        if now.saturating_sub(head) <= Self::HEAD_TOLERANCE {
            return false;
        }
        let (ahead, level) = self.compare(head, Self::HEAD_TOLERANCE);
        ahead > level || level == 0
    }

    /// Whether this node can join the gossip. Unless its newest block is from about now, one
    /// of the others has to be about where it is: the first one that comes can be stuck far
    /// behind.
    pub fn is_near(&self, newest: u64, now: u64) -> bool {
        let (ahead, level) = self.compare(newest, NEAR);
        let is_new = now <= newest.saturating_add(NEAR);
        !self.helpers.is_empty() && ahead <= level && (is_new || level > 0)
    }

    /// Whether this node followed the chain, but is far behind most of the others by now.
    pub fn has_fallen_behind(&self, newest: u64) -> bool {
        let (ahead, level) = self.compare(newest, FALLEN);
        ahead > level
    }

    /// How long the quickest node takes for a request, or 0 if none has answered yet.
    fn typical(&self, kind: Kind) -> u64 {
        let mut least = 0;
        for helper in &self.helpers {
            let line = helper.pace.line(kind);
            let time = line.time;
            if !line.failed && time > 0 && (least == 0 || time < least) {
                least = time;
            }
        }
        least
    }

    /// The node to ask next: of those that suit, the one that will have answered first by
    /// what it took before, and of equal ones the one that wasn't asked for longest.
    fn choose(&self, kind: Kind, now: u64, suits: &impl Fn(&Helper) -> bool) -> Choice {
        let typical = self.typical(kind);
        let mut least = (true, u64::MAX, u64::MAX, u64::MAX);
        let mut choice = Choice::Nobody;
        for helper in &self.helpers {
            if helper.wait_until > now || !suits(helper) {
                continue;
            }
            let line = helper.pace.line(kind);
            let cost = (line.failed, line.cost(typical), line.open, helper.last);
            if cost < least {
                least = cost;
                choice = if line.open < MOST_OPEN {
                    Choice::Ask(helper.peer)
                } else {
                    Choice::Wait
                };
            }
        }
        choice
    }

    /// What is still to come of a range. Blocks come in the order of their slots, and the
    /// first ones may be in the chain by now, up to the slot `newest`.
    fn rest_of(&self, first: u64, count: u64, newest: u64) -> (u64, u64) {
        let end = first.saturating_add(count);
        let mut start = first.max(newest.saturating_add(1));
        for held in &self.held {
            let slot = held.block.place.slot;
            if !held.is_gift && slot >= start && slot < end {
                start = slot.saturating_add(1);
            }
        }
        (start, end.saturating_sub(start))
    }

    /// Whether it is worth it to ask another node for what is left of a range: the chain will
    /// have to wait for it soon, and only one node was asked for it so far.
    fn is_urgent(&self, first: u64, count: u64, newest: u64) -> bool {
        // An empty buffer can also mean that the earlier requests are
        // still in flight. Don't duplicate every later stream in that case.
        if first.saturating_sub(newest) > BATCH {
            return false;
        }
        let mut before = 0u64;
        for held in &self.held {
            if held.block.place.slot < first {
                before = before.saturating_add(1);
            }
        }
        let end = first.saturating_add(count);
        let is_shared = self.asked.iter().any(|asked| match &asked.goal {
            Goal::Range(other, slots) => {
                asked.is_late && *other < end && first < other.saturating_add(*slots)
            }
            _ => false,
        });
        before < BATCH && !is_shared && self.rest_of(first, count, newest).1 > 0
    }

    /// Whether a node was asked for blocks of a range and hasn't answered yet.
    fn owes(&self, peer: u64, first: u64, count: u64) -> bool {
        let end = first.saturating_add(count);
        self.asked.iter().any(|asked| match &asked.goal {
            Goal::Range(other, slots) => {
                asked.peer == peer && *other < end && first < other.saturating_add(*slots)
            }
            _ => false,
        })
    }

    /// Whether a node may have all that another one was asked for.
    fn can_replace(&self, helper: &Helper, slow: &Helper, goal: &Goal) -> bool {
        match goal {
            Goal::Range(first, count) => {
                let last = first.saturating_add(count.saturating_sub(1));
                helper.status.earliest_available_slot <= *first && helper.status.head_slot >= last
            }
            Goal::Block(root) => self
                .wanted
                .iter()
                .any(|wanted| wanted.root == *root && !wanted.tried.contains(&helper.peer)),
            Goal::Columns(_) => slow
                .columns
                .iter()
                .all(|column| helper.columns.contains(column)),
            Goal::Payloads(_) => true,
        }
    }

    /// Whether a quicker node could give all that a slow one was asked for.
    fn has_quicker(&self, asked: &Asked, now: u64, newest: u64) -> bool {
        let kind = asked.goal.kind();
        let took = now.saturating_sub(asked.last_block);
        let slow = self.helpers.iter().find(|helper| helper.peer == asked.peer);
        let Some(slow) = slow else {
            return false;
        };
        if let Goal::Range(first, count) = &asked.goal
            && !self.is_urgent(*first, *count, newest)
        {
            return false;
        }
        // A partial answer can stall at the front just like a fresh one.
        // Even during recovery allow one backup for that gap, but leave
        // later ranges alone until the network recovers.
        let front =
            matches!(asked.goal, Goal::Range(first, _) if first <= newest.saturating_add(1));
        if matches!(asked.goal, Goal::Range(..)) && now < self.recover_until && !front {
            return false;
        }
        let stalled = front && took >= FIRST_RANGE_WAIT;
        for helper in &self.helpers {
            let line = helper.pace.line(kind);
            let time = line.time;
            let quicker = time > 0 && time.saturating_mul(SLOW).saturating_add(LEEWAY) < took;
            if !line.failed
                && line.open < MOST_OPEN
                && (quicker || stalled && time == 0 && line.open == 0)
                && helper.peer != asked.peer
                && helper.wait_until <= now
                && self.can_replace(helper, slow, &asked.goal)
            {
                return true;
            }
        }
        false
    }

    /// Lets others be asked for what a slow node still owes. What it sends counts nevertheless.
    fn hurry(&mut self, now: u64, newest: u64) {
        let mut late = Vec::new();
        for asked in &self.asked {
            if !asked.is_late && self.has_quicker(asked, now, newest) {
                late.push(asked.number);
            }
        }
        let all = std::mem::take(&mut self.asked);
        for mut asked in all {
            if late.contains(&asked.number) {
                asked.is_late = true;
                if let Goal::Range(first, count) = &asked.goal {
                    self.again.push(self.rest_of(*first, *count, newest));
                }
                self.end_search(&asked.goal, asked.peer);
            }
            self.asked.push(asked);
        }
    }

    /// Whether a payload or a column that a node was asked for, and should have, is still
    /// missing.
    fn lacks(&self, asked: &Asked) -> bool {
        match &asked.goal {
            Goal::Payloads(roots) => self.shelf.lacks_payloads(roots),
            Goal::Columns(roots) => self
                .helpers
                .iter()
                .filter(|helper| helper.peer == asked.peer)
                .any(|helper| {
                    let kept = &helper.columns;
                    self.shelf.lacks_columns(roots, kept)
                        || self.held.iter().any(|held| {
                            roots.contains(&held.block.place.root)
                                && held
                                    .missing
                                    .iter()
                                    .any(|index| held.is_blobs || kept.contains(index))
                        })
                }),
            Goal::Range(..) | Goal::Block(_) => false,
        }
    }

    /// Notes that a node was asked for something. What is still missing can be asked for
    /// elsewhere.
    fn end_search(&mut self, goal: &Goal, peer: u64) {
        match goal {
            Goal::Columns(roots) => {
                for held in self.held.iter_mut() {
                    if roots.contains(&held.block.place.root) {
                        held.is_asked = false;
                        held.tried.push(peer);
                    }
                }
                self.shelf.end_columns(roots, peer);
            }
            Goal::Payloads(roots) => self.shelf.end_payloads(roots, peer),
            Goal::Range(..) => {}
            Goal::Block(root) => {
                for wanted in self.wanted.iter_mut() {
                    if wanted.root == *root {
                        wanted.is_asked = false;
                        wanted.tried.push(peer);
                    }
                }
            }
        }
    }

    fn ask(&mut self, now: u64, peer: u64, goal: Goal, request: Request, asks: &mut Vec<Ask>) {
        self.number = self.number.saturating_add(1);
        let number = self.number;
        let kind = goal.kind();
        if let Some(helper) = self.helper(peer) {
            let line = helper.pace.line_mut(kind);
            line.open = line.open.saturating_add(1);
            helper.last = number;
        }
        self.asked.push(Asked {
            number,
            peer,
            goal,
            at: now,
            last_block: now,
            blocks: 0,
            is_late: false,
        });
        asks.push(Ask {
            peer,
            number,
            request,
        });
    }

    /// What to ask for now. `newest` is the slot of the newest block in the chain, and
    /// `final_slot` that of the last final one.
    pub fn next(
        &mut self,
        s: &Spec,
        now: u64,
        newest: u64,
        final_slot: u64,
        is_known: &impl Fn(&Root) -> bool,
    ) -> Vec<Ask> {
        let mut asks = Vec::new();
        if self.held.len() >= MOST_HELD {
            // Nothing fits together, so all starts again after the newest block.
            self.held.clear();
            self.wanted.clear();
            self.again.clear();
            self.next_slot = 0;
        }
        self.clean(newest, final_slot, is_known);
        self.give_up(now);
        self.hurry(now, newest);
        self.ask_for_ranges(now, newest, s.slots_per_epoch, &mut asks);
        self.want_parents(newest, is_known);
        if !self.again.is_empty() {
            self.ask_for_ranges(now, newest, s.slots_per_epoch, &mut asks);
        }
        self.want_heads(newest, s.slots_per_epoch, is_known);
        self.ask_for_blocks(now, is_known, &mut asks);
        self.need_payloads(now);
        self.ask_for_payloads(now, &mut asks);
        self.ask_for_columns(now, &mut asks);
        asks
    }

    fn slots_asked(&self) -> usize {
        let mut count = 0usize;
        for asked in &self.asked {
            if !asked.is_late
                && let Goal::Range(_, slots) = &asked.goal
            {
                count = count.saturating_add(*slots as usize);
            }
        }
        count
    }

    fn ask_for_ranges(&mut self, now: u64, newest: u64, per_epoch: u64, asks: &mut Vec<Ask>) {
        self.next_slot = self.next_slot.max(newest.saturating_add(1));
        // A failed stream may already have delivered a prefix. Also discard
        // retries that no remaining peer can serve, or is_coming will prevent
        // even the parent and head requests that could close the gap.
        if !self.again.is_empty() {
            // If the highest peer left, any tail we drop must become
            // eligible again as soon as a peer advertises it.
            let head = self
                .helpers
                .iter()
                .map(|h| h.status.head_slot)
                .max()
                .unwrap_or(0);
            self.next_slot = self.next_slot.min(head.max(newest).saturating_add(1));
            let old = std::mem::take(&mut self.again);
            for (first, count) in old {
                let (start, left) = self.rest_of(first, count, newest);
                if left > 0 && head >= start {
                    self.again.push((
                        start,
                        left.min(head.saturating_sub(start).saturating_add(1)),
                    ));
                }
            }
            // Serve the oldest gap first, even if a later stream failed last.
            self.again
                .sort_unstable_by_key(|&(first, _)| std::cmp::Reverse(first));
        }
        let target = self.target(newest, per_epoch);
        // Leave bandwidth for columns, payloads and one backup at the
        // front until a helper has shown it can keep up with a batch.
        let speed = self.typical(Kind::Blocks);
        let probing = speed == 0 || speed >= FIRST_RANGE_WAIT;
        for _ in 0..BUFFER {
            let waiting = self.held.len().saturating_add(self.slots_asked());
            let is_old = !self.again.is_empty();
            let (first, requested) = match self.again.last() {
                Some(range) => *range,
                None => {
                    let left = target.saturating_add(1).saturating_sub(self.next_slot);
                    (self.next_slot, left.min(BATCH))
                }
            };
            if requested == 0 || !is_old && waiting >= BUFFER {
                return;
            }
            if probing
                && first > newest.saturating_add(1)
                && self
                    .asked
                    .iter()
                    .filter(|a| !a.is_late && matches!(a.goal, Goal::Range(..)))
                    .count()
                    >= PROBES
            {
                return;
            }
            // The peer with the newest head may have pruned the beginning
            // of the range. Another peer can supply just that prefix.
            let available = self
                .helpers
                .iter()
                .filter(|h| {
                    h.status.earliest_available_slot <= first && h.status.head_slot >= first
                })
                .map(|h| h.status.head_slot.saturating_sub(first).saturating_add(1))
                .max()
                .unwrap_or(0);
            let count = requested.min(available);
            if count == 0 {
                if is_old {
                    self.again.pop();
                    continue;
                }
                return;
            }
            // Later streams must not block a retry of the first missing range.
            if now < self.recover_until
                && self.asked.iter().any(|a| {
                    !a.is_late && matches!(a.goal, Goal::Range(start, _) if start <= first)
                })
            {
                return;
            }
            let last = first.saturating_add(count - 1);
            let suits = |helper: &Helper| {
                // Don't put two batches on the first untested connection.
                let line = helper.pace.line(Kind::Blocks);
                line.open < MOST_OPEN
                    && (line.open == 0 || line.time > 0 && !line.failed)
                    && helper.status.earliest_available_slot <= first
                    && helper.status.head_slot >= last
                    && !self.owes(helper.peer, first, count)
            };
            let Choice::Ask(peer) = self.choose(Kind::Blocks, now, &suits) else {
                return;
            };
            if is_old {
                self.again.pop();
                if count < requested {
                    self.again
                        .push((last.saturating_add(1), requested.saturating_sub(count)));
                }
            } else {
                self.next_slot = last.saturating_add(1);
            }
            let request = Request::BlocksByRange(BlocksByRange {
                start_slot: first,
                count,
                step: 1,
            });
            self.ask(now, peer, Goal::Range(first, count), request, asks);
        }
    }

    /// Whether blocks from before a slot are still to come by their slots.
    fn is_coming(&self, slot: u64) -> bool {
        for asked in &self.asked {
            if let Goal::Range(first, _) = &asked.goal
                && !asked.is_late
                && *first < slot
            {
                return true;
            }
        }
        for (first, _) in &self.again {
            if *first < slot {
                return true;
            }
        }
        false
    }

    /// Asks for the parents that are missing. `newest` is the slot of the chain's newest block.
    fn want_parents(&mut self, newest: u64, is_known: &impl Fn(&Root) -> bool) {
        let mut parents = Vec::new();
        for held in &self.held {
            let parent = held.block.signed.message.parent_root;
            let place = held.block.place;
            if !is_known(&parent)
                && !self.is_held(&parent)
                && !self.is_bad(&parent)
                && !self.is_coming(place.slot)
            {
                parents.push((parent, held.from, place));
            }
        }
        for (parent, from, place) in parents {
            if self.is_coming(place.slot) {
                // The gap before an older block is asked for, and may have this parent.
                continue;
            }
            if !self.fill_gap(&place, newest) {
                self.want(parent, from);
            }
        }
    }

    /// Asks for the blocks of all slots before a block, if they are many, and as long as that
    /// brings some. A block of another fork may have its parent before them.
    fn fill_gap(&mut self, place: &Place, newest: u64) -> bool {
        let mut below = if newest < place.slot { newest } else { 0 };
        for held in &self.held {
            let slot = held.block.place.slot;
            if slot < place.slot {
                below = below.max(slot);
            }
        }
        let gap = place.slot.saturating_sub(below).saturating_sub(1);
        if newest >= place.slot || gap < GAP {
            return false;
        }
        for held in self.held.iter_mut() {
            if held.block.place.root == place.root {
                if held.filled_from.is_some_and(|before| below <= before) {
                    return false;
                }
                held.filled_from = Some(below);
            }
        }
        self.again.push((below.saturating_add(1), gap.min(BATCH)));
        true
    }

    /// Asks for the heads of the other nodes once they are near.
    fn want_heads(&mut self, newest: u64, per_epoch: u64, is_known: &impl Fn(&Root) -> bool) {
        if self.target(newest, per_epoch) > 0 || self.is_coming(u64::MAX) {
            return;
        }
        let mut heads = Vec::new();
        for helper in &self.helpers {
            let status = &helper.status;
            if status.head_slot > newest && !is_known(&status.head_root) {
                heads.push((status.head_root, helper.peer));
            }
        }
        for (head, peer) in heads {
            self.want(head, peer);
        }
    }

    fn ask_for_blocks(&mut self, now: u64, is_known: &impl Fn(&Root) -> bool, asks: &mut Vec<Ask>) {
        let mut chosen = Vec::new();
        let all = std::mem::take(&mut self.wanted);
        for wanted in all {
            if is_known(&wanted.root) || self.is_bad(&wanted.root) {
                continue;
            }
            if !wanted.is_asked {
                chosen.push(wanted.root);
            }
            self.wanted.push(wanted);
        }
        for root in chosen {
            self.ask_for_block(root, now, asks);
        }
    }

    fn ask_for_block(&mut self, root: Root, now: u64, asks: &mut Vec<Ask>) {
        let mut hint = 0;
        let mut tried = Vec::new();
        for wanted in &self.wanted {
            if wanted.root == root {
                hint = wanted.hint;
                tried = wanted.tried.clone();
            }
        }
        let is_hinted = |helper: &Helper| helper.peer == hint && !tried.contains(&hint);
        let is_new = |helper: &Helper| !tried.contains(&helper.peer);
        let peer = match self.choose(Kind::Blocks, now, &is_hinted) {
            Choice::Ask(peer) => peer,
            _ => match self.choose(Kind::Blocks, now, &is_new) {
                Choice::Ask(peer) => peer,
                _ => {
                    self.try_again(&root);
                    return;
                }
            },
        };
        for wanted in self.wanted.iter_mut() {
            if wanted.root == root {
                wanted.is_asked = true;
            }
        }
        let request = Request::BlocksByRoot(Seq::new(vec![root]));
        self.ask(now, peer, Goal::Block(root), request, asks);
    }

    /// If all nodes were asked for a block, there is no use in waiting for others.
    fn try_again(&mut self, root: &Root) {
        for wanted in self.wanted.iter_mut() {
            if wanted.root == *root
                && !wanted.tried.is_empty()
                && wanted.tried.len() >= self.helpers.len()
            {
                wanted.tried.resize(MOST_TRIES, 0);
            }
        }
    }

    fn ask_for_payloads(&mut self, now: u64, asks: &mut Vec<Ask>) {
        for _ in 0..self.helpers.len().saturating_mul(MOST_OPEN as usize) {
            let suits = |helper: &Helper| {
                let earliest = helper.status.earliest_available_slot;
                !self
                    .shelf
                    .payloads_from(helper.peer, earliest, now)
                    .is_empty()
            };
            let peer = match self.choose(Kind::Payloads, now, &suits) {
                Choice::Ask(peer) => peer,
                Choice::Wait => return,
                Choice::Nobody => {
                    self.shelf.rest_payloads(now);
                    return;
                }
            };
            let mut roots = Vec::new();
            for helper in &self.helpers {
                if helper.peer == peer {
                    let earliest = helper.status.earliest_available_slot;
                    roots = self.shelf.payloads_from(peer, earliest, now);
                }
            }
            roots.truncate(MOST_IDS);
            if roots.is_empty() {
                return;
            }
            self.shelf.note_asked_payloads(&roots);
            let request = Request::PayloadsByRoot(Seq::new(roots.clone()));
            self.ask(now, peer, Goal::Payloads(roots), request, asks);
        }
    }

    fn ask_for_columns(&mut self, now: u64, asks: &mut Vec<Ask>) {
        for _ in 0..self.helpers.len().saturating_mul(MOST_OPEN as usize) {
            if !self.ask_for_some_blobs(now, asks) && !self.ask_for_some_columns(now, asks) {
                return;
            }
        }
    }

    /// Makes one request for the blobs of blocks from before Fulu. Gives whether there was
    /// something to ask for.
    fn ask_for_some_blobs(&mut self, now: u64, asks: &mut Vec<Ask>) -> bool {
        let suits = |helper: &Helper| {
            self.held
                .iter()
                .any(|held| !blobs_from(held, helper, now).is_empty())
        };
        let Choice::Ask(peer) = self.choose(Kind::Columns, now, &suits) else {
            return false;
        };
        let mut roots = Vec::new();
        let mut ids = Vec::new();
        if let Some(helper) = self.helpers.iter().find(|helper| helper.peer == peer) {
            for held in self.held.iter_mut() {
                let blobs = blobs_from(held, helper, now);
                if blobs.is_empty() || ids.len().saturating_add(blobs.len()) > MOST_BLOBS {
                    continue;
                }
                held.is_asked = true;
                let root = held.block.place.root;
                roots.push(root);
                for index in blobs {
                    ids.push(BlobIdentifier {
                        block_root: root,
                        index,
                    });
                }
            }
        }
        if ids.is_empty() {
            return false;
        }
        let request = Request::BlobsByRoot(Seq::new(ids));
        self.ask(now, peer, Goal::Columns(roots), request, asks);
        true
    }

    /// Makes one request for columns, for as many blocks as fit. Gives whether there was
    /// something to ask for.
    fn ask_for_some_columns(&mut self, now: u64, asks: &mut Vec<Ask>) -> bool {
        let suits = |helper: &Helper| {
            for held in &self.held {
                if !columns_from(held, helper, now).is_empty() {
                    return true;
                }
            }
            let earliest = helper.status.earliest_available_slot;
            !self
                .shelf
                .columns_from(helper.peer, &helper.columns, earliest, now)
                .is_empty()
        };
        let peer = match self.choose(Kind::Columns, now, &suits) {
            Choice::Ask(peer) => peer,
            Choice::Wait => return false,
            Choice::Nobody => {
                self.rest_columns(now);
                return false;
            }
        };
        let mut roots = Vec::new();
        let mut ids = Vec::new();
        for helper in &self.helpers {
            if helper.peer != peer {
                continue;
            }
            for held in self.held.iter_mut() {
                let columns = columns_from(held, helper, now);
                if columns.is_empty() || ids.len() >= MOST_IDS {
                    continue;
                }
                held.is_asked = true;
                roots.push(held.block.place.root);
                ids.push(DataColumnsByRootIdentifier {
                    block_root: held.block.place.root,
                    columns: Seq::new(columns),
                });
            }
            let earliest = helper.status.earliest_available_slot;
            let kept = &helper.columns;
            for (root, columns) in self.shelf.columns_from(peer, kept, earliest, now) {
                if ids.len() < MOST_IDS {
                    roots.push(root);
                    ids.push(DataColumnsByRootIdentifier {
                        block_root: root,
                        columns: Seq::new(columns),
                    });
                }
            }
        }
        self.shelf.note_asked_columns(&roots);
        if ids.is_empty() {
            return false;
        }
        let ids: ColumnIds = Seq::new(ids);
        self.ask(
            now,
            peer,
            Goal::Columns(roots),
            Request::ColumnsByRoot(ids),
            asks,
        );
        true
    }

    /// Lets nodes be asked again for columns that none of them had.
    fn rest_columns(&mut self, now: u64) {
        self.shelf.rest_columns(now);
        for held in self.held.iter_mut() {
            if !held.missing.is_empty()
                && !held.is_asked
                && held.ask_at <= now
                && !held.tried.is_empty()
            {
                held.tried.clear();
                held.ask_at = now.saturating_add(AGAIN);
            }
        }
    }
}

/// Adds a column to a block that waits for it. Gives whether that lacked it.
fn put_column(held: &mut Held, index: u64, ssz: Vec<u8>) -> bool {
    let mut was_missing = false;
    let missing = std::mem::take(&mut held.missing);
    for other in missing {
        if other == index {
            was_missing = true;
        } else {
            held.missing.push(other);
        }
    }
    if was_missing {
        held.columns.push((index, ssz));
    }
    was_missing
}

/// The columns of a block to ask a node for now. What the node said about its head may be
/// minutes old, so it can have the block even if that is newer.
fn columns_from(held: &Held, helper: &Helper, now: u64) -> Vec<u64> {
    let mut columns = Vec::new();
    let slot = held.block.place.slot;
    if held.is_blobs
        || held.is_asked
        || held.ask_at > now
        || held.tried.contains(&helper.peer)
        || helper.status.earliest_available_slot > slot
    {
        return columns;
    }
    for column in &held.missing {
        if helper.columns.contains(column) {
            columns.push(*column);
        }
    }
    columns
}

/// The blobs of a block from before Fulu to ask a node for now.
fn blobs_from(held: &Held, helper: &Helper, now: u64) -> Vec<u64> {
    let slot = held.block.place.slot;
    if !held.is_blobs
        || held.is_asked
        || held.ask_at > now
        || held.tried.contains(&helper.peer)
        || helper.status.earliest_available_slot > slot
    {
        return Vec::new();
    }
    held.missing.clone()
}
