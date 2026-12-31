// Fetches the blocks from before the state that the node started with, back as far as the
// specs want nodes to keep them, with their blobs, columns and payloads.
//
// `peers::Backfill` plans what to ask for and links the blocks by their roots. Here they
// are read, checked against what that can't see, and saved. Proposers' signatures are
// checked with the keys of the newest state, whose validators include all older ones, and
// the fork of each block's own epoch. Payloads are checked against their blocks' bids, and
// signatures of builders only where the registry of now says who they were then. Neither
// the execution client nor the fork choice hears of any of this.
//
// What is saved is noted in a history, after the blocks, so that a restart goes on below
// the oldest block. The slot that other nodes are told is that block's, once all after it
// is on the disk. `writer.rs` writes both on a thread of its own, so that the chain's thread
// doesn't wait for the disk. The columns of 64 slots go straight into their pack, as Nimbus
// writes an era file. So blocks with columns wait until all others of the same pack are here.
//
// Once a node keeps more columns, the blocks on the disk lack the new ones. After the
// older blocks are here and the blocks before the change are final, it walks down the chain
// from the newest final block, and fetches what each block lacks, as far back as the specs
// want columns served. Another file of the same block holds them. Only once they are saved
// does the slot that other nodes are told go down, a few blocks at a time, as the specs
// allow, and the folder's beginning notes it for a restart.
//
// The proofs of columns and the signatures are most of the work. So the columns or payloads of
// all blocks of an answer are gathered and checked together, on a thread of their own, and the
// answer ends for the plan once that is done. Blocks that have all that they need wait for the
// same thread to check their signatures, and are written then.

use crate::network::Order;
use crate::node::{Node, add_data, log};
use crate::prover::{Ended, Job as Proofs, Proved, Proving, Signed, SignedPayload, count_right};
use crate::proving::{BlockColumns, count_columns};
use crate::queue::Queue;
use crate::writer::{Job, Outcome, Writer, Writes};
use follow::{Block, Place};
use kzg::Setup;
use payload_hash::block_hash;
use peers::{Backfill, Bid, DataKind, Done, Fault, Link, Needs, Windows};
use reqresp::{Answer, StatusV2};
use sidecars::{is_blob_included, is_blob_proved, is_column_included, is_column_whole};
use store::{History, Kind, Loose, Name, PACK_SLOTS, Record};
use transition::constants::{DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, SELF_BUILD};
use transition::{PqCheck, Step, signing};
use types::network::{BlobSidecar, DataColumnSidecar};
use types::{
    BeaconBlock, Fork, PqPubkey, PqSignature, Pubkey, Root, Signature, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

const NO_ROOT: Root = [0; 32];

/// How many blocks a restart looks at in each turn, to find those that are on the disk.
const WALK: usize = 256;

/// The share of a slot at its start in which the head has the node to itself, in percent.
pub(crate) const HEAD_TIME: u64 = 40;

/// How many blocks of the disk wait for their columns at most, and how many are read in a
/// turn.
const FILL_HELD: usize = 64;
const FILL_READS: usize = 32;

/// How many blocks' columns are saved at once, and how long it is until the next save, in
/// milliseconds. Each block's columns are a file that is synced.
const FILL_SAVED: usize = 16;
const FILL_PAUSE: u64 = 1_000;

/// No more blocks are read for the walk while columns of so many bytes wait to be saved. They
/// may come faster than the disk takes them, and there can be tens of gigabytes.
const FILL_WAITING: usize = 1 << 26;

/// Once so many columns of an answer are here, they are checked, and those after them later.
/// With 21 blobs in each block they take 11 MB.
const MOST_GATHERED: usize = 256;

/// Blocks don't wait for the others of their pack once they have so many bytes of columns
/// together. A pack is in memory while it is made.
const MOST_HELD: usize = 1 << 25;

/// After columns couldn't be saved, how long it is until the walk begins again.
const FILL_REST: u64 = 60_000;

/// How many epochs of blocks nodes keep, by the specs' `compute_min_epochs_for_block_requests`.
/// From Gloas on, validators leave sooner, and so it is less.
pub fn kept_epochs(s: &Spec, epoch: u64) -> u64 {
    let delay = s.min_validator_withdrawability_delay;
    if s.fork_at(epoch) < Fork::Gloas {
        return delay.saturating_add(s.churn_limit_quotient / 2);
    }
    let churn = s.churn_limit_quotient_gloas;
    let consolidations = s.consolidation_churn_limit_quotient;
    let above = 3u64.saturating_mul(churn).saturating_mul(consolidations);
    let below = consolidations
        .saturating_mul(2)
        .saturating_add(churn.saturating_mul(3));
    delay.saturating_add(above.checked_div(below).unwrap_or(0) / 2)
}

/// The first slot of an epoch some epochs ago.
fn start_ago(s: &Spec, epoch: u64, epochs: u64) -> u64 {
    epoch
        .saturating_sub(epochs)
        .saturating_mul(s.slots_per_epoch)
}

/// What a block has besides itself, by its fork.
pub fn needs_of(s: &Spec, signed: &SignedBeaconBlock) -> Needs {
    let body = &signed.message.body;
    let mut needs = Needs {
        blobs: 0,
        columns: false,
        bid: None,
    };
    if s.has(Fork::Gloas) {
        let bid = &body.signed_execution_payload_bid.message;
        needs.bid = Some(Bid {
            block_hash: bid.block_hash,
            parent_hash: bid.parent_block_hash,
            has_blobs: !bid.blob_kzg_commitments.is_empty(),
        });
    } else if s.has(Fork::Fulu) {
        needs.columns = !body.blob_kzg_commitments.is_empty();
    } else if s.has(Fork::Deneb) {
        needs.blobs = body.blob_kzg_commitments.len() as u64;
    }
    needs
}

/// The walk down the chain for the columns that blocks on the disk lack.
struct Fill {
    plan: Backfill,
    /// The next block to read: the parent of the last one.
    next: Root,
    /// The slot of the last block that was read. The next one is older.
    above: u64,
    /// From Gloas on, the hash of the payload that the last block builds on.
    child_hash: Option<Root>,
    /// Whether no more blocks are read.
    is_read: bool,
    /// Whether the walk ended where the blocks on the disk or the window of columns end, and
    /// not at a block that can't be read.
    is_bottom: bool,
    /// Blocks that have their columns and wait to be saved, the newest first.
    ready: Vec<Done>,
    saved_at: u64,
}

/// Where fetching stands.
enum Stage {
    /// After a restart, the blocks below the history's oldest that were saved before it was
    /// written are looked for.
    Walking {
        oldest: Link,
        steps: usize,
    },
    Fetching(Backfill),
    /// There is nothing to fetch, at least until the node restarts.
    Over,
}

pub struct Backfiller {
    stage: Stage,
    /// The oldest block such that all after it are on the disk, with their data.
    saved: Link,
    /// Whether that block's own blobs or columns are here.
    is_whole: bool,
    /// The columns that this node keeps.
    columns: Vec<u64>,
    /// Before this slot, the columns aren't those kept now, since there were fewer.
    custody_from: u64,
    /// What the nodes told of themselves, for plans that begin later.
    statuses: Vec<(u64, StatusV2, Vec<u64>)>,
    fill: Option<Fill>,
    /// The number of the last request of the walks for columns that are over.
    fill_number: u64,
    /// The columns and payloads of answers that haven't ended, which are checked together.
    gathered: Vec<Proofs>,
    /// The thread that checks them, and the blocks' signatures. Without it, the chain's does.
    proving: Option<Proving>,
    /// Blocks that have all that they need, the newest first. Those of the last pack of columns
    /// wait here for the others in it.
    held: Vec<Done>,
    /// Blocks whose signatures are being checked there, the newest first. They are saved once
    /// that is done.
    checking: Option<Batch>,
    /// No walk for columns begins before this time.
    fill_after: u64,
    /// How many bytes of columns may wait to be saved before the walk pauses.
    pub most_waiting: usize,
    /// How many columns of an answer may be gathered before they are checked.
    pub most_gathered: usize,
    /// How many bytes of columns may wait for the others of their pack.
    pub most_held: usize,
    /// The thread that writes what came, and what its job is.
    writes: Writes,
    writer: Option<Writer>,
    writing: Writing,
    /// What is to be written once the writer has no job: a history, and whether the
    /// beginning has to be written again, for the columns of now.
    history_due: Option<History>,
    beginning_due: bool,
}

/// Blocks to be saved together, the newest first.
struct Batch {
    blocks: Vec<Done>,
    /// Whether others of the last one's pack are still to come.
    is_cut: bool,
}

/// What the writer's job is, for when it is done.
enum Writing {
    Nothing,
    /// Blocks, down to the oldest of them, if any. Below the last good one, all is asked
    /// for again, from the place in the batch that `bad` gives.
    Blocks {
        oldest: Option<Link>,
        bad: Option<u64>,
    },
    /// Columns, and then the beginning: the first slot from which the node has all that it
    /// keeps. `is_over` if the walk for them ends, and `is_bottom` if it ends at the bottom.
    Columns {
        custody_from: u64,
        is_over: bool,
        is_bottom: bool,
    },
    /// The same, but the node keeps other columns now, so that what it tells of them is
    /// of no use.
    Stale,
    /// The beginning alone.
    Beginning,
    /// The history alone.
    History,
}

/// The parent of a block on the disk, and what is needed of the blocks before it. An
/// old one may lack its transactions.
pub(crate) fn read_block(node: &Node, root: &Root) -> Option<(Link, SignedBeaconBlock)> {
    let ssz = node.database.block_or_blinded(root).ok()??;
    let (_, signed) = crate::files::parse_block(node.settings.spec, &ssz, "a saved block").ok()?;
    let link = Link {
        slot: signed.message.slot,
        root: *root,
        parent: signed.message.parent_root,
    };
    Some((link, signed))
}

impl Backfiller {
    /// Goes on from what is on the disk. `custody_from` is the first slot from which the
    /// node has all of the columns that it keeps now.
    pub fn new(node: &Node, columns: Vec<u64>, custody_from: u64) -> Backfiller {
        let over = |saved: Link| {
            let (writes, writer) = Writes::new(node);
            Backfiller {
                stage: Stage::Over,
                saved,
                is_whole: true,
                columns: columns.clone(),
                custody_from,
                statuses: Vec::new(),
                fill: None,
                fill_number: 0,
                gathered: Vec::new(),
                proving: None,
                held: Vec::new(),
                checking: None,
                fill_after: 0,
                most_waiting: FILL_WAITING,
                most_gathered: MOST_GATHERED,
                most_held: MOST_HELD,
                writes,
                writer: Some(writer),
                writing: Writing::Nothing,
                history_due: None,
                beginning_due: false,
            }
        };
        let anchor = node.anchor;
        let at_anchor = Link {
            slot: anchor.slot,
            root: anchor.root,
            parent: NO_ROOT,
        };
        if anchor.slot == 0
            || node
                .first_block
                .as_ref()
                .is_some_and(|first| first.original)
        {
            return over(at_anchor);
        }
        let (start, is_whole) = match node.database.index().history() {
            Some(history) => {
                let oldest = Link {
                    slot: history.oldest.slot,
                    root: history.oldest.root,
                    parent: history.parent,
                };
                (oldest, true)
            }
            None => match read_block(node, &anchor.root) {
                Some((link, _)) => (link, false),
                None => return over(at_anchor),
            },
        };
        let (writes, writer) = Writes::new(node);
        Backfiller {
            stage: Stage::Walking {
                oldest: start,
                steps: 0,
            },
            saved: start,
            is_whole,
            columns,
            custody_from,
            statuses: Vec::new(),
            fill: None,
            fill_number: 0,
            gathered: Vec::new(),
            proving: None,
            held: Vec::new(),
            checking: None,
            fill_after: 0,
            most_waiting: FILL_WAITING,
            most_gathered: MOST_GATHERED,
            most_held: MOST_HELD,
            writes,
            writer: Some(writer),
            writing: Writing::Nothing,
            history_due: None,
            beginning_due: false,
        }
    }

    /// The writer's end, once. It has to run on a thread of its own, or nothing is saved.
    pub fn take_writer(&mut self) -> Option<Writer> {
        self.writer.take()
    }

    pub fn set_proving(&mut self, proving: Option<Proving>) {
        self.proving = proving;
    }

    /// The slot from which on the node has all blocks and all that the specs want kept of
    /// their data, as it tells other nodes.
    pub fn earliest(&self, node: &Node) -> u64 {
        let s = node.settings.spec;
        let epoch = node.store.current_epoch();
        let blocks_from = start_ago(s, epoch, kept_epochs(s, epoch));
        let columns_from = start_ago(s, epoch, s.min_epochs_for_data_column_sidecars_requests);
        let mut earliest = self.saved.slot;
        if !self.is_whole {
            earliest = earliest.saturating_add(1);
        }
        if self.custody_from > columns_from {
            earliest = earliest.max(self.custody_from);
        }
        // Older blocks than those that the specs want kept are pruned.
        earliest.max(blocks_from)
    }

    /// Whether blocks from before the node's first state are still to come.
    pub fn is_fetching(&self) -> bool {
        matches!(self.stage, Stage::Fetching(_))
    }

    /// The slot after which the blocks on the disk have all columns that the node keeps, or zero
    /// if all have them that the specs want.
    pub fn columns_settled_from(&self, node: &Node) -> u64 {
        if self.custody_from > Backfiller::windows(node).columns_from {
            self.custody_from
        } else {
            0
        }
    }

    /// The node keeps more columns, from a slot on. Until those of older blocks are here,
    /// `earliest` says that only later slots have all. Older blocks that are fetched now
    /// come with all.
    pub fn keep_columns(&mut self, columns: Vec<u64>, from: u64) {
        if let Stage::Fetching(plan) = &mut self.stage {
            plan.keep_columns(columns.clone());
        }
        self.columns = columns;
        self.custody_from = self.custody_from.max(from);
        // What the walk saved stays. It begins again, for all columns, from the top.
        self.stop_fill();
        self.fill_after = 0;
        if let Writing::Columns { .. } = self.writing {
            self.writing = Writing::Stale;
        }
        // The beginning notes it for a restart, but after what the writer does now, which
        // may be a beginning from before.
        self.beginning_due = true;
    }

    /// Gives the writer what is due, if it has no job. One job at a time keeps them in
    /// order, and the history's number the next one.
    fn give_due(&mut self, node: &Node) {
        if self.writes.is_busy() {
            return;
        }
        if let Some(history) = self.history_due.take() {
            let record = Record::history(node.database.index().next_number(), &history);
            self.writes.give(Job {
                packs: Vec::new(),
                records: Vec::new(),
                then: vec![record],
                beginning: None,
            });
            self.writing = Writing::History;
        } else if self.beginning_due {
            self.writes.give(Job {
                packs: Vec::new(),
                records: Vec::new(),
                then: Vec::new(),
                beginning: Some((self.custody_from, self.columns.clone())),
            });
            self.writing = Writing::Beginning;
            self.beginning_due = false;
        }
    }

    fn windows(node: &Node) -> Windows {
        let s = node.settings.spec;
        let epoch = node.store.current_epoch();
        Windows {
            blobs_from: start_ago(s, epoch, s.min_epochs_for_blob_sidecars_requests),
            columns_from: start_ago(s, epoch, s.min_epochs_for_data_column_sidecars_requests),
        }
    }

    pub(crate) fn target(node: &Node) -> u64 {
        let s = node.settings.spec;
        let epoch = node.store.current_epoch();
        start_ago(s, epoch, kept_epochs(s, epoch))
    }

    /// Whether the answer to a request is for this.
    pub fn owns(number: u64) -> bool {
        Backfill::owns(number)
    }

    pub fn update(&mut self, peer: u64, status: StatusV2, columns: Vec<u64>) {
        if let Stage::Fetching(plan) = &mut self.stage {
            plan.update(peer, status, columns.clone());
        }
        if let Some(fill) = &mut self.fill {
            fill.plan.update(peer, status, columns.clone());
        }
        self.statuses.retain(|(other, _, _)| *other != peer);
        self.statuses.push((peer, status, columns));
    }

    pub fn remove(&mut self, peer: u64, now: u64) {
        self.statuses.retain(|(other, _, _)| *other != peer);
        if let Stage::Fetching(plan) = &mut self.stage {
            plan.remove(peer, now);
        }
        if let Some(fill) = &mut self.fill {
            fill.plan.remove(peer, now);
        }
        for job in std::mem::take(&mut self.gathered) {
            if self.is_awaited(job.number) {
                self.gathered.push(job);
            }
        }
    }

    /// What is due in a turn. `may_ask` is false while the head needs the other nodes.
    pub fn run(&mut self, node: &mut Node, orders: &Queue<Order>, now: u64, may_ask: bool) {
        let in_slot = {
            let store = &node.store;
            let since = store.time_ms.saturating_sub(store.genesis_time_ms);
            since.checked_rem(store.s.slot_duration_ms).unwrap_or(0)
        };
        let head_time = node
            .settings
            .spec
            .slot_duration_ms
            .saturating_mul(HEAD_TIME)
            / 100;
        let may_ask = may_ask && in_slot >= head_time;
        self.take_written(node, now);
        self.take_proved();
        self.take_checked(node);
        match &mut self.stage {
            Stage::Walking { oldest, steps } => {
                let (oldest, steps) = (*oldest, *steps);
                self.walk(node, oldest, steps);
            }
            Stage::Fetching(plan) => {
                plan.set_target(Backfiller::target(node));
                let windows = Backfiller::windows(node);
                for ask in plan.next(now, &windows, may_ask) {
                    orders.put(Order::Ask(ask));
                }
                for (peer, blame) in plan.take_blames() {
                    let fault = match blame {
                        peers::Blame::Withheld => Fault::Useless,
                        peers::Blame::BadBlock => Fault::Wrong,
                    };
                    orders.put(Order::Blame(peer, fault));
                }
                // What came waits in the plan while the blocks before it are checked and written.
                let is_busy = self.checking.is_some() || self.writes.is_busy();
                if !is_busy {
                    self.held.append(&mut plan.take_done());
                }
                let is_done = plan.is_done();
                if !is_busy {
                    let batch = self.take_held(node, windows.columns_from, is_done);
                    if !batch.blocks.is_empty() {
                        self.check(node, batch);
                    }
                }
                if is_done
                    && self.held.is_empty()
                    && self.checking.is_none()
                    && !self.writes.is_busy()
                    && let Stage::Fetching(_) = self.stage
                {
                    log(&format!(
                        "The blocks from slot {} on are here, as far back as needed",
                        self.saved.slot
                    ));
                    self.stage = Stage::Over;
                }
            }
            Stage::Over => self.run_fill(node, orders, now, may_ask),
        }
    }

    /// Fetches the columns that blocks on the disk lack, once older blocks are here.
    fn run_fill(&mut self, node: &mut Node, orders: &Queue<Order>, now: u64, may_ask: bool) {
        if self.fill.is_none() {
            self.fill = self.begin_fill(node, now);
        }
        let windows = Backfiller::windows(node);
        let Some(fill) = &mut self.fill else {
            return;
        };
        fill.ready.extend(fill.plan.take_done());
        if may_ask && waiting_bytes(&fill.ready) < self.most_waiting {
            read_for_fill(
                fill,
                node,
                &self.columns,
                self.custody_from,
                windows.columns_from,
            );
        }
        for ask in fill.plan.next(now, &windows, may_ask) {
            orders.put(Order::Ask(ask));
        }
        for (peer, _) in fill.plan.take_blames() {
            orders.put(Order::Blame(peer, Fault::Wrong));
        }
        if may_ask && !self.writes.is_busy() && now >= fill.saved_at.saturating_add(FILL_PAUSE) {
            fill.saved_at = now;
            self.save_fill(now);
        }
    }

    fn stop_fill(&mut self) {
        if let Some(fill) = self.fill.take() {
            self.fill_number = fill.plan.last_number();
        }
        self.gathered
            .retain(|job| !Backfill::is_for_columns(job.number));
    }

    /// Begins to walk down the chain if blocks lack columns that the node keeps now, and
    /// those before the change are final, so that the blocks on the disk are the chain's.
    fn begin_fill(&self, node: &Node, now: u64) -> Option<Fill> {
        let windows = Backfiller::windows(node);
        if now < self.fill_after || self.custody_from <= windows.columns_from {
            return None;
        }
        let finalized = node.store.finalized;
        let final_slot = finalized
            .epoch
            .saturating_mul(node.settings.spec.slots_per_epoch);
        if final_slot < self.custody_from
            || node
                .database
                .index()
                .slot_of_block(&finalized.root)
                .is_none()
        {
            return None;
        }
        let mut plan = Backfill::for_columns(self.columns.clone(), self.fill_number);
        for (peer, status, columns) in &self.statuses {
            plan.update(*peer, *status, columns.clone());
        }
        log(&format!(
            "The new columns of older blocks are asked for, from slot {} back to slot {}",
            self.custody_from, windows.columns_from
        ));
        Some(Fill {
            plan,
            next: finalized.root,
            above: u64::MAX,
            child_hash: None,
            is_read: false,
            is_bottom: false,
            ready: Vec::new(),
            saved_at: 0,
        })
    }

    /// Gives the writer the columns of a few blocks that have them, and then the note that
    /// from the oldest of these on all are here.
    fn save_fill(&mut self, now: u64) {
        let Some(fill) = &mut self.fill else {
            return;
        };
        let mut count = 0usize;
        let mut taken = 0usize;
        for done in &fill.ready {
            if !done.data.is_empty() {
                if count >= FILL_SAVED {
                    break;
                }
                count = count.saturating_add(1);
            }
            taken = taken.saturating_add(1);
        }
        let rest = fill.ready.split_off(taken.min(fill.ready.len()));
        let ready = std::mem::replace(&mut fill.ready, rest);
        let mut records = Vec::new();
        let mut lowest = None;
        for done in ready {
            let place = done.block.place;
            if add_data(&mut records, true, &place, done.data).is_err() {
                break;
            }
            lowest = Some(place.slot);
        }
        let is_over = fill.is_read && fill.plan.is_done() && fill.ready.is_empty();
        let is_bottom = fill.is_bottom;
        let mut custody_from = self.custody_from;
        if let Some(slot) = lowest {
            custody_from = custody_from.min(slot);
        }
        if is_over && is_bottom {
            // Below the walk, blocks came with all columns, or the specs want none.
            custody_from = 0;
        }
        let beginning =
            (custody_from < self.custody_from).then(|| (custody_from, self.columns.clone()));
        let writing = Writing::Columns {
            custody_from,
            is_over,
            is_bottom,
        };
        if records.is_empty() && beginning.is_none() {
            self.columns_written(writing, Outcome::Written, now);
            return;
        }
        self.writes.give(Job {
            packs: Vec::new(),
            records,
            then: Vec::new(),
            beginning,
        });
        self.writing = writing;
    }

    /// Takes what the writer did, if it is done, and gives it what is due. Gives whether it
    /// has a job still.
    pub fn take_written(&mut self, node: &mut Node, now: u64) -> bool {
        if let Some(outcome) = self.writes.take(node) {
            match std::mem::replace(&mut self.writing, Writing::Nothing) {
                Writing::Nothing | Writing::Stale => {}
                Writing::Blocks { oldest, bad } => {
                    self.blocks_written(node, oldest, bad, outcome);
                }
                writing @ Writing::Columns { .. } => self.columns_written(writing, outcome, now),
                Writing::Beginning => {
                    if let Outcome::Unnoted(reason) | Outcome::Failed(reason) = outcome {
                        log(&format!("The columns that are kept aren't noted: {reason}"));
                    }
                }
                Writing::History => {
                    if let Outcome::Unnoted(_) | Outcome::Failed(_) = outcome {
                        log("The history of older blocks can't be noted");
                    }
                }
            }
        }
        self.give_due(node);
        self.writes.is_busy()
    }

    /// Once columns are saved, other nodes may hear that the node has them.
    fn columns_written(&mut self, writing: Writing, outcome: Outcome, now: u64) {
        let Writing::Columns {
            custody_from,
            is_over,
            is_bottom,
        } = writing
        else {
            return;
        };
        match outcome {
            Outcome::Written => {}
            Outcome::Unnoted(reason) => {
                log(&format!("The columns that are kept aren't noted: {reason}"));
            }
            Outcome::Failed(trouble) => {
                log(&format!(
                    "Columns of older blocks can't be saved: {trouble}"
                ));
                self.stop_fill();
                self.fill_after = now.saturating_add(FILL_REST);
                return;
            }
        }
        if is_over {
            self.stop_fill();
            if is_bottom {
                log("The new columns of older blocks are here, as far back as needed");
            } else {
                // A block that can't be read: not before a restart.
                self.fill_after = u64::MAX;
                log(&format!(
                    "The new columns of older blocks are here from slot {custody_from} on"
                ));
            }
        }
        if custody_from < self.custody_from {
            self.custody_from = custody_from;
        }
    }

    /// Looks for blocks below the oldest that were saved before the history, a few at a
    /// time, and then begins to fetch.
    fn walk(&mut self, node: &mut Node, mut oldest: Link, steps: usize) {
        let index = node.database.index();
        for _ in 0..WALK {
            if index.slot_of_block(&oldest.parent).is_none() {
                self.begin(node, oldest, steps);
                return;
            }
            match read_block(node, &oldest.parent) {
                Some((link, _)) if link.slot < oldest.slot => oldest = link,
                _ => {
                    self.begin(node, oldest, steps);
                    return;
                }
            }
        }
        self.stage = Stage::Walking {
            oldest,
            steps: steps.saturating_add(WALK),
        };
    }

    /// Fetching begins below a block that is on the disk.
    fn begin(&mut self, node: &mut Node, oldest: Link, steps: usize) {
        let Some((link, signed)) = read_block(node, &oldest.root) else {
            self.stage = Stage::Over;
            return;
        };
        if link.root != self.saved.root || steps > 0 {
            self.saved = link;
            let history = History {
                oldest: store::Place {
                    slot: link.slot,
                    root: link.root,
                },
                parent: link.parent,
            };
            self.history_due = Some(history);
            self.give_due(node);
        }
        let s = node.spec_at(link.slot);
        let needs = needs_of(&s, &signed);
        let child_hash = needs.bid.map(|bid| bid.parent_hash);
        let genesis = genesis_root(node);
        let mut plan = Backfill::new(
            link,
            child_hash,
            Backfiller::target(node),
            genesis,
            self.columns.clone(),
        );
        // The oldest block's own data, if it was saved without it, as the anchor's block is.
        let missing = self.missing(node, &link, &needs);
        self.is_whole = missing.is_empty();
        if !missing.is_empty() {
            let block = Block {
                place: Place {
                    slot: link.slot,
                    root: link.root,
                },
                ssz: encode(&s, &signed),
                signed,
            };
            plan.add_data_of(block, needs, missing);
        }
        for (peer, status, columns) in &self.statuses {
            plan.update(*peer, *status, columns.clone());
        }
        if plan.is_done() {
            self.stage = Stage::Over;
            return;
        }
        log(&format!(
            "Older blocks are asked for, from slot {} back to slot {}",
            link.slot,
            Backfiller::target(node)
        ));
        self.stage = Stage::Fetching(plan);
    }

    /// The blobs or columns of a block on the disk that the specs want and aren't there.
    fn missing(&self, node: &Node, link: &Link, needs: &Needs) -> Vec<u64> {
        let windows = Backfiller::windows(node);
        let index = node.database.index();
        let mut missing = Vec::new();
        if needs.blobs > 0 && link.slot >= windows.blobs_from {
            for blob in 0..needs.blobs {
                if index.blob(&link.root, blob).is_none() {
                    missing.push(blob);
                }
            }
        } else if needs.columns && link.slot >= windows.columns_from {
            let here = index.columns(&link.root, &self.columns);
            for column in &self.columns {
                if !here.contains(column) {
                    missing.push(*column);
                }
            }
        }
        missing
    }

    /// The plan that a request belongs to.
    fn plan_of(&mut self, number: u64) -> Option<&mut Backfill> {
        if Backfill::is_for_columns(number) {
            return self.fill.as_mut().map(|fill| &mut fill.plan);
        }
        match &mut self.stage {
            Stage::Fetching(plan) => Some(plan),
            _ => None,
        }
    }

    /// Takes a part of an answer: a block, a blob, a column or a payload.
    pub fn take_part(&mut self, node: &mut Node, setup: &Setup, number: u64, answer: Answer) {
        let answer = match answer {
            Answer::Column(sidecar) => return self.gather_column(node, setup, number, sidecar),
            Answer::Payload(signed) => return self.gather_payload(node, number, &signed),
            answer => answer,
        };
        let Some(plan) = self.plan_of(number) else {
            return;
        };
        let is_right = match answer {
            Answer::Block(signed) => {
                let s = node.spec_at(signed.message.slot);
                let place = Place {
                    slot: signed.message.slot,
                    root: signed.message.root(&s),
                };
                let needs = needs_of(&s, &signed);
                let ssz = encode(&s, &signed);
                plan.take_block(number, Block { place, signed, ssz }, needs);
                true
            }
            Answer::Blob(sidecar) => take_blob(node, setup, plan, number, &sidecar),
            _ => false,
        };
        if !is_right {
            // Blamed with the others in the next turn.
            plan.blame(number);
        }
    }

    pub fn end(&mut self, node: &Node, setup: &Setup, number: u64, is_good: bool, now: u64) {
        if self.is_awaited(number) {
            self.prove(node, setup, number);
        } else {
            self.gathered.retain(|job| job.number != number);
        }
        let ended = Ended {
            number,
            is_good,
            at: now,
        };
        // Until its last columns are checked, the plan would take them for missing.
        let ended = match &mut self.proving {
            Some(proving) => proving.end(ended),
            None => Some(ended),
        };
        if let Some(ended) = ended {
            self.end_in_plan(&ended);
        }
    }

    fn end_in_plan(&mut self, ended: &Ended) {
        if let Some(plan) = self.plan_of(ended.number) {
            plan.end(ended.number, ended.is_good, ended.at);
        }
    }

    /// Whether a plan still waits for the answer to a request for data.
    fn is_awaited(&mut self, number: u64) -> bool {
        self.plan_of(number)
            .is_some_and(|plan| plan.kind_of(number).is_some())
    }

    /// Keeps a column for the others of the same answer, if it is one that its block has. From
    /// Gloas on, the bid has its commitments.
    fn gather_column(
        &mut self,
        node: &Node,
        setup: &Setup,
        number: u64,
        sidecar: DataColumnSidecar,
    ) {
        if !self.is_awaited(number) {
            return;
        }
        let (slot, root) = if sidecar.beacon_block_root != NO_ROOT {
            (sidecar.slot, sidecar.beacon_block_root)
        } else {
            let header = &sidecar.signed_block_header.message;
            (header.slot, header.root(&node.spec_at(header.slot)))
        };
        let s = node.spec_at(slot);
        let Some(plan) = self.plan_of(number) else {
            return;
        };
        let Some(block) = plan.block(&root) else {
            return;
        };
        let body = &block.signed.message.body;
        let commitments: Vec<Pubkey> = if s.has(Fork::Gloas) {
            body.signed_execution_payload_bid
                .message
                .blob_kzg_commitments
                .to_vec()
        } else {
            body.blob_kzg_commitments.to_vec()
        };
        let is_right = block.place.slot == slot
            && s.has(Fork::Fulu)
            && is_column_whole(&s, &sidecar, &commitments)
            && (s.has(Fork::Gloas) || is_column_included(&s, &sidecar));
        if !is_right {
            // Blamed with the others in the next turn.
            plan.blame(number);
            return;
        }
        let Some(job) = self.job_of(number) else {
            return;
        };
        match job.blocks.iter_mut().find(|block| block.root == root) {
            Some(block) => {
                // The same column again is of no use.
                if !block.sidecars.iter().any(|it| it.index == sidecar.index) {
                    block.sidecars.push(sidecar);
                }
            }
            None => job.blocks.push(BlockColumns {
                root,
                s,
                commitments,
                sidecars: vec![sidecar],
            }),
        }
        let count = count_columns(&job.blocks);
        if count >= self.most_gathered {
            self.prove(node, setup, number);
        }
    }

    /// Keeps a payload's envelope for the others of the same answer, if it is what its block's
    /// bid promised, as the specs' `verify_backfilled_execution_payload_envelope` wants. Its
    /// signature is checked later.
    fn gather_payload(
        &mut self,
        node: &mut Node,
        number: u64,
        signed: &SignedExecutionPayloadEnvelope,
    ) {
        if !self.is_awaited(number) {
            return;
        }
        let root = signed.message.beacon_block_root;
        let Some(plan) = self.plan_of(number) else {
            return;
        };
        let Some(block) = plan.block(&root) else {
            return;
        };
        let message = &block.signed.message;
        let s = node.spec_at(message.slot);
        let Some(signature) = signature_of_payload(node, message, signed) else {
            // Blamed with the others in the next turn.
            plan.blame(number);
            return;
        };
        let Some(job) = self.job_of(number) else {
            return;
        };
        if !job.payloads.iter().any(|payload| payload.root == root) {
            job.payloads.push(SignedPayload {
                root,
                ssz: encode(&s, signed),
                signature,
            });
        }
    }

    /// What is gathered of an answer.
    fn job_of(&mut self, number: u64) -> Option<&mut Proofs> {
        if !self.gathered.iter().any(|job| job.number == number) {
            self.gathered.push(Proofs {
                number,
                from: 0,
                blocks: Vec::new(),
                payloads: Vec::new(),
            });
        }
        self.gathered.iter_mut().find(|job| job.number == number)
    }

    /// Has what is gathered of an answer checked, on the other thread if there is one.
    fn prove(&mut self, node: &Node, setup: &Setup, number: u64) {
        for job in std::mem::take(&mut self.gathered) {
            if job.number != number {
                self.gathered.push(job);
            } else if let Some(proving) = &mut self.proving {
                proving.start(job);
            } else {
                let proved = job.run(setup, node.settings.threads);
                self.use_proved(proved);
            }
        }
    }

    /// Hands the plan what the other thread has checked, and then ends the answers that it came
    /// in.
    fn take_proved(&mut self) {
        let Some(proving) = &mut self.proving else {
            return;
        };
        let done = proving.take();
        if done.is_empty() {
            return;
        }
        let all_ended = proving.take_ended();
        for proved in done {
            self.use_proved(proved);
        }
        for ended in all_ended {
            self.end_in_plan(&ended);
        }
    }

    /// Hands the plan what is right in an answer. If something isn't, the node is blamed.
    fn use_proved(&mut self, proved: Proved) {
        let number = proved.number;
        let Some(plan) = self.plan_of(number) else {
            return;
        };
        if !proved.are_all_right {
            plan.blame(number);
        }
        for block in proved.blocks {
            for (index, ssz) in block.columns {
                plan.take_data(number, DataKind::Columns, &block.root, index, ssz);
            }
        }
        for (root, ssz) in proved.payloads {
            // A payload that no block builds on may come too, and isn't kept.
            plan.take_payload(number, &root, ssz);
        }
    }

    /// Takes the blocks that needn't wait for others. If the last ones have columns, they wait
    /// until all of their pack are here, or have too many bytes to wait.
    fn take_held(&mut self, node: &Node, columns_from: u64, is_done: bool) -> Batch {
        let mut is_cut = false;
        if let Some(last) = self.held.last()
            && !is_done
        {
            let slot = last.block.place.slot;
            if slot >= columns_from && node.spec_at(slot).has(Fork::Fulu) {
                if waiting_bytes(&self.held) < self.most_held {
                    let pack = column_pack(slot);
                    let is_other = |item: &Done| column_pack(item.block.place.slot) != pack;
                    let count = self.held.iter().filter(|item| is_other(item)).count();
                    let rest = self.held.split_off(count.min(self.held.len()));
                    let blocks = std::mem::replace(&mut self.held, rest);
                    return Batch { blocks, is_cut };
                }
                is_cut = true;
            }
        }
        Batch {
            blocks: std::mem::take(&mut self.held),
            is_cut,
        }
    }

    /// Has the signatures checked of blocks that have all that they need, the newest first, on
    /// the other thread if there is one. Then they are saved.
    fn check(&mut self, node: &mut Node, batch: Batch) {
        let mut blocks = Vec::new();
        for item in &batch.blocks {
            blocks.push(&item.block);
        }
        let signed = signatures_of_blocks(node, &blocks);
        if let Some(proving) = &self.proving {
            proving.count(signed);
            self.checking = Some(batch);
        } else {
            self.save(node, batch, count_right(&signed));
        }
    }

    /// Saves the blocks whose signatures the other thread has checked, once the writer has time.
    fn take_checked(&mut self, node: &mut Node) {
        if self.writes.is_busy() {
            return;
        }
        let Some(good) = self.proving.as_ref().and_then(Proving::take_count) else {
            return;
        };
        if let Some(batch) = self.checking.take() {
            self.save(node, batch, good);
        }
    }

    /// Saves blocks that have all that they need, the newest first. The first ones are signed,
    /// and `good` says how many.
    fn save(&mut self, node: &mut Node, batch: Batch, good: usize) {
        // Columns go into a pack at once if all of it are in this batch: not those of a pack
        // that blocks from before belong into, too, or of one of which others will come. Those
        // get files, so that no pack is written again and again.
        let above = column_pack(self.saved.slot);
        let last = batch.blocks.last().filter(|_| batch.is_cut);
        let below = last.map(|item| column_pack(item.block.place.slot));
        let mut packs: Vec<(Name, Vec<Loose>)> = Vec::new();
        let mut records = Vec::new();
        let mut oldest = None;
        let mut bad = None;
        for (place, item) in batch.blocks.into_iter().enumerate() {
            if place >= good {
                bad = Some(item.from);
                break;
            }
            let Done {
                block,
                data,
                payload,
                from,
            } = item;
            let Place { slot, root } = block.place;
            let has_columns = node.spec_at(slot).has(Fork::Fulu);
            let pack = column_pack(slot);
            if has_columns && !data.is_empty() && pack != above && Some(pack) != below {
                let Some(loose) = Loose::new(slot, root, data) else {
                    bad = Some(from);
                    break;
                };
                match packs.last_mut() {
                    Some((last, columns)) if *last == pack => columns.push(loose),
                    _ => packs.push((pack, vec![loose])),
                }
            } else if add_data(&mut records, has_columns, &block.place, data).is_err() {
                bad = Some(from);
                break;
            }
            if let Some(ssz) = payload {
                records.push(Record::envelope(slot, root, ssz));
            }
            let parent = block.signed.message.parent_root;
            // The block of the oldest is on the disk, and only its data comes.
            if root != self.saved.root
                && let Some(record) = Record::block(root, block.ssz)
            {
                records.push(record);
            }
            oldest = Some(Link { slot, root, parent });
        }
        // The history names the oldest, so the writer writes it after the blocks. With one job
        // at a time, its number is still the next one then.
        let mut then = Vec::new();
        if let Some(link) = oldest {
            let history = History {
                oldest: store::Place {
                    slot: link.slot,
                    root: link.root,
                },
                parent: link.parent,
            };
            then.push(Record::history(
                node.database.index().next_number(),
                &history,
            ));
        }
        if packs.is_empty() && records.is_empty() && then.is_empty() {
            self.blocks_written(node, None, bad, Outcome::Written);
            return;
        }
        self.writes.give(Job {
            packs,
            records,
            then,
            beginning: None,
        });
        self.writing = Writing::Blocks { oldest, bad };
    }

    /// Once blocks are saved, other nodes may hear that the node has them. Below a bad one,
    /// all is asked for again.
    fn blocks_written(
        &mut self,
        node: &mut Node,
        oldest: Option<Link>,
        bad: Option<u64>,
        outcome: Outcome,
    ) {
        match outcome {
            Outcome::Written => {}
            Outcome::Unnoted(_) => log("The history of older blocks can't be noted"),
            Outcome::Failed(trouble) => {
                log(&format!("Older blocks can't be saved: {trouble}"));
                // None of it counts, not even the oldest block's own data: fetching begins
                // again from what is on the disk, as after a restart.
                self.held.clear();
                self.stage = Stage::Walking {
                    oldest: self.saved,
                    steps: 0,
                };
                return;
            }
        }
        if let Some(link) = oldest {
            node.retry_genesis(link.slot);
            self.saved = link;
            self.is_whole = true;
        }
        if let Some(from) = bad {
            // Below the last good block, all is asked for again.
            self.held.clear();
            if let Stage::Fetching(plan) = &mut self.stage {
                let child_hash = read_block(node, &self.saved.root).and_then(|(link, signed)| {
                    needs_of(&node.spec_at(link.slot), &signed)
                        .bid
                        .map(|bid| bid.parent_hash)
                });
                plan.start_again(self.saved, child_hash, (from != 0).then_some(from));
            }
        }
    }
}

/// The pack that the columns of a slot belong into.
fn column_pack(slot: u64) -> Name {
    Name::numbered(Kind::ColumnPack, slot / PACK_SLOTS)
}

/// How many bytes the columns of blocks have that wait to be saved.
fn waiting_bytes(ready: &[Done]) -> usize {
    let mut size = 0usize;
    for done in ready {
        for (_, ssz) in &done.data {
            size = size.saturating_add(ssz.len());
        }
    }
    size
}

/// Reads blocks down the chain, and gives those from before `custody_from` to the plan, with
/// the columns that they lack.
fn read_for_fill(
    fill: &mut Fill,
    node: &Node,
    columns: &[u64],
    custody_from: u64,
    columns_from: u64,
) {
    for _ in 0..FILL_READS {
        if fill.is_read || fill.plan.waiting() >= FILL_HELD {
            return;
        }
        let index = node.database.index();
        if index.slot_of_block(&fill.next).is_none() {
            // Older blocks come with all columns, if they come.
            fill.is_read = true;
            fill.is_bottom = true;
            return;
        }
        let Some((link, signed)) = read_block(node, &fill.next) else {
            fill.is_read = true;
            return;
        };
        if link.slot >= fill.above {
            fill.is_read = true;
            return;
        }
        let s = node.spec_at(link.slot);
        let needs = needs_of(&s, &signed);
        let child_hash = fill.child_hash;
        fill.child_hash = needs.bid.map(|bid| bid.parent_hash);
        fill.above = link.slot;
        fill.next = link.parent;
        if link.slot < columns_from {
            fill.is_read = true;
            fill.is_bottom = true;
            return;
        }
        if link.slot >= custody_from {
            continue;
        }
        // From Gloas on, the columns are those of the payload, if the next block builds on
        // it. For the first block, the saved envelope tells.
        let has_columns = match needs.bid {
            Some(bid) => {
                bid.has_blobs
                    && match child_hash {
                        Some(hash) => hash == bid.block_hash,
                        None => index.has_envelope(&link.root),
                    }
            }
            None => needs.columns,
        };
        let mut missing = Vec::new();
        if has_columns {
            let here = index.columns(&link.root, columns);
            for column in columns {
                if !here.contains(column) {
                    missing.push(*column);
                }
            }
        }
        let block = Block {
            place: Place {
                slot: link.slot,
                root: link.root,
            },
            signed,
            // It isn't saved again.
            ssz: Vec::new(),
        };
        fill.plan.add_wanted(block, needs, missing);
        if link.slot == 0 {
            fill.is_read = true;
            fill.is_bottom = true;
            return;
        }
    }
}

/// The root of the genesis block, if the newest state still knows it.
pub(crate) fn genesis_root(node: &Node) -> Option<Root> {
    let store = &node.store;
    let entry = store
        .find(&node.head)
        .and_then(|place| store.entries.get(place))?;
    let state = entry.state()?;
    if state.slot > node.settings.spec.slots_per_historical_root {
        return None;
    }
    state.block_roots.get(0).copied()
}

/// How many of the blocks, from the first on, are signed by their proposers.
pub(crate) fn good_signatures(node: &mut Node, blocks: &[&Block]) -> usize {
    count_right(&signatures_of_blocks(node, blocks))
}

/// The proposers' signatures of blocks, which are still to be checked. They end before the first
/// block that nobody can have signed.
fn signatures_of_blocks(node: &mut Node, blocks: &[&Block]) -> Vec<Signed> {
    let spec = node.settings.spec;
    let genesis_root = node.store.genesis_validators_root;
    let Some(head) = node.store.find(&node.head) else {
        return Vec::new();
    };
    let outcome = node.store.at_block(head, |step: &mut Step| {
        let mut all = Vec::with_capacity(blocks.len());
        for Block { place, signed, .. } in blocks {
            let block = &signed.message;
            // Nobody signs the genesis block.
            if block.slot == 0 {
                all.push(Signed::Unchecked);
                continue;
            }
            let epoch = block.slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
            let fork = spec.fork_at(epoch);
            let s = spec.at(fork);
            let domain =
                signing::domain(&s, DOMAIN_BEACON_PROPOSER, s.version_of(fork), genesis_root);
            let message = signing::signing_root_of(&place.root, &domain);
            let Ok(validator) = step.validator(block.proposer_index) else {
                break;
            };
            let keys = (validator.pubkey, validator.pq_pubkey());
            let signatures = (&signed.signature, &signed.pq_signature);
            let Some(one) = signature_by(step, &s, keys, message, signatures) else {
                break;
            };
            all.push(one);
        }
        all
    });
    outcome.unwrap_or_default()
}

/// What is to be checked of an old message, given its signer's keys. `None` if the key is none.
fn signature_by(
    step: &mut Step,
    s: &Spec,
    keys: (Pubkey, PqPubkey),
    message: Root,
    signatures: (&Signature, &PqSignature),
) -> Option<Signed> {
    let is_izar = s.has(Fork::Izar);
    // The keys from before Izar are gone then. The messages still have the right roots.
    if !s.checks_signatures || step.s.has(Fork::Izar) && !is_izar {
        return Some(Signed::Unchecked);
    }
    if is_izar {
        let check = PqCheck::new(&keys.1, &message, signatures.1);
        return Some(Signed::PostQuantum(check));
    }
    Some(Signed::Bls {
        key: step.shared.key(&keys.0)?,
        message,
        signature: *signatures.0,
    })
}

/// A blob from before Fulu, if it is one of its block's.
fn take_blob(
    node: &Node,
    setup: &Setup,
    plan: &mut Backfill,
    number: u64,
    sidecar: &BlobSidecar,
) -> bool {
    let header = &sidecar.signed_block_header.message;
    let s = node.spec_at(header.slot);
    let root = header.root(&s);
    let Some(block) = plan.block(&root) else {
        // Ranges can have blobs of blocks that don't need them now.
        return true;
    };
    let commitments = &block.signed.message.body.blob_kzg_commitments;
    let is_right = commitments.get(sidecar.index as usize) == Some(&sidecar.kzg_commitment)
        && is_blob_included(&s, sidecar)
        && is_blob_proved(setup, sidecar);
    if is_right {
        plan.take_data(
            number,
            DataKind::Blobs,
            &root,
            sidecar.index,
            encode(&s, sidecar),
        );
    }
    is_right
}

/// Whether an envelope holds the payload that a block's bid promised, signed by its builder
/// where the key is known.
pub(crate) fn is_right_payload(
    node: &mut Node,
    message: &BeaconBlock,
    signed: &SignedExecutionPayloadEnvelope,
) -> bool {
    signature_of_payload(node, message, signed)
        .is_some_and(|signature| count_right(&[signature]) == 1)
}

/// The same, except that the signature is still to be checked. `None` if the envelope isn't right.
fn signature_of_payload(
    node: &mut Node,
    message: &BeaconBlock,
    signed: &SignedExecutionPayloadEnvelope,
) -> Option<Signed> {
    let envelope = &signed.message;
    let s = node.spec_at(message.slot);
    let bid = &message.body.signed_execution_payload_bid.message;
    let payload = &envelope.payload;
    let is_right = envelope.builder_index == bid.builder_index
        && payload.gas_limit == bid.gas_limit
        && payload.slot_number == message.slot
        && envelope.parent_beacon_block_root == message.parent_root
        && payload.prev_randao == bid.prev_randao
        && payload.block_hash == bid.block_hash
        && payload.parent_hash == bid.parent_block_hash
        && envelope.execution_requests.root(&s) == bid.execution_requests_root
        && block_hash(
            &s,
            payload,
            &message.parent_root,
            &envelope.execution_requests,
        ) == payload.block_hash;
    if !is_right {
        return None;
    }
    let proposer = message.proposer_index;
    let slot = message.slot;
    signature_of_envelope(node, signed, proposer, slot)
}

/// The builder's signature of a payload. The key is known only for the proposer's own payloads
/// and for builders who were in the registry then; other payloads are kept as they came.
fn signature_of_envelope(
    node: &mut Node,
    signed: &SignedExecutionPayloadEnvelope,
    proposer: u64,
    slot: u64,
) -> Option<Signed> {
    let spec = node.settings.spec;
    let genesis_root = node.store.genesis_validators_root;
    let head = node.store.find(&node.head)?;
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let fork = spec.fork_at(epoch);
    let s = spec.at(fork);
    let index = signed.message.builder_index;
    let outcome = node.store.at_block(head, |step: &mut Step| {
        let keys = if index == SELF_BUILD {
            let validator = step.validator(proposer).ok()?;
            (validator.pubkey, validator.pq_pubkey())
        } else {
            match step.builder(index) {
                Ok(builder) if builder.deposit_epoch < epoch => (builder.pubkey, builder.pq_pubkey),
                _ => return Some(Signed::Unchecked),
            }
        };
        let domain = signing::domain(&s, DOMAIN_BEACON_BUILDER, s.version_of(fork), genesis_root);
        let message = signing::signing_root(&s, &signed.message, &domain);
        let signatures = (&signed.signature, &signed.pq_signature);
        signature_by(step, &s, keys, message, signatures)
    });
    outcome.ok().flatten()
}
