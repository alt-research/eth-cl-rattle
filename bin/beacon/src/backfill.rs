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
// is on the disk.

use crate::network::Order;
use crate::node::{Node, log};
use crate::queue::Queue;
use follow::{Block, Place};
use kzg::Setup;
use payload_hash::block_hash;
use peers::{Backfill, Bid, DataKind, Done, Fault, Link, Needs, Windows};
use reqresp::{Answer, StatusV2};
use sidecars::{
    is_blob_included, is_blob_proved, is_column_included, is_column_proved, is_column_whole,
};
use store::{History, Record};
use transition::constants::{DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, SELF_BUILD};
use transition::{Step, signing};
use types::network::{BlobSidecar, DataColumnSidecar};
use types::{
    Fork, Pubkey, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

const NO_ROOT: Root = [0; 32];

/// How many blocks a restart looks at in each turn, to find those that are on the disk.
const WALK: usize = 256;

/// The share of a slot at its start in which the head has the node to itself, in percent.
const HEAD_TIME: u64 = 40;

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
    /// Nodes that told their status before fetching began.
    statuses: Vec<(u64, StatusV2, Vec<u64>)>,
}

/// The parent of a block on the disk, and what is needed of the blocks before it.
fn read_block(node: &Node, root: &Root) -> Option<(Link, SignedBeaconBlock)> {
    let ssz = node.database.block(root).ok()??;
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
        let over = |saved: Link| Backfiller {
            stage: Stage::Over,
            saved,
            is_whole: true,
            columns: columns.clone(),
            custody_from,
            statuses: Vec::new(),
        };
        let anchor = node.anchor;
        let at_anchor = Link {
            slot: anchor.slot,
            root: anchor.root,
            parent: NO_ROOT,
        };
        if anchor.slot == 0 || node.first_block.is_some() {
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
        }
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

    /// The node keeps more columns, from a slot on. Those of older blocks aren't fetched, so
    /// `earliest` says that only later slots have all.
    pub fn keep_columns(&mut self, columns: Vec<u64>, from: u64) {
        self.columns = columns;
        self.custody_from = self.custody_from.max(from);
    }

    fn windows(node: &Node) -> Windows {
        let s = node.settings.spec;
        let epoch = node.store.current_epoch();
        Windows {
            blobs_from: start_ago(s, epoch, s.min_epochs_for_blob_sidecars_requests),
            columns_from: start_ago(s, epoch, s.min_epochs_for_data_column_sidecars_requests),
        }
    }

    fn target(node: &Node) -> u64 {
        let s = node.settings.spec;
        let epoch = node.store.current_epoch();
        start_ago(s, epoch, kept_epochs(s, epoch))
    }

    /// Whether the answer to a request is for this.
    pub fn owns(number: u64) -> bool {
        Backfill::owns(number)
    }

    pub fn update(&mut self, peer: u64, status: StatusV2, columns: Vec<u64>) {
        match &mut self.stage {
            Stage::Fetching(plan) => plan.update(peer, status, columns),
            Stage::Walking { .. } => {
                self.statuses.retain(|(other, _, _)| *other != peer);
                self.statuses.push((peer, status, columns));
            }
            Stage::Over => {}
        }
    }

    pub fn remove(&mut self, peer: u64, now: u64) {
        self.statuses.retain(|(other, _, _)| *other != peer);
        if let Stage::Fetching(plan) = &mut self.stage {
            plan.remove(peer, now);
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
                let done = plan.take_done();
                let is_done = plan.is_done();
                if !done.is_empty() {
                    self.save(node, done);
                }
                if is_done && let Stage::Fetching(_) = self.stage {
                    log(&format!(
                        "The blocks from slot {} on are here, as far back as needed",
                        self.saved.slot
                    ));
                    self.stage = Stage::Over;
                }
            }
            Stage::Over => {}
        }
    }

    /// Looks for blocks below the oldest that were saved before the history, a few at a
    /// time, and then begins to fetch.
    fn walk(&mut self, node: &mut Node, mut oldest: Link, steps: usize) {
        let index = node.database.index();
        for _ in 0..WALK {
            if index.block(&oldest.parent).is_none() {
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
            if node_history(node, &history).is_none() {
                log("The history of older blocks can't be noted");
            }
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
        for (peer, status, columns) in std::mem::take(&mut self.statuses) {
            plan.update(peer, status, columns);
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

    /// Takes a part of an answer: a block, a blob, a column or a payload.
    pub fn take_part(&mut self, node: &mut Node, setup: &Setup, number: u64, answer: Answer) {
        let Stage::Fetching(plan) = &mut self.stage else {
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
            Answer::Column(sidecar) => take_column(node, setup, plan, number, &sidecar),
            Answer::Payload(signed) => take_payload(node, plan, number, &signed),
            _ => false,
        };
        if !is_right {
            // Blamed with the others in the next turn.
            plan.blame(number);
        }
    }

    pub fn end(&mut self, number: u64, is_good: bool, now: u64) {
        if let Stage::Fetching(plan) = &mut self.stage {
            plan.end(number, is_good, now);
        }
    }

    /// Saves blocks that have all that they need, the newest first, once their signatures
    /// are checked.
    fn save(&mut self, node: &mut Node, done: Vec<Done>) {
        let good = good_signatures(node, &done);
        let mut records = Vec::new();
        let mut oldest = None;
        let mut bad = None;
        for (place, item) in done.into_iter().enumerate() {
            if place >= good {
                bad = Some(item.from);
                break;
            }
            let Done {
                block,
                data,
                payload,
                from: _,
            } = item;
            let Place { slot, root } = block.place;
            let s = node.spec_at(slot);
            for (index, ssz) in data {
                records.push(if s.has(Fork::Fulu) {
                    Record::column(slot, root, index, ssz)
                } else {
                    Record::blob(slot, root, index, ssz)
                });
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
        if !records.is_empty()
            && let Err(trouble) = node.database.save(&records)
        {
            log(&format!("Older blocks can't be saved: {trouble}"));
            oldest = None;
            bad = Some(0);
        }
        if let Some(link) = oldest {
            self.saved = link;
            self.is_whole = true;
            let history = History {
                oldest: store::Place {
                    slot: link.slot,
                    root: link.root,
                },
                parent: link.parent,
            };
            if node_history(node, &history).is_none() {
                log("The history of older blocks can't be noted");
            }
        }
        if let Some(from) = bad {
            // Below the last good block, all is asked for again.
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

fn node_history(node: &mut Node, history: &History) -> Option<()> {
    node.database.save_history(history).ok()
}

/// The root of the genesis block, if the newest state still knows it.
fn genesis_root(node: &Node) -> Option<Root> {
    let store = &node.store;
    let entry = store
        .find(&node.head)
        .and_then(|place| store.entries.get(place))?;
    let state = entry.state();
    if state.slot > node.settings.spec.slots_per_historical_root {
        return None;
    }
    state.block_roots.get(0).copied()
}

/// How many of the blocks, from the first on, are signed by their proposers.
fn good_signatures(node: &mut Node, done: &[Done]) -> usize {
    let all_good = check_signatures(node, done.iter().map(|item| &item.block.signed));
    if all_good {
        return done.len();
    }
    for (place, item) in done.iter().enumerate() {
        if !check_signatures(node, std::iter::once(&item.block.signed)) {
            return place;
        }
    }
    done.len()
}

fn check_signatures<'b>(
    node: &mut Node,
    blocks: impl Iterator<Item = &'b SignedBeaconBlock>,
) -> bool {
    let spec = node.settings.spec;
    let genesis_root = node.store.genesis_validators_root;
    let Some(head) = node.store.find(&node.head) else {
        return false;
    };
    let outcome = node.store.at_block(head, |step: &mut Step| {
        for signed in blocks {
            let block = &signed.message;
            // Nobody signs the genesis block.
            if block.slot == 0 {
                continue;
            }
            let epoch = block.slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
            let fork = spec.fork_at(epoch);
            let s = spec.at(fork);
            let domain =
                signing::domain(&s, DOMAIN_BEACON_PROPOSER, s.version_of(fork), genesis_root);
            let message = signing::signing_root(&s, block, &domain);
            let Ok(validator) = step.validator(block.proposer_index) else {
                return false;
            };
            let pubkey = [validator.pubkey];
            if step
                .expect_signature(&pubkey, &message, &signed.signature)
                .is_err()
            {
                return false;
            }
        }
        step.settle().is_ok()
    });
    outcome == Ok(true)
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

/// A column, if it is one of its block's. From Gloas on, the bid has its commitments.
fn take_column(
    node: &Node,
    setup: &Setup,
    plan: &mut Backfill,
    number: u64,
    sidecar: &DataColumnSidecar,
) -> bool {
    let (slot, root) = if sidecar.beacon_block_root != NO_ROOT {
        (sidecar.slot, sidecar.beacon_block_root)
    } else {
        let header = &sidecar.signed_block_header.message;
        (header.slot, header.root(&node.spec_at(header.slot)))
    };
    let s = node.spec_at(slot);
    let Some(block) = plan.block(&root) else {
        return true;
    };
    if block.place.slot != slot {
        return false;
    }
    let body = &block.signed.message.body;
    let commitments: Vec<Pubkey> = if s.has(Fork::Gloas) {
        body.signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .to_vec()
    } else {
        body.blob_kzg_commitments.to_vec()
    };
    let is_right = s.has(Fork::Fulu)
        && is_column_whole(&s, sidecar, &commitments)
        && (s.has(Fork::Gloas) || is_column_included(&s, sidecar))
        && is_column_proved(setup, sidecar, &commitments);
    if is_right {
        plan.take_data(
            number,
            DataKind::Columns,
            &root,
            sidecar.index,
            encode(&s, sidecar),
        );
    }
    is_right
}

/// A payload's envelope, if it is what its block's bid promised, as the specs'
/// `verify_backfilled_execution_payload_envelope` wants.
fn take_payload(
    node: &mut Node,
    plan: &mut Backfill,
    number: u64,
    signed: &SignedExecutionPayloadEnvelope,
) -> bool {
    let envelope = &signed.message;
    let root = envelope.beacon_block_root;
    let Some(block) = plan.block(&root) else {
        return true;
    };
    let message = &block.signed.message;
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
        return false;
    }
    let proposer = message.proposer_index;
    let slot = message.slot;
    if !is_signed_envelope(node, signed, proposer, slot) {
        return false;
    }
    // A payload that no block builds on may come too, and isn't kept.
    plan.take_payload(number, &root, encode(&s, signed));
    true
}

/// Whether the builder signed a payload. It is known only for the proposer's own payloads
/// and for builders who were in the registry then; other payloads are kept as they came.
fn is_signed_envelope(
    node: &mut Node,
    signed: &SignedExecutionPayloadEnvelope,
    proposer: u64,
    slot: u64,
) -> bool {
    let spec = node.settings.spec;
    let genesis_root = node.store.genesis_validators_root;
    let Some(head) = node.store.find(&node.head) else {
        return false;
    };
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let fork = spec.fork_at(epoch);
    let s = spec.at(fork);
    let index = signed.message.builder_index;
    let outcome = node.store.at_block(head, |step: &mut Step| {
        let pubkey = if index == SELF_BUILD {
            match step.validator(proposer) {
                Ok(validator) => validator.pubkey,
                Err(_) => return false,
            }
        } else {
            match step.builder(index) {
                Ok(builder) if builder.deposit_epoch < epoch => builder.pubkey,
                Ok(_) => return true,
                Err(_) => return true,
            }
        };
        let domain = signing::domain(&s, DOMAIN_BEACON_BUILDER, s.version_of(fork), genesis_root);
        let message = signing::signing_root(&s, &signed.message, &domain);
        step.expect_signature(&[pubkey], &message, &signed.signature)
            .is_ok()
            && step.settle().is_ok()
    });
    outcome == Ok(true)
}
