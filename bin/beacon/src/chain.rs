// The thread with the chain. It decides about everything that the network brings, puts the
// blocks in order, and adds them. While the execution client is away, blocks wait, and all
// else goes on.
//
// From Gloas on, a payload comes after its block and has the blobs. A column then only names
// its block, so it can't be judged before that is here.

use crate::api::{Api, Told};
use crate::archive::Archive;
use crate::backfill::Backfiller;
use crate::beside::Beside;
use crate::blinding::Blinding;
use crate::clock::milliseconds;
use crate::desk::{Desk, Own, OwnPayload};
use crate::executor::Executing;
use crate::fetcher::{Fetching, Find, Wish};
use crate::files::parse_block;
use crate::join::save_groups;
use crate::memory::release_kept;
use crate::network::{Event, Order, Share};
use crate::news::News;
use crate::node::{Journal, NO_ROOT, Node, log, payload_records};
use crate::packing::Packing;
use crate::prover::{Ended, Job, Proved, Proving};
use crate::proving::{BlockColumns, which_are_proved};
use crate::queue::Queue;
use crate::reception::Front;
use crate::reviving::{Need, Reviving};
use crate::saver::{After, Job as SaveJob, Saving};
use crate::serve::Library;
use crate::slashing::{Link, exchange};
use crate::splitter::{Columns, Splitting};
use crate::telling::Teller;
use crate::votes::{Vote, Waiting};
use crate::writer::Writer;
use bls::{Hashes, Signature};
use follow::{Block, Place};
use fork_choice::{Execution, FastConfirmation, RESTING, Store, Verdict as PayloadVerdict};
use gossip::{Gate, Refusal, Seen, Topic, which_are_signed};
use gossipsub::{MessageId, Verdict};
use json::to_hex;
use kzg::Setup;
use peers::{About, Blame, Fault, Flaw, Pool, Ready, ReadyPayload, Room, Waiting as Kept, without};
use reqresp::{Answer, StatusV2};
use sidecars::{Custody, is_blob_included, is_blob_proved, is_column_included, is_column_whole};
use std::sync::Arc;
use store::{Kind, Missing, Name};
use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::network::{DataColumnSidecar, SignedProposerPreferences};
use types::{
    AttesterSlashing, BeaconBlock, ExecutionRequests, Fork, ProposerSlashing, Pubkey, Root,
    SignedBeaconBlock, SignedBlsToExecutionChange, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope, SignedVoluntaryExit, Spec, Ssz, encode,
};

/// How long to wait for news at most, in milliseconds, for what is due at times that the
/// loop doesn't foresee, such as the requests of the pool.
const REST: u64 = 100;

/// How long news are taken in before others get their answers, in milliseconds. A block or a
/// payload that comes meanwhile waits for so long.
const TURN: u64 = 20;

/// How many columns one thread proves together at most. More would hardly take less time for
/// each, and all else waits meanwhile.
const MOST_AT_ONCE: usize = 32;

/// With more threads, all 128 of a block can be proved together.
const MOST_COLUMNS: usize = 128;

/// How many blocks are added before the head is looked for and saved, while others are far
/// ahead.
const BATCH: usize = 32;

/// For how long they are added at most before the Beacon API has its turn, in milliseconds.
const BATCH_TIME: u64 = 500;

/// How often the network is told what this node has, in milliseconds.
const STATUS_TIME: u64 = 1000;

/// When a block is tried again about which the execution client had no answer, in
/// milliseconds.
const RETRY_TIME: u64 = 2000;

/// So many payloads can be with the execution client at a time, one after the other, so that
/// it needn't wait for the chain's thread between them.
const MOST_RUNNING: usize = 4;

/// How long after a payload is due other nodes are asked for it, in milliseconds.
const LATE: u64 = 1500;

/// When the first columns are sent that were made of the execution client's blobs, and then how
/// often, in milliseconds, and how many at once. Most come from others before that, and all 128
/// at once would hold up a payload.
const FIRST_MADE: u64 = 250;
const NEXT_MADE: u64 = 50;
const MADE_AT_ONCE: usize = 16;

/// How many columns of one node wait whose blocks nobody has seen, as many as a block has, and how
/// many of all, with their bytes. With more, whoever has the most gives way.
const MOST_STRANGE_OF_ONE: usize = 128;
const STRANGE: Room = Room {
    places: 512,
    bytes: 64 << 20,
};
/// The bytes of a cell with its proof.
const CELL_BYTES: usize = 2048 + 48;

/// Columns of one block that came by gossip. They are proved together, too.
struct Gossiped {
    root: Root,
    commitments: Vec<Pubkey>,
    messages: Vec<GossipedColumn>,
    /// The columns of the messages, in the same order.
    sidecars: Vec<DataColumnSidecar>,
}

struct GossipedColumn {
    id: MessageId,
    /// Why it isn't passed on, even if it's of use here.
    refusal: Option<Refusal>,
    /// Whether its block is one of Gloas or later, so that the payload needs it.
    is_for_payload: bool,
    data: Vec<u8>,
}

/// What the execution client said of a payload that waits for its columns.
struct Judged {
    root: Root,
    requests: ExecutionRequests,
    verdict: PayloadVerdict,
}

/// A column that was made here of the execution client's blobs, and that no other node has sent
/// yet.
struct Made {
    root: Root,
    sidecar: DataColumnSidecar,
    ssz: Vec<u8>,
}

pub struct Chain<'a> {
    node: Node<'a>,
    /// What this node shows to its user and to other programs.
    front: Option<Front>,
    /// Tells the clients of the API of events.
    teller: Arc<Teller>,
    /// The fast confirmation rule, and the slot in which it last ran.
    confirming: Option<(u64, FastConfirmation)>,
    /// What the clients of the API were last told of.
    told: Told,
    pool: Pool,
    seen: Seen,
    /// The hashes of the messages that votes signed lately.
    hashes: Hashes,
    desk: Desk,
    setup: Arc<Setup>,
    /// Gets blobs from the execution client, if there is one.
    fetching: Option<Fetching>,
    /// Hands payloads to the execution client on another thread. Without one, this thread
    /// does.
    executing: Option<Executing>,
    judged: Vec<Judged>,
    /// Saves new blocks, payloads and the pointers to the head on another thread. Without
    /// one, this thread does.
    saving: Option<Saving>,
    /// Why this thread has to stop, if something couldn't be saved.
    trouble: Option<String>,
    /// Gives the slasher what it compares, and takes what it finds, if it runs.
    slashing: Option<Link>,
    /// Those that are still to be sent, and when.
    made: Vec<Made>,
    next_made: u64,
    /// The columns that this node checks, and those that it keeps.
    columns: Share,
    /// The slot from which on it has all blocks and their columns.
    earliest: u64,
    events: Queue<Event>,
    /// News that came out of the queue and still have to be looked at.
    news: News,
    orders: Queue<Order>,
    /// Columns that came in an answer, until all of their block are here.
    unproved: Vec<Job>,
    proving: Option<Proving>,
    /// Columns that came before their blocks, and who sent them.
    strange: Vec<(u64, DataColumnSidecar)>,
    journal: Journal,
    /// Votes count from the slot after theirs on.
    votes: Waiting,
    /// The slot when the last votes were counted.
    slot: u64,
    follows: bool,
    next_status: u64,
    /// Fetches the blocks from before the first state.
    backfill: Backfiller,
    /// How many nodes are in each subnet, for the metrics.
    subnet_peers: Vec<(Topic, usize)>,
    /// The epoch and the number of validators for which the custody was last counted.
    custody_counted: (u64, usize),
    /// The last head for which the next epoch's state was made.
    prepared: Root,
    /// The epoch in which freed memory was given back last.
    released: Option<u64>,
    archive: Option<Archive>,
    /// Answers questions about states on other threads. Without it, this one does.
    beside: Option<Beside>,
    /// Keeps old payloads without their bodies, with an execution client.
    blinding: Option<Blinding>,
    packing: Option<Packing>,
    /// Makes states again that have left the memory.
    reviving: Option<Reviving>,
}

/// When the state of the next epoch is made, in the last slot before it. Then that slot's block
/// and votes are here, and the bids of builders, which need this state, only count from then on.
/// Lighthouse, too, takes three quarters of a slot.
fn prepare_ms(store: &Store) -> u64 {
    store.moment_ms(store.s.payload_attestation_due_bps)
}

/// The epoch of this slot, if freed memory should be given back in it, and `last` is the epoch in
/// which that was done last. With the block of an epoch's first slot, most lists of the epoch
/// before are dropped, so that has to be over. A large network's states have hundreds of megabytes
/// of them.
pub(crate) fn release_due(slot: u64, per_epoch: u64, last: Option<u64>) -> Option<u64> {
    let epoch = slot.checked_div(per_epoch)?;
    let is_first = slot.checked_rem(per_epoch) == Some(0);
    if is_first || last == Some(epoch) {
        None
    } else {
        Some(epoch)
    }
}

/// Notes what the execution client said of a payload, which passed its checks. An invalid one
/// is never added, so fork choice hears of it at once. The others wait for their columns. If
/// there is no answer, the payload is handed over again later. Gives whether it can still be
/// valid.
fn take_verdict(
    journal: &mut Journal,
    node: &mut Node,
    pool: &mut Pool,
    judged: &mut Vec<Judged>,
    root: Root,
    requests: ExecutionRequests,
    verdict: Option<PayloadVerdict>,
) -> bool {
    let Some(verdict) = verdict else {
        pool.end_execution(&root, false, milliseconds().saturating_add(RETRY_TIME));
        return true;
    };
    if let PayloadVerdict::Invalid(_) = verdict {
        if let Err(reason) = node.add_judged_payload(&root, requests, verdict) {
            let line = format!("{} has no valid payload: {reason}", to_hex(&root));
            journal.say(About::Blocks, &line);
        }
        // It is what the block promised, so there can't be another one.
        pool.forget_payload(&root);
        return false;
    }
    pool.end_execution(&root, true, 0);
    judged.retain(|other| other.root != root);
    judged.push(Judged {
        root,
        requests,
        verdict,
    });
    true
}

/// For what a state is needed that a block lacked, if a validator signed that block.
fn need_of(is_of_use: bool) -> Need {
    if is_of_use { Need::Block } else { Need::Vote }
}

fn verdict(result: &Result<(), Refusal>) -> Verdict {
    match result {
        Ok(()) => Verdict::Accept,
        Err(Refusal::Ignore(_) | Refusal::Known(_)) => Verdict::Ignore,
        Err(Refusal::Reject(_)) => Verdict::Reject,
    }
}

/// Whether a column belongs to its block, but for the proofs of its cells. The commitments
/// are the block's from Gloas on, and the column's own before.
fn is_column_right(s: &Spec, sidecar: &DataColumnSidecar, commitments: &[Pubkey]) -> bool {
    s.has(Fork::Fulu)
        && is_column_whole(s, sidecar, commitments)
        && (s.has(Fork::Gloas) || is_column_included(s, sidecar))
}

/// Whether a column could be whole once its block comes, by what it has itself. No block has
/// more blobs than its epoch allows, and a column with more cells would wait in vain, with
/// megabytes. From Gloas on, anyone can make one up for a block that isn't here.
pub(crate) fn may_be_whole(s: &Spec, slot: u64, sidecar: &DataColumnSidecar) -> bool {
    let count = sidecar.column.len();
    let epoch = slot.checked_div(s.slots_per_epoch).unwrap_or(0);
    count > 0 && count == sidecar.kzg_proofs.len() && count as u64 <= s.max_blobs(epoch)
}

const UNREADABLE: Refusal = Refusal::Reject("it can't be read");

pub fn read<T: Ssz>(s: &Spec, data: &[u8]) -> Result<T, Refusal> {
    match T::read(s, data) {
        Ok(value) => Ok(value),
        Err(_) => Err(UNREADABLE),
    }
}

impl<'a> Chain<'a> {
    pub fn new(
        mut node: Node<'a>,
        front: Option<Front>,
        setup: Arc<Setup>,
        columns: Share,
        custody_from: u64,
        events: Queue<Event>,
        orders: Queue<Order>,
    ) -> Chain<'a> {
        let pool = Pool::new(node.newest_slot());
        let backfill = Backfiller::new(&node, columns.kept.clone(), custody_from);
        let earliest = backfill.earliest(&node);
        node.need_columns(&columns.checked);
        // The groups that are kept already, so that the file always has the most.
        let s = node.settings.spec;
        let per_group = s.number_of_columns.checked_div(s.number_of_custody_groups);
        let groups = (columns.kept.len() as u64).checked_div(per_group.unwrap_or(1).max(1));
        let mut desk = Desk::new();
        desk.custody = Custody::new(groups.unwrap_or(0));
        let teller = match &front {
            Some(front) => Arc::clone(front.teller()),
            None => Arc::new(Teller::alone()),
        };
        Chain {
            node,
            front,
            teller,
            confirming: None,
            told: Told::default(),
            pool,
            seen: Seen::new(),
            hashes: Hashes::new(),
            desk,
            setup,
            fetching: None,
            executing: None,
            judged: Vec::new(),
            saving: None,
            trouble: None,
            slashing: None,
            made: Vec::new(),
            next_made: 0,
            columns,
            earliest,
            events,
            news: News::new(),
            orders,
            unproved: Vec::new(),
            proving: None,
            strange: Vec::new(),
            journal: Journal::new(),
            votes: Waiting::new(),
            slot: 0,
            follows: false,
            next_status: 0,
            backfill,
            subnet_peers: Vec::new(),
            custody_counted: (u64::MAX, 0),
            prepared: [0; 32],
            released: None,
            archive: None,
            beside: None,
            blinding: None,
            packing: None,
            reviving: None,
        }
    }

    /// Has somebody else hear what clients are told.
    #[cfg(test)]
    pub fn set_teller(&mut self, teller: Teller) {
        self.teller = Arc::new(teller);
    }

    pub fn set_builders(
        &mut self,
        builders: Option<crate::builders::Builders>,
        direct: Option<crate::direct::Direct>,
    ) {
        self.desk.builders = builders;
        self.desk.direct = direct;
    }

    pub fn set_executing(&mut self, executing: Option<Executing>) {
        self.executing = executing;
    }

    pub fn set_proving(&mut self, proving: Option<Proving>) {
        self.proving = proving;
    }

    /// The thread that checks older columns. Without it, this one does.
    pub fn set_older_proving(&mut self, proving: Option<Proving>) {
        self.backfill.set_proving(proving);
    }

    pub fn set_saving(&mut self, saving: Option<Saving>) {
        self.node.points_later = saving.is_some();
        self.saving = saving;
    }

    pub fn set_fetching(&mut self, fetching: Option<Fetching>) {
        self.fetching = fetching;
    }

    pub fn set_splitting(&mut self, splitting: Option<Splitting>) {
        self.desk.splitting = splitting;
    }

    pub fn set_beside(&mut self, beside: Option<Beside>) {
        self.beside = beside;
    }

    pub fn set_archive(&mut self, archive: Option<Archive>) {
        self.archive = archive;
    }

    pub fn set_blinding(&mut self, blinding: Option<Blinding>) {
        self.blinding = blinding;
    }

    /// The thread that makes states again. Without it, this one does.
    pub fn set_reviving(&mut self, reviving: Option<Reviving>) {
        self.node.revives_later = reviving.is_some();
        self.reviving = reviving;
    }

    pub fn set_packing(&mut self, packing: Option<Packing>) {
        self.packing = packing;
    }

    /// The thread that writes older blocks, which has to run beside the chain's.
    pub fn take_backfill_writer(&mut self) -> Option<Writer> {
        self.backfill.take_writer()
    }

    pub fn set_slashing(&mut self, slashing: Option<Link>) {
        if slashing.is_some() {
            self.seen.watch();
            self.node.for_slasher = Some(Vec::new());
        }
        self.slashing = slashing;
    }

    /// Goes on until something is wrong with this node, or the network has failed.
    pub fn run(mut self) -> Result<bool, String> {
        loop {
            self.hear()?;
            self.take_proved();
            self.take_saved()?;
            self.take_revived();
            if let Some(trouble) = self.trouble.take() {
                return Err(trouble);
            }
            let now = milliseconds();
            self.node.tick();
            self.start_slot()?;
            if self.node.finds_engine() || self.node.has_held_enough() {
                self.node.settle()?;
            }
            self.check_asked();
            self.execute();
            self.add_ready()?;
            self.give_start();
            self.give_pointers();
            self.ask(now);
            let may_ask = self.follows && !self.pool.is_busy();
            self.backfill
                .run(&mut self.node, &self.orders, now, may_ask);
            self.earliest = self.backfill.earliest(&self.node);
            if let Some(archive) = &mut self.archive {
                archive.run(&mut self.node);
            }
            if let Some(blinding) = &mut self.blinding {
                let is_fetching = self.backfill.is_fetching();
                blinding.run(&mut self.node, &self.orders, is_fetching);
            }
            if let Some(packing) = &mut self.packing {
                let settled_from = self.backfill.columns_settled_from(&self.node);
                // Without an execution client, all payloads stay whole.
                let stay_before = match &self.blinding {
                    Some(blinding) => blinding.stay_before(),
                    None => u64::MAX,
                };
                packing.run(&mut self.node, settled_from, stay_before);
            }
            self.show();
            self.publish_light(now);
            self.serve_validators();
            self.prepare_epoch();
            self.release_memory();
            self.send_made();
            if let Some(link) = &mut self.slashing {
                let (seen, node, desk) = (&mut self.seen, &mut self.node, &mut self.desk);
                exchange(link, seen, node, desk, &self.orders);
            }
            for (peer, blame) in self.pool.take_blames() {
                let fault = match blame {
                    Blame::Withheld => Fault::Useless,
                    Blame::BadBlock => Fault::Wrong,
                };
                self.orders.put(Order::Blame(peer, fault));
            }
            if now >= self.next_status {
                self.next_status = now.saturating_add(STATUS_TIME);
                self.tell_status();
            }
        }
    }

    /// Answers the Beacon API's clients, and tells them what is new.
    fn show(&mut self) {
        let store = &self.node.store;
        let head = store
            .find(&self.node.head)
            .and_then(|i| store.entries.get(i));
        let waiting_for_chain = !self.follows
            || head.is_none_or(|entry| self.pool.is_catching_up(entry.slot, store.current_slot()));
        let Some(front) = &mut self.front else {
            return;
        };
        if !front.has_begun() {
            return;
        }
        if let Some(beside) = &mut self.beside {
            beside.run();
        }
        let (config, identity) = (Arc::clone(front.config()), Arc::clone(front.identity()));
        let peers = Arc::clone(front.peers());
        let mut api = Api {
            node: &mut self.node,
            seen: &mut self.seen,
            desk: &mut self.desk,
            votes: &mut self.votes,
            orders: &self.orders,
            teller: &self.teller,
            held: &self.pool,
            setup: &self.setup,
            columns: &self.columns.checked,
            config: config.as_ref(),
            identity: identity.as_ref(),
            peers: peers.as_slice(),
            subnet_peers: &self.subnet_peers,
            blobs: self
                .fetching
                .as_ref()
                .map(|fetching| (fetching.asked, fetching.found)),
            slasher: self.slashing.as_ref().map(|link| link.report),
            waiting_for_chain,
            archive: self.archive.as_ref(),
            blinding: self.blinding.as_ref(),
            beside: self.beside.as_mut(),
        };
        front.write(&api);
        // Whoever hears of a head finds it on the board.
        self.told.tell(api.node, &self.teller);
        if let Some(light) = &mut api.node.light {
            light.tell(&self.teller);
        }
        front.serve(&mut api, &|api: &Api| api.metrics());
    }

    /// Does what the validators here need besides answers.
    fn serve_validators(&mut self) {
        for own in std::mem::take(&mut self.desk.blocks) {
            let Own { block, columns } = own;
            let Place { slot, root } = block.place;
            let s = self.node.spec_at(slot);
            let needs = self.needs(&s, &block.signed);
            self.pool.take_block(None, 0, block, needs, milliseconds());
            self.expect(&root);
            for (column, ssz) in columns {
                self.take_column(slot, &root, column, ssz);
            }
        }
        for own in std::mem::take(&mut self.desk.payloads) {
            let OwnPayload {
                slot,
                root,
                ssz,
                columns,
            } = own;
            self.expect(&root);
            if self.pool.expects_payload(&root) {
                for (column, ssz) in columns {
                    self.take_column(slot, &root, column, ssz);
                }
                self.pool
                    .take_payload(&root, slot, 0, ssz, true, milliseconds());
                self.announce(&root);
            }
        }
        if self.follows {
            self.note_lacking(Need::Vote);
            self.desk.prepare(&mut self.node);
            self.desk.tell(&self.node, &self.teller);
            self.note_lacking(Need::Own);
        }
        let store = &self.node.store;
        let (slot, epoch) = (store.current_slot(), store.current_epoch());
        if let Some((votes, sync)) = self.desk.new_subnets(slot, epoch) {
            self.orders.put(Order::Subnets { votes, sync });
        }
        self.count_custody();
    }

    /// Has the network keep more custody groups if the validators here need more (Fulu,
    /// `validator.md`). It counts in each epoch and for each new validator, with the effective
    /// balances of the last final state, as the specs want.
    fn count_custody(&mut self) {
        let store = &self.node.store;
        let epoch = store.current_epoch();
        let s = self.node.spec_at(store.current_slot());
        let validators = self.desk.custody.validators(epoch);
        if !s.has(Fork::Fulu) || self.custody_counted == (epoch, validators.len()) {
            return;
        }
        self.custody_counted = (epoch, validators.len());
        let Some(place) = store.find(&store.finalized.root) else {
            return;
        };
        let Ok(state) = store.state(place) else {
            return;
        };
        // Those that the state doesn't know yet have no balance in it.
        let mut balances = Vec::new();
        for index in validators {
            if let Some(validator) = state.validators.get(index as usize) {
                balances.push(validator.effective_balance);
            }
        }
        if let Some(groups) = self.desk.custody.update(&s, &balances) {
            self.orders.put(Order::Custody(groups));
            if let Err(reason) = save_groups(self.node.settings.folder, groups) {
                log(&format!(
                    "The number of custody groups isn't kept: {reason}"
                ));
            }
        }
    }

    /// The network keeps more columns now. Those of older blocks aren't here, so other nodes
    /// hear that only later slots have all.
    fn keep_columns(&mut self, columns: Share) {
        self.node.need_columns(&columns.checked);
        self.columns = columns;
        let next = self.node.store.current_slot().saturating_add(1);
        // It notes them in the folder's beginning too, on the thread that writes for it.
        self.backfill.keep_columns(self.columns.kept.clone(), next);
        self.earliest = self.backfill.earliest(&self.node);
    }

    /// Late in the last slot of an epoch, makes the state that the next one starts with, so
    /// that its first block doesn't have to wait for that.
    fn prepare_epoch(&mut self) {
        let store = &self.node.store;
        let next = store.current_slot().saturating_add(1);
        let is_last = next.checked_rem(self.node.settings.spec.slots_per_epoch) == Some(0);
        if !is_last
            || !self.follows
            || self.prepared == self.node.head
            || store.time_into_slot_ms() < prepare_ms(store)
        {
            return;
        }
        self.prepared = self.node.head;
        if let Err(invalid) = self.node.prepare_epoch() {
            log(&format!("The next epoch isn't prepared: {}", invalid.0));
        }
    }

    /// Gives freed memory back once in each epoch, late in a slot.
    fn release_memory(&mut self) {
        let store = &self.node.store;
        if !self.follows || store.time_into_slot_ms() < prepare_ms(store) {
            return;
        }
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        if let Some(epoch) = release_due(store.current_slot(), per_epoch, self.released) {
            self.released = Some(epoch);
            release_kept();
        }
    }

    /// Sends new updates for light clients to other nodes, once this node follows the
    /// chain.
    fn publish_light(&mut self, now: u64) {
        let Some(light) = &mut self.node.light else {
            return;
        };
        if !self.follows {
            return;
        }
        let slot = self.node.store.current_slot();
        let gate = Gate::new(&mut self.node.store, &mut self.seen, now);
        for message in light.messages(now, slot, |slot| gate.sync_message_due_ms(slot)) {
            self.orders.put(Order::Publish {
                topic: message.topic,
                epoch: message.epoch,
                data: message.data,
            });
        }
    }

    /// Uses the columns of own blocks and payloads that the splitter has published.
    fn use_own_columns(&mut self) {
        let Some(splitting) = &self.desk.splitting else {
            return;
        };
        for Columns { root, kept } in splitting.take() {
            self.fill(&root, kept);
        }
    }

    /// Hands the pool a column that was checked. If it is new, the Beacon API's clients hear of
    /// it.
    fn take_column(&mut self, slot: u64, root: &Root, index: u64, ssz: Vec<u8>) {
        if self.pool.take_column(root, index, ssz) {
            self.teller.column(slot, root, index);
        }
    }

    /// Hands a block or a payload that waits here the columns that it still lacks, as they can
    /// have come from someone else meanwhile.
    fn fill(&mut self, root: &Root, columns: Vec<(u64, Vec<u8>)>) {
        let store = &self.node.store;
        let entry = store.find(root).and_then(|place| store.entries.get(place));
        let slot = match (entry, self.pool.block(root)) {
            (Some(entry), _) => entry.slot,
            (None, Some(block)) => block.slot,
            (None, None) => return,
        };
        for (index, ssz) in columns {
            if self.pool.needs_column(root, index) {
                self.take_column(slot, root, index, ssz);
            }
        }
        self.announce(root);
    }

    /// When the loop next has something to do at a time, if no news come before, in
    /// milliseconds: at the start of the next slot, or at a moment of this one when the light
    /// clients get their updates, when the head's payload is asked for, when the state of the
    /// next epoch is made or the next block made ready, or when the network hears of this node
    /// or of a column again, or the execution client of a head that was held back. `REST` from now at the latest.
    fn next_due(&self, now: u64) -> u64 {
        let mut due = now.saturating_add(REST).min(self.next_status);
        if !self.made.is_empty() {
            due = due.min(self.next_made);
        }
        if let Some(time) = self.node.told_at() {
            due = due.min(time);
        }
        let store = &self.node.store;
        let s = &store.s;
        let genesis = store.genesis_time_ms;
        if now < genesis {
            return due.min(genesis);
        }
        let duration = s.slot_duration_ms;
        let into = now
            .saturating_sub(genesis)
            .checked_rem(duration)
            .unwrap_or(0);
        let start = now.saturating_sub(into);
        let moments = [
            store.moment_ms(s.sync_message_due_bps),
            store.moment_ms(s.sync_message_due_bps_gloas),
            store.moment_ms(s.payload_due_bps).saturating_add(LATE),
            duration.saturating_sub(duration / 3),
            prepare_ms(store),
            duration,
        ];
        for moment in moments {
            let time = start.saturating_add(moment);
            if time > now {
                due = due.min(time);
            }
        }
        due
    }

    /// Takes in news, for a while at most.
    fn hear(&mut self) -> Result<(), String> {
        let is_alone = self.events.is_alone();
        self.use_own_columns();
        self.use_blobs();
        self.news.add(self.events.take(), milliseconds());
        if is_alone {
            if self.news.is_empty() {
                return Err("the network has stopped".to_string());
            }
            self.news.hurry();
        }
        if self.news.can_wait(milliseconds()) {
            // News from the network, the answers of other threads and the requests of the
            // API's clients ring this bell. Some requests may wait from before.
            if !self.front.as_ref().is_some_and(Front::is_behind) {
                let now = milliseconds();
                let mut due = self.next_due(now);
                if let Some(time) = self.news.votes_due() {
                    due = due.min(time);
                }
                // At least 1 ms, so that a time that stays due can't keep the thread busy.
                self.events.bell().listen(due.saturating_sub(now).max(1));
            }
            return Ok(());
        }
        let end = milliseconds().saturating_add(TURN);
        while let Some(event) = self.news.next_urgent() {
            self.take(event)?;
            if milliseconds() >= end {
                break;
            }
        }
        // They save the proofs of the columns that wait.
        self.use_blobs();
        let threads = self.node.settings.threads;
        let most = MOST_AT_ONCE.saturating_mul(threads).min(MOST_COLUMNS);
        let columns = self.news.next_columns(most.max(MOST_AT_ONCE));
        self.judge_columns(columns);
        // Some votes and one of the others have their turn, however much else there is. A block
        // or a payload that comes meanwhile is next.
        loop {
            let votes = self.news.next_votes(milliseconds());
            self.judge_votes(votes);
            let mut count = 0usize;
            while count < MOST_AT_ONCE
                && let Some(event) = self.news.next_other()
            {
                self.take(event)?;
                count = count.saturating_add(1);
                self.news.add(self.events.take(), milliseconds());
                if self.news.has_urgent() || milliseconds() >= end {
                    break;
                }
            }
            let now = milliseconds();
            if self.news.has_urgent() || self.news.has_only_urgent(now) || now >= end {
                break;
            }
        }
        Ok(())
    }

    fn take(&mut self, event: Event) -> Result<(), String> {
        let now = milliseconds();
        match event {
            Event::Record(text) => {
                if let Some(front) = &mut self.front {
                    front.change(|identity| identity.enr = text);
                }
            }
            Event::MetaData(metadata) => {
                if let Some(front) = &mut self.front {
                    front.change(|identity| identity.metadata = metadata);
                }
            }
            Event::Met(number, peer) => {
                if let Some(front) = &mut self.front {
                    front.meet(number, peer);
                }
            }
            Event::Status(peer, status, columns) => {
                self.backfill.update(peer, status, columns.clone());
                self.pool.update(peer, status, columns);
            }
            Event::Gone(peer) => {
                let all = std::mem::take(&mut self.unproved);
                for unproved in all {
                    if unproved.from != peer {
                        self.unproved.push(unproved);
                    }
                }
                self.pool.remove(peer, now);
                self.backfill.remove(peer, now);
                if let Some(front) = &mut self.front {
                    front.part(peer);
                }
            }
            Event::Message {
                id,
                topic,
                fork,
                from,
                data,
            } => {
                let result = self.judge(topic, fork, from, data);
                self.orders.put(Order::Verdict(id, verdict(&result)));
            }
            Event::Part {
                number,
                from: _,
                answer,
            } if Backfiller::owns(number) => {
                self.backfill
                    .take_part(&mut self.node, &self.setup, number, answer);
            }
            Event::Part {
                number,
                from,
                answer,
            } => self.take_part(number, from, answer),
            Event::End(number, is_good) if Backfiller::owns(number) => {
                self.backfill
                    .end(&self.node, &self.setup, number, is_good, now);
            }
            Event::End(number, is_good) => {
                self.prove_columns(number);
                let ended = Ended {
                    number,
                    is_good,
                    at: now,
                };
                // Until its last columns are checked, the pool would take them for missing.
                let ended = match &mut self.proving {
                    Some(proving) => proving.end(ended),
                    None => Some(ended),
                };
                if let Some(ended) = ended {
                    self.pool.end(ended.number, ended.is_good, ended.at);
                }
            }
            Event::Asked {
                peer,
                stream,
                request,
                most,
            } => {
                let pieces = Library {
                    node: &self.node,
                    columns: &self.columns.kept,
                    earliest: self.earliest,
                    most,
                }
                .answer(&request)?;
                let blinding = self.blinding.as_ref();
                Blinding::answer(blinding, &self.orders, peer, stream, pieces, most);
            }
            Event::SubnetPeers(counts) => self.subnet_peers = counts,
            Event::Columns(columns) => self.keep_columns(columns),
            Event::Failed(reason) => return Err(reason),
        }
        Ok(())
    }

    fn gate(&mut self) -> Gate<'_> {
        Gate::new(&mut self.node.store, &mut self.seen, milliseconds())
    }

    /// Decides whether a message of gossip goes on to other nodes, and uses it here.
    fn judge(&mut self, topic: Topic, fork: Fork, from: u64, data: Vec<u8>) -> Result<(), Refusal> {
        self.node.tick();
        let s = self.node.settings.spec.at(fork);
        match topic {
            Topic::Block => self.judge_block(fork, from, data),
            // They are judged together, by `judge_columns` and `judge_votes`.
            Topic::Column(_)
            | Topic::Vote(_)
            | Topic::Aggregate
            | Topic::SyncMessage(_)
            | Topic::Contribution
            | Topic::PayloadVote => Err(Refusal::Ignore("a message came alone")),
            Topic::Payload => self.judge_payload(&s, from, data),
            Topic::Bid => {
                let bid: SignedExecutionPayloadBid = read(&s, &data)?;
                // It can be for the next epoch, whose start is made on several threads here.
                self.prepare_epoch();
                self.gate().bid(&bid)?;
                self.teller.bid(&s, &bid);
                self.desk.keep_bid(&bid);
                Ok(())
            }
            Topic::Preferences => {
                let preferences: SignedProposerPreferences = read(&s, &data)?;
                self.gate().proposer_preferences(&preferences)?;
                self.teller.preferences(&s, &preferences);
                self.desk.keep_preferences(&preferences);
                Ok(())
            }
            Topic::AttesterSlashing => {
                let slashing: AttesterSlashing = read(&s, &data)?;
                self.gate().attester_slashing(&slashing)?;
                self.teller.attester_slashing(&s, &slashing);
                // What can't count here is still good for others.
                let _ = self.node.store.on_attester_slashing(&slashing);
                self.desk.pools.operations.add_attester_slashing(&slashing);
                Ok(())
            }
            Topic::ProposerSlashing => {
                let slashing: ProposerSlashing = read(&s, &data)?;
                self.gate().proposer_slashing(&slashing)?;
                self.teller.proposer_slashing(&s, &slashing);
                self.desk.pools.operations.add_proposer_slashing(&slashing);
                Ok(())
            }
            Topic::Exit => {
                let exit: SignedVoluntaryExit = read(&s, &data)?;
                self.gate().voluntary_exit(&exit)?;
                self.teller.exit(&s, &exit);
                self.desk.pools.operations.add_exit(&exit);
                Ok(())
            }
            Topic::CredentialsChange => {
                let change: SignedBlsToExecutionChange = read(&s, &data)?;
                self.gate().credentials_change(&change)?;
                self.teller.credentials_change(&s, &change);
                self.desk.pools.operations.add_credentials_change(&change);
                Ok(())
            }
            Topic::LightFinality => {
                let update: LightClientFinalityUpdate = read(&s, &data)?;
                let Some(light) = &mut self.node.light else {
                    return Err(Refusal::Ignore("light clients aren't served here"));
                };
                let local = light.finality().filter(|(own, _)| *own == fork);
                let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
                let mut sent = light.sent;
                let verdict =
                    gate.light_finality(&update, fork, local.map(|(_, own)| own), &mut sent);
                light.sent = sent;
                verdict
            }
            Topic::LightOptimistic => {
                let update: LightClientOptimisticUpdate = read(&s, &data)?;
                let Some(light) = &mut self.node.light else {
                    return Err(Refusal::Ignore("light clients aren't served here"));
                };
                let local = light.optimistic().filter(|(own, _)| *own == fork);
                let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
                let mut sent = light.sent;
                let local = local.map(|(_, own)| own);
                let verdict = gate.light_optimistic(&update, fork, local, &mut sent);
                light.sent = sent;
                verdict
            }
        }
    }

    /// Decides about columns that came by gossip, and proves those of one block together, which
    /// takes much less time than one after another.
    fn judge_columns(&mut self, events: Vec<Event>) {
        if events.is_empty() {
            return;
        }
        self.node.tick();
        let mut blocks = Vec::new();
        for event in events {
            if let Event::Message {
                id,
                topic: Topic::Column(subnet),
                fork,
                from,
                data,
            } = event
            {
                self.check_column(&mut blocks, id, subnet, fork, from, data);
            }
        }
        for block in blocks {
            self.finish_columns(block);
        }
    }

    /// Checks all of a column but its cells, and puts it to the others of its block. If that
    /// is of no use, the verdict is clear.
    fn check_column(
        &mut self,
        blocks: &mut Vec<Gossiped>,
        id: MessageId,
        subnet: u64,
        fork: Fork,
        from: u64,
        data: Vec<u8>,
    ) {
        let s = self.node.settings.spec.at(fork);
        let sidecar: DataColumnSidecar = match read(&s, &data) {
            Ok(sidecar) => sidecar,
            Err(refusal) => {
                self.orders.put(Order::Verdict(id, verdict(&Err(refusal))));
                return;
            }
        };
        let (slot, root) = self.block_of(&sidecar);
        let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
        let (refusal, commitments) = match gate.column_before_proof(&sidecar, subnet) {
            Ok(_) if self.has_made(&root, sidecar.index, &data) => {
                let result = self.gate().column_after_proof(&sidecar, true);
                self.orders.put(Order::Verdict(id, verdict(&result)));
                return;
            }
            Ok(commitments) => (None, commitments),
            Err(refusal) => {
                let commitments = self.commitments_of(&sidecar, &root);
                let is_wrong = matches!(refusal, Refusal::Reject(_));
                let is_strange = !is_wrong && commitments.is_none();
                // Its block can wait here for its parent, and use it already.
                let fitting = commitments.filter(|commitments| {
                    !is_wrong
                        && self.pool.needs_column(&root, sidecar.index)
                        && is_column_right(&s, &sidecar, commitments)
                });
                let Some(commitments) = fitting else {
                    if is_strange {
                        self.keep_strange(slot, from, sidecar);
                    }
                    self.orders.put(Order::Verdict(id, verdict(&Err(refusal))));
                    return;
                };
                (Some(refusal), commitments)
            }
        };
        let message = GossipedColumn {
            id,
            refusal,
            is_for_payload: s.has(Fork::Gloas),
            data,
        };
        for block in blocks.iter_mut() {
            if block.root == root && block.commitments == commitments {
                block.messages.push(message);
                block.sidecars.push(sidecar);
                return;
            }
        }
        blocks.push(Gossiped {
            root,
            commitments,
            messages: vec![message],
            sidecars: vec![sidecar],
        });
    }

    /// Proves the columns of one block, uses those that are right, and gives the verdicts.
    fn finish_columns(&mut self, block: Gossiped) {
        let Gossiped {
            root,
            commitments,
            messages,
            sidecars,
        } = block;
        let threads = self.node.settings.threads;
        let proved = which_are_proved(&self.setup, &sidecars, &commitments, threads);
        for ((message, sidecar), is_proved) in messages.into_iter().zip(&sidecars).zip(proved) {
            let result = match message.refusal {
                Some(refusal) => Err(refusal),
                None => self.gate().column_after_proof(sidecar, is_proved),
            };
            let is_of_use = if !is_proved {
                false
            } else if message.refusal.is_some() {
                self.pool.needs_column(&root, sidecar.index)
            } else if result.is_err() {
                false
            } else if message.is_for_payload {
                self.expect(&root);
                self.pool.needs_column(&root, sidecar.index)
            } else {
                self.node.store.find(&root).is_none()
            };
            if is_of_use {
                let (slot, _) = self.block_of(sidecar);
                self.take_column(slot, &root, sidecar.index, message.data);
            }
            self.orders
                .put(Order::Verdict(message.id, verdict(&result)));
        }
        self.announce(&root);
    }

    /// The slot and the root of a column's block.
    fn block_of(&self, sidecar: &DataColumnSidecar) -> (u64, Root) {
        if sidecar.beacon_block_root != NO_ROOT {
            return (sidecar.slot, sidecar.beacon_block_root);
        }
        let header = &sidecar.signed_block_header.message;
        (header.slot, header.root(&self.node.spec_at(header.slot)))
    }

    /// What a column's cells are checked against. `None` if its block isn't here, which has
    /// that from Gloas on.
    fn commitments_of(&self, sidecar: &DataColumnSidecar, root: &Root) -> Option<Vec<Pubkey>> {
        if sidecar.beacon_block_root == NO_ROOT {
            return Some(sidecar.kzg_commitments.to_vec());
        }
        let (_, commitments) = self.promise_of(root)?;
        Some(commitments)
    }

    /// The slot of a block from Gloas on, and the blobs that its payload has to come with.
    fn promise_of(&self, root: &Root) -> Option<(u64, Vec<Pubkey>)> {
        let store = &self.node.store;
        if let Some(entry) = store.find(root).and_then(|place| store.entries.get(place)) {
            return entry
                .has_late_payload()
                .then(|| (entry.slot, entry.bid.blob_kzg_commitments.to_vec()));
        }
        let block = self.pool.block(root)?;
        let bid = &block.body.signed_execution_payload_bid.message;
        self.node
            .spec_at(block.slot)
            .has(Fork::Gloas)
            .then(|| (block.slot, bid.blob_kzg_commitments.to_vec()))
    }

    fn is_about_now(&self, slot: u64) -> bool {
        let now = self.node.store.current_slot();
        slot <= now.saturating_add(1) && now <= slot.saturating_add(1)
    }

    /// Keeps a column until its block is here. Anybody can make one up, so few are kept, and
    /// none that couldn't be whole.
    fn keep_strange(&mut self, slot: u64, from: u64, sidecar: DataColumnSidecar) {
        if !self.is_about_now(slot) || !may_be_whole(self.node.settings.spec, slot, &sidecar) {
            return;
        }
        let size_of = |sidecar: &DataColumnSidecar| sidecar.column.len().saturating_mul(CELL_BYTES);
        let mut of_one = 0usize;
        let mut all = Vec::with_capacity(self.strange.len());
        for (place, (other, sidecar)) in self.strange.iter().enumerate() {
            if *other == from {
                of_one = of_one.saturating_add(1);
            }
            all.push(Kept {
                place,
                owner: *other,
                bytes: size_of(sidecar),
                order: place as u64,
            });
        }
        if of_one >= MOST_STRANGE_OF_ONE {
            return;
        }
        if let Some(gone) = STRANGE.make(&all, from, size_of(&sidecar)) {
            self.strange = without(std::mem::take(&mut self.strange), &gone);
            self.strange.push((from, sidecar));
        }
    }

    /// Lets the payload of a block be waited for, unless it's in the chain already.
    fn expect(&mut self, root: &Root) {
        let store = &self.node.store;
        let is_done = store
            .find(root)
            .is_some_and(|place| store.payload_verdict(place).is_some());
        if is_done || self.pool.expects_payload(root) {
            return;
        }
        let Some((slot, commitments)) = self.promise_of(root) else {
            return;
        };
        let needs = if commitments.is_empty() || self.is_old(slot) {
            Vec::new()
        } else {
            self.columns.checked.clone()
        };
        self.pool.expect_payload(*root, slot, needs);
        let s = self.node.spec_at(slot);
        let all = std::mem::take(&mut self.strange);
        let mut sidecars = Vec::new();
        for (from, sidecar) in all {
            if sidecar.beacon_block_root != *root {
                self.strange.push((from, sidecar));
            } else if sidecar.slot == slot
                && self.pool.needs_column(root, sidecar.index)
                && is_column_right(&s, &sidecar, &commitments)
            {
                sidecars.push(sidecar);
            }
        }
        let threads = self.node.settings.threads;
        let proved = which_are_proved(&self.setup, &sidecars, &commitments, threads);
        for (sidecar, is_proved) in sidecars.iter().zip(proved) {
            if is_proved && self.pool.needs_column(root, sidecar.index) {
                self.take_column(slot, root, sidecar.index, encode(&s, sidecar));
            }
        }
        self.announce(root);
    }

    /// Says that a payload and all its columns are here once they are, before the execution
    /// client has looked at it, and saves them. Validators vote on just that (`validator.md`),
    /// and only on payloads that passed the checks of the gossip. The event goes out at once.
    fn announce(&mut self, root: &Root) {
        let Some(whole) = self.pool.save_payload(root) else {
            return;
        };
        let place = Place {
            slot: whole.slot,
            root: *root,
        };
        let mut columns = whole.columns;
        self.columns
            .drop_unkept(&self.node.spec_at(place.slot), &mut columns);
        let records = match payload_records(&place, whole.ssz, columns) {
            Ok(records) => records,
            Err(reason) => {
                self.trouble = Some(reason);
                return;
            }
        };
        match &mut self.saving {
            Some(saving) => {
                let records = Arc::new(records);
                self.node.database.expect(&records);
                saving.give(SaveJob {
                    records,
                    start: None,
                    removals: Vec::new(),
                    after: After::Payload(place),
                });
                // While the node catches up, each block builds on the payload before it, and
                // would wait for the disk.
                if !self.follows {
                    self.pool.payload_saved(root);
                }
            }
            None => match self.node.database.save(&records) {
                Ok(()) => self.pool.payload_saved(root),
                Err(trouble) => {
                    self.trouble = Some(trouble);
                    return;
                }
            },
        }
        self.desk.see_blobs(place.slot, root);
        self.teller.payload_available(place.slot, root);
    }

    /// Removes the envelope of a payload that is invalid, once it is saved, if it is.
    fn remove_payload(&mut self, root: &Root) {
        let store = &self.node.store;
        let Some(entry) = store.find(root).and_then(|place| store.entries.get(place)) else {
            return;
        };
        let name = Name::of_block(Kind::Envelope, entry.slot, *root);
        match &mut self.saving {
            Some(saving) => saving.give(SaveJob {
                records: Arc::new(Vec::new()),
                start: None,
                removals: vec![name],
                after: After::Removal,
            }),
            None => {
                if let Err(trouble) = self.node.database.remove_envelope(root) {
                    self.trouble = Some(trouble);
                }
            }
        }
    }

    /// Takes the states that the other thread made again, and says which ones are needed next.
    fn take_revived(&mut self) {
        self.note_lacking(Need::Vote);
        self.node.want_own_states();
        self.note_lacking(Need::Own);
        if let Some(reviving) = &mut self.reviving
            && reviving.run(&mut self.node.store)
        {
            self.pool.retry_now();
        }
    }

    /// Notes the states that something lacked.
    fn note_lacking(&mut self, need: Need) {
        if let Some(reviving) = &mut self.reviving {
            reviving.note(&mut self.node.store, need);
        }
    }

    /// Tells the database of what the other thread saved, in the order in which it was
    /// given. Stops if something couldn't be saved.
    fn take_saved(&mut self) -> Result<(), String> {
        let Some(saving) = &mut self.saving else {
            return Ok(());
        };
        for saved in saving.take() {
            let database = &mut self.node.database;
            database.learn_records(&saved.records);
            if let Some(trouble) = saved.trouble {
                return Err(trouble);
            }
            database.forget(&saved.removals);
            match saved.after {
                After::Payload(place) => self.pool.payload_saved(&place.root),
                After::Start(place) => self.node.start_saved(place),
                After::Block | After::Pointers | After::Removal => {}
            }
        }
        Ok(())
    }

    /// Gives the other thread a final state to start from, if there is a new one.
    fn give_start(&mut self) {
        if let Some(saving) = &mut self.saving
            && let Some(start) = self.node.next_start.take()
        {
            saving.give(SaveJob {
                records: Arc::new(Vec::new()),
                removals: Vec::new(),
                after: After::Start(start.place),
                start: Some(Box::new(start)),
            });
        }
    }

    /// Gives the other thread the newest pointers to the head, once the database knows all
    /// that they name, and those before are written.
    fn give_pointers(&mut self) {
        let Some(saving) = &mut self.saving else {
            return;
        };
        let Some(pointers) = self.node.pointers else {
            return;
        };
        if saving.is_pointing {
            return;
        }
        match self.node.database.index().point(pointers) {
            Ok(record) => {
                self.node.pointers = None;
                saving.give(SaveJob {
                    records: Arc::new(vec![record]),
                    start: None,
                    removals: Vec::new(),
                    after: After::Pointers,
                });
            }
            // The node only names a state that the database knows, so it won't come.
            Err(Missing::State) => {
                self.node.pointers = None;
                log("The new head isn't noted on the disk, since the state to start from is gone");
            }
            // The block of the head may still be on its way to the disk.
            Err(_) => {}
        }
    }

    /// Notes that a payload has passed the checks of the gossip, and tells the clients of the API
    /// the first time.
    fn see_payload(&mut self, slot: u64, root: &Root) {
        if !self.desk.see_payload(slot, root, milliseconds()) {
            return;
        }
        let store = &self.node.store;
        let Some(entry) = store.find(root).and_then(|place| store.entries.get(place)) else {
            return;
        };
        self.teller
            .payload_gossip(slot, entry.bid.builder_index, &entry.bid.block_hash, root);
    }

    /// Checks the payloads that came by request, or before their blocks, once their blocks
    /// are here, as the gossip checks those that come by gossip.
    fn check_asked(&mut self) {
        let store = &self.node.store;
        let is_known = |root: &Root| store.find(root).is_some();
        let roots = self.pool.unchecked_roots(&is_known);
        if roots.is_empty() {
            return;
        }
        // Those of blocks whose states have left the memory wait until these are back.
        self.note_lacking(Need::Vote);
        let mut awake = Vec::with_capacity(roots.len());
        for root in roots {
            match self.node.has_state(&root) {
                Ok(true) => awake.push(root),
                Ok(false) => {}
                Err(reason) => log(&format!("A state can't be made again: {reason}")),
            }
        }
        self.note_lacking(Need::Block);
        let is_awake = |root: &Root| awake.contains(root);
        for (root, slot, ssz) in self.pool.unchecked_payloads(&is_awake) {
            match self.node.check_payload(&root, &ssz) {
                Ok(()) => {
                    self.pool.check_payload(&root);
                    // Clients don't hear of old ones that this node asked for.
                    if self.is_about_now(slot) {
                        self.see_payload(slot, &root);
                    } else {
                        self.desk.see_payload(slot, &root, milliseconds());
                    }
                    self.announce(&root);
                }
                Err(reason) => {
                    let line = format!(
                        "{slot} {} came with a wrong payload: {reason}",
                        to_hex(&root)
                    );
                    self.journal.say(About::Blocks, &line);
                    self.pool.refuse_unchecked(&root, milliseconds());
                }
            }
        }
    }

    /// Takes what the execution client said of payloads, and hands it the oldest ones that
    /// passed their checks, without waiting for their columns. Without another thread for
    /// that, this one asks.
    fn execute(&mut self) {
        self.take_executed();
        self.start_executions();
    }

    /// Hands the execution client payloads at once, if another thread does that, rather than
    /// after the other news of this turn: for one that passed its checks, or whose block was
    /// added.
    fn execute_now(&mut self) {
        if self.executing.is_some() {
            self.start_executions();
        }
    }

    /// Takes what the execution client said of payloads.
    fn take_executed(&mut self) {
        let mut invalid = Vec::new();
        if let Some(executing) = &mut self.executing {
            for done in executing.done.take() {
                let Some(requests) = executing.end(&done.root) else {
                    continue;
                };
                let verdict = self.node.payloads.judge(done.answer);
                let is_valid = take_verdict(
                    &mut self.journal,
                    &mut self.node,
                    &mut self.pool,
                    &mut self.judged,
                    done.root,
                    requests,
                    verdict,
                );
                if !is_valid {
                    invalid.push(done.root);
                }
            }
        }
        for root in invalid {
            self.remove_payload(&root);
        }
        let pool = &self.pool;
        self.judged
            .retain(|judged| pool.expects_payload(&judged.root));
    }

    /// Hands the execution client the oldest payloads that passed their checks, as many as
    /// may be with it at once.
    fn start_executions(&mut self) {
        let most = match &self.executing {
            Some(executing) => MOST_RUNNING.saturating_sub(executing.running.len()),
            None => BATCH,
        };
        for _ in 0..most {
            if self.node.is_engine_away() {
                return;
            }
            let store = &self.node.store;
            let is_known = |root: &Root| store.find(root).is_some();
            let Some((root, ssz)) = self.pool.next_to_execute(&is_known, milliseconds()) else {
                return;
            };
            if self.node.has_state(&root) != Ok(true) {
                self.pool.start_execution(&root);
                let later = milliseconds().saturating_add(RETRY_TIME);
                self.pool.end_execution(&root, false, later);
                continue;
            }
            let (s, request) = match self.node.payload_request(&root, &ssz) {
                Ok(asked) => asked,
                Err(reason) => {
                    let line = format!("{} has a wrong payload: {reason}", to_hex(&root));
                    self.journal.say(About::Blocks, &line);
                    self.pool.refuse_unchecked(&root, milliseconds());
                    continue;
                }
            };
            self.pool.start_execution(&root);
            match &mut self.executing {
                Some(executing) => executing.start(root, s, request),
                None => {
                    let requests = request.execution_requests.clone();
                    let verdict = self.node.payloads.new_payload(&s, &request);
                    let is_valid = take_verdict(
                        &mut self.journal,
                        &mut self.node,
                        &mut self.pool,
                        &mut self.judged,
                        root,
                        requests,
                        verdict,
                    );
                    if !is_valid {
                        self.remove_payload(&root);
                    }
                }
            }
        }
    }

    /// A payload in its envelope. It can come before its block.
    fn judge_payload(&mut self, s: &Spec, from: u64, data: Vec<u8>) -> Result<(), Refusal> {
        let signed: SignedExecutionPayloadEnvelope = read(s, &data)?;
        let (root, slot) = (
            signed.message.beacon_block_root,
            signed.message.payload.slot_number,
        );
        let result = self.gate().envelope(&signed);
        let is_checked = result.is_ok();
        if is_checked {
            self.expect(&root);
            self.see_payload(slot, &root);
        }
        let is_early = matches!(result, Err(Refusal::Ignore(_)))
            && self.node.store.find(&root).is_none()
            && self.is_about_now(slot);
        if is_early || is_checked && self.pool.expects_payload(&root) {
            let now = milliseconds();
            self.pool
                .take_payload(&root, slot, from, data, is_checked, now);
            self.announce(&root);
            self.execute_now();
        }
        result
    }

    /// Decides about votes that came by gossip. Their signatures are checked together.
    fn judge_votes(&mut self, events: Vec<Event>) {
        if events.is_empty() {
            return;
        }
        self.node.tick();
        let mut votes = Vec::new();
        let mut unsettled = Vec::new();
        for event in events {
            let Event::Message {
                id,
                topic,
                fork,
                data,
                ..
            } = event
            else {
                continue;
            };
            let s = self.node.settings.spec.at(fork);
            let checked = Vote::read(&s, topic, &data)
                .and_then(|vote| Ok((vote.check(&mut self.gate())?, vote)));
            match checked {
                Ok((message, vote)) => {
                    unsettled.push(message);
                    votes.push((id, s, vote));
                }
                Err(refusal) => self.orders.put(Order::Verdict(id, verdict(&Err(refusal)))),
            }
        }
        let signed = which_are_signed(&unsettled, &mut self.hashes);
        for (((id, s, vote), message), is_signed) in votes.into_iter().zip(unsettled).zip(signed) {
            let known = message.decoded();
            let result = self.gate().settle(message, is_signed);
            if result.is_ok() {
                self.use_vote(&s, vote, known);
            }
            self.orders.put(Order::Verdict(id, verdict(&result)));
        }
    }

    /// Uses a vote that was checked. `known` is its signature, decoded.
    fn use_vote(&mut self, s: &Spec, vote: Vote, known: Option<Signature>) {
        if let Vote::Payload(message) = &vote {
            // It was checked, so it counts.
            let _ = self.node.store.on_checked_payload_vote(message);
        }
        let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
        match vote {
            Vote::Early(vote, _) => {
                self.teller.attestation(s, &vote);
                self.desk.keep_aggregate(&mut gate, &vote, known);
            }
            Vote::One(vote, _) => {
                self.teller.single_attestation(s, &vote);
                self.desk.keep_vote(&mut gate, &vote, known);
                self.votes.add_single(&vote, &mut self.node.store);
            }
            Vote::Aggregate(signed) => {
                let aggregate = signed.message.aggregate;
                self.teller.attestation(s, &aggregate);
                self.desk.keep_aggregate(&mut gate, &aggregate, known);
                self.votes.add(aggregate, &mut self.node.store);
            }
            Vote::Sync(message, subnet) => self.desk.keep_sync(&mut gate, &message, subnet, known),
            Vote::Contribution(signed) => {
                self.teller.contribution(s, &signed);
                self.desk
                    .keep_contribution(s, &signed.message.contribution, known);
            }
            Vote::Payload(message) => {
                self.teller.payload_vote(s, &message);
                self.desk.keep_payload_vote(&mut gate, &message, known);
            }
        }
    }

    fn judge_block(&mut self, fork: Fork, from: u64, ssz: Vec<u8>) -> Result<(), Refusal> {
        let Ok((s, signed)) = parse_block(self.node.settings.spec, &ssz, "") else {
            return Err(UNREADABLE);
        };
        if s.fork != fork {
            return Err(Refusal::Reject("a block is of another fork than its topic"));
        }
        self.note_lacking(Need::Vote);
        let mut root = None;
        let result = self.gate().block_with_root(&signed, &mut root);
        let is_of_use = match result {
            Ok(()) => {
                let block = &signed.message;
                self.teller.block_gossip(block.slot, || block.root(&s));
                true
            }
            Err(Refusal::Reject(_) | Refusal::Known(_)) => false,
            // Its parent, that one's state, or the payload that it builds on may still come. The
            // signature shows that a validator made it.
            Err(Refusal::Ignore(reason)) => {
                let store = &self.node.store;
                let slot = signed.message.slot;
                (store.find(&signed.message.parent_root).is_none()
                    || self.node.payload_before(&signed.message).is_some()
                    || reason == RESTING.0)
                    && slot > self.final_slot()
                    && slot <= store.current_slot().saturating_add(1)
                    && self.gate().is_signed(&signed)
            }
        };
        self.note_lacking(need_of(is_of_use));
        if is_of_use {
            let root = root.unwrap_or_else(|| signed.message.root(&s));
            self.hold(None, from, &s, root, signed, ssz);
        }
        result
    }

    /// Lets a block wait until all that it needs is here.
    fn hold(
        &mut self,
        number: Option<u64>,
        from: u64,
        s: &Spec,
        root: Root,
        signed: SignedBeaconBlock,
        ssz: Vec<u8>,
    ) {
        let place = Place {
            slot: signed.message.slot,
            root,
        };
        if self.node.store.find(&place.root).is_some() {
            return;
        }
        let needs = self.needs(s, &signed);
        let is_blobs = !needs.is_empty() && !s.has(Fork::Fulu);
        let wish = self.wish(s, place, &signed);
        let block = Block { place, signed, ssz };
        self.pool
            .take_block(number, from, block, needs, milliseconds());
        if is_blobs {
            self.pool.needs_blobs(&place.root);
        }
        self.expect(&place.root);
        if number.is_some() {
            // Whatever comes by gossip for this block may have passed already.
            let store = &self.node.store;
            let due = store
                .genesis_time_ms
                .saturating_add(place.slot.saturating_mul(s.slot_duration_ms))
                .saturating_add(store.moment_ms(s.attestation_due_bps_gloas))
                .saturating_add(LATE);
            self.pool.ask_for_payload_from(&place.root, due);
        }
        self.make_wish(wish);
    }

    /// What to ask the execution client for if a block is new and has blobs.
    fn wish(&self, s: &Spec, place: Place, signed: &SignedBeaconBlock) -> Option<Wish> {
        if self.fetching.is_none() || !s.has(Fork::Fulu) || !self.is_about_now(place.slot) {
            return None;
        }
        let body = &signed.message.body;
        let (commitments, signed) = if s.has(Fork::Gloas) {
            let bid = &body.signed_execution_payload_bid.message;
            (bid.blob_kzg_commitments.to_vec(), None)
        } else {
            (body.blob_kzg_commitments.to_vec(), Some(signed.clone()))
        };
        (!commitments.is_empty()).then(|| Wish {
            s: s.clone(),
            place,
            signed,
            commitments,
            columns: Vec::new(),
        })
    }

    /// Has the execution client asked for the columns of a block that aren't here yet.
    fn make_wish(&mut self, wish: Option<Wish>) {
        let (Some(mut wish), Some(fetching)) = (wish, &self.fetching) else {
            return;
        };
        for column in &self.columns.checked {
            if self.pool.needs_column(&wish.place.root, *column) {
                wish.columns.push(*column);
            }
        }
        if !wish.columns.is_empty() {
            fetching.wishes.put(wish);
        }
    }

    /// Uses the columns that were made of the execution client's blobs, and lets them wait for
    /// `send_made`.
    fn use_blobs(&mut self) {
        let Some(fetching) = &mut self.fetching else {
            return;
        };
        let finds = fetching.finds.take();
        for find in finds {
            if let Some(fetching) = &mut self.fetching {
                fetching.asked = fetching.asked.saturating_add(1);
                fetching.found = fetching.found.saturating_add(u64::from(find.is_some()));
            }
            let Some(Find { place, sidecars }) = find else {
                continue;
            };
            let s = self.node.spec_at(place.slot);
            let mut made = Vec::with_capacity(sidecars.len());
            for sidecar in sidecars {
                let ssz = encode(&s, &sidecar);
                if self.pool.needs_column(&place.root, sidecar.index) {
                    self.take_column(place.slot, &place.root, sidecar.index, ssz.clone());
                }
                made.push(Made {
                    root: place.root,
                    sidecar,
                    ssz,
                });
            }
            self.announce(&place.root);
            // Other nodes that have made the same ones hopefully begin with others.
            let now = milliseconds();
            let start = (now as usize).checked_rem(made.len()).unwrap_or(0);
            made.rotate_left(start);
            self.made = made;
            self.next_made = now.saturating_add(FIRST_MADE);
        }
    }

    /// Sends the columns that were made here and that haven't come from others meanwhile, a few
    /// at a time. From then on they count as seen. The specs want both.
    fn send_made(&mut self) {
        let now = milliseconds();
        if self.made.is_empty() || now < self.next_made {
            return;
        }
        self.next_made = now.saturating_add(NEXT_MADE);
        let mut count = 0usize;
        while count < MADE_AT_ONCE
            && let Some(Made { sidecar, ssz, .. }) = self.made.pop()
        {
            let (slot, _) = self.block_of(&sidecar);
            let subnets = self.node.spec_at(slot).data_column_sidecar_subnet_count;
            let subnet = sidecar.index.checked_rem(subnets).unwrap_or(0);
            let mut gate = self.gate();
            if gate.column_before_proof(&sidecar, subnet).is_ok()
                && gate.column_after_proof(&sidecar, true).is_ok()
            {
                self.orders.put(Order::Publish {
                    topic: Topic::Column(subnet),
                    epoch: self.node.store.epoch_of(slot),
                    data: ssz,
                });
                count = count.saturating_add(1);
            }
        }
    }

    /// Whether this node has made the same column itself, which it then needn't send.
    fn has_made(&mut self, root: &Root, index: u64, data: &[u8]) -> bool {
        let same = |made: &Made| {
            made.root == *root && made.sidecar.index == index && made.ssz.as_slice() == data
        };
        match self.made.iter().position(same) {
            Some(place) if place < self.made.len() => {
                self.made.swap_remove(place);
                true
            }
            _ => false,
        }
    }

    /// Whether other nodes needn't have a slot's columns any more.
    fn is_old(&self, slot: u64) -> bool {
        let s = self.node.settings.spec;
        let kept = s
            .min_epochs_for_data_column_sidecars_requests
            .saturating_mul(s.slots_per_epoch);
        self.node.store.current_slot() > slot.saturating_add(kept)
    }

    /// The columns without which a block can't be added, or before Fulu the indices of its
    /// blobs. From Gloas on, it is the payload that needs the columns.
    fn needs(&self, s: &Spec, signed: &SignedBeaconBlock) -> Vec<u64> {
        let message = &signed.message;
        if !s.has(Fork::Deneb) || message.body.blob_kzg_commitments.is_empty() {
            return Vec::new();
        }
        // Blobs are kept as long as columns are.
        if self.is_old(message.slot) {
            return Vec::new();
        }
        if !s.has(Fork::Fulu) {
            let count = message.body.blob_kzg_commitments.len() as u64;
            let mut blobs = Vec::new();
            for index in 0..count {
                blobs.push(index);
            }
            return blobs;
        }
        self.columns.checked.clone()
    }

    /// Takes a block, a payload or a column that this node has asked for.
    fn take_part(&mut self, number: u64, from: u64, answer: Answer) {
        match answer {
            Answer::Block(signed) => {
                let s = self.node.spec_at(signed.message.slot);
                let ssz = encode(&s, &signed);
                let root = signed.message.root(&s);
                self.hold(Some(number), from, &s, root, signed, ssz);
            }
            Answer::Column(sidecar) => {
                let (slot, root) = self.block_of(&sidecar);
                let s = self.node.spec_at(slot);
                if !self.pool.needs_column(&root, sidecar.index) {
                    return;
                }
                let Some(commitments) = self.commitments_of(&sidecar, &root) else {
                    return;
                };
                if is_column_right(&s, &sidecar, &commitments) {
                    self.collect_column(number, from, root, commitments, sidecar);
                } else {
                    self.orders.put(Order::Blame(from, Fault::Wrong));
                }
            }
            Answer::Blob(sidecar) => {
                let header = &sidecar.signed_block_header.message;
                let s = self.node.spec_at(header.slot);
                let root = header.root(&s);
                if !self.pool.needs_column(&root, sidecar.index) {
                    return;
                }
                let is_right = self.pool.block(&root).is_some_and(|block| {
                    let commitments = &block.body.blob_kzg_commitments;
                    commitments.get(sidecar.index as usize) == Some(&sidecar.kzg_commitment)
                }) && is_blob_included(&s, &sidecar)
                    && is_blob_proved(&self.setup, &sidecar);
                if is_right {
                    let ssz = encode(&s, &sidecar);
                    self.pool.take_column(&root, sidecar.index, ssz);
                } else {
                    self.orders.put(Order::Blame(from, Fault::Wrong));
                }
            }
            Answer::Payload(signed) => {
                let slot = signed.message.payload.slot_number;
                let root = signed.message.beacon_block_root;
                let ssz = encode(&self.node.spec_at(slot), &signed);
                self.pool
                    .take_asked_payload(number, &root, slot, ssz, milliseconds());
            }
            _ => {}
        }
    }

    /// Keeps a column until all of its block are here that come in the same answer.
    fn collect_column(
        &mut self,
        number: u64,
        from: u64,
        root: Root,
        commitments: Vec<Pubkey>,
        sidecar: DataColumnSidecar,
    ) {
        let mut is_next_block = false;
        for unproved in self.unproved.iter_mut() {
            if unproved.number == number {
                // A job has one block here, since the head may wait for its columns.
                for block in unproved.blocks.iter_mut() {
                    if block.root == root {
                        for other in &block.sidecars {
                            if other.index == sidecar.index {
                                return;
                            }
                        }
                        block.sidecars.push(sidecar);
                        return;
                    }
                }
                is_next_block = true;
            }
        }
        if is_next_block {
            self.prove_columns(number);
        }
        let (slot, _) = self.block_of(&sidecar);
        self.unproved.push(Job {
            number,
            from,
            blocks: vec![BlockColumns {
                root,
                s: self.node.spec_at(slot),
                commitments,
                sidecars: vec![sidecar],
            }],
            payloads: Vec::new(),
        });
    }

    /// Has the columns of an answer checked that have come so far, on another thread if there is
    /// one for that.
    fn prove_columns(&mut self, number: u64) {
        let all = std::mem::take(&mut self.unproved);
        for job in all {
            if job.number != number {
                self.unproved.push(job);
            } else if let Some(proving) = &mut self.proving {
                proving.start(job);
            } else {
                let proved = job.run(&self.setup, self.node.settings.threads);
                self.use_proved(proved);
            }
        }
    }

    /// Takes the columns that the other thread has checked, and then ends the answers that they
    /// came in.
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
            self.pool.end(ended.number, ended.is_good, ended.at);
        }
    }

    /// Hands the right columns of an answer to the block that waits for them.
    fn use_proved(&mut self, proved: Proved) {
        if !proved.are_all_right {
            self.orders.put(Order::Blame(proved.from, Fault::Wrong));
        }
        for block in proved.blocks {
            self.fill(&block.root, block.columns);
        }
    }

    fn final_slot(&self) -> u64 {
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        self.node.store.finalized.epoch.saturating_mul(per_epoch)
    }

    /// Does what is due in each slot.
    fn start_slot(&mut self) -> Result<(), String> {
        let slot = self.node.store.current_slot();
        if slot == self.slot {
            return Ok(());
        }
        self.slot = slot;
        self.journal.renew(milliseconds());
        let strange = std::mem::take(&mut self.strange);
        for (from, sidecar) in strange {
            if self.is_about_now(sidecar.slot) {
                self.strange.push((from, sidecar));
            }
        }
        self.desk.on_slot(&self.node.spec_at(slot), slot);
        self.votes.count(&mut self.node.store, slot);
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        let is_new_epoch = slot.checked_rem(per_epoch) == Some(0);
        if is_new_epoch {
            let epoch = self.node.store.current_epoch().saturating_sub(1);
            let start = epoch.saturating_mul(per_epoch);
            self.seen
                .prune(start.min(self.final_slot()), slot, per_epoch);
            self.desk.on_finalized(&mut self.node);
            let lack = match self.pool.oldest() {
                Some((oldest, count)) => format!(", that of slot {oldest} for {count} columns"),
                None => String::new(),
            };
            log(&format!(
                "Slot {slot}: connected with {} nodes of this chain, {} blocks wait{lack}, \
                 {} payloads aren't here",
                self.pool.helper_count(),
                self.pool.len(),
                self.pool.payload_count()
            ));
        }
        if self.follows {
            // The votes can change the head, and the execution client hears of it again.
            self.node.settle()?;
        }
        self.confirm(slot);
        Ok(())
    }

    /// Runs the fast confirmation rule if a client wants to hear of it, once the votes of the last
    /// slot are counted. It looks back at the slot before, so after a gap it starts again from what
    /// is final.
    fn confirm(&mut self, slot: u64) {
        let last = self.confirming.take();
        if !self.follows || !self.teller.is_wanted(beacon_api::Topic::FastConfirmation) {
            return;
        }
        let mut rule = match last {
            Some((before, rule)) if before.checked_add(1) == Some(slot) => rule,
            _ => FastConfirmation::new(&self.node.store),
        };
        let outcome = rule.on_slot(&mut self.node.store);
        self.note_lacking(Need::Vote);
        if let Err(invalid) = outcome {
            log(&format!("No block is confirmed: {}", invalid.0));
            return;
        }
        let store = &self.node.store;
        if let Some(entry) = store
            .find(&rule.confirmed_root)
            .and_then(|place| store.entries.get(place))
        {
            self.teller
                .fast_confirmation(entry.slot, &rule.confirmed_root, slot);
        }
        self.confirming = Some((slot, rule));
    }

    /// Adds the blocks and the payloads that have all they need.
    fn add_ready(&mut self) -> Result<(), String> {
        let mut count = 0usize;
        let end = milliseconds().saturating_add(BATCH_TIME);
        while count < BATCH && milliseconds() < end {
            let store = &self.node.store;
            let is_known = |root: &Root| store.find(root).is_some();
            // A payload was judged already.
            if let Some(ready) = self.pool.take_ready_payload(&is_known, milliseconds()) {
                self.add_payload(ready)?;
                count = count.saturating_add(1);
                continue;
            }
            if self.node.is_engine_away() {
                break;
            }
            // Blocks that aren't saved yet stay in memory, so there mustn't be too many.
            if let Some(saving) = &self.saving
                && saving.is_behind()
            {
                break;
            }
            let is_next = |block: &BeaconBlock| {
                is_known(&block.parent_root) && self.node.payload_before(block).is_none()
            };
            let Some(ready) = self.pool.take_ready(&is_next, milliseconds()) else {
                break;
            };
            // One that goes back is tried again later, and the others go on.
            self.add(ready)?;
            count = count.saturating_add(1);
        }
        if count > 0 {
            self.node.settle()?;
            self.tell_status();
        }
        Ok(())
    }

    /// Adds a block, or refuses it. If the execution client has no answer, the block goes
    /// back.
    fn add(&mut self, ready: Ready) -> Result<(), String> {
        self.note_lacking(Need::Vote);
        let added = self.node.try_to_add(&ready.block.signed);
        self.note_lacking(need_of(added == Ok(false)));
        if added == Ok(false) {
            let later = milliseconds().saturating_add(RETRY_TIME);
            self.pool.put_back(ready, later);
            return Ok(());
        }
        let Ready {
            block,
            from,
            columns,
            ..
        } = ready;
        let Place { slot, root } = block.place;
        let Err(reason) = added else {
            self.save_block(block, columns)?;
            // Its payload may have come before it.
            self.execute_now();
            return Ok(());
        };
        let flaw = if !self.node.payloads.complaint.is_empty() {
            Flaw::Payload
        } else if self.gate().is_signed(&block.signed) {
            Flaw::Block
        } else {
            Flaw::Signature
        };
        let line = format!("{slot} {} isn't valid: {reason}", to_hex(&root));
        self.journal.say(About::Blocks, &line);
        if flaw != Flaw::Signature {
            self.seen.on_failed_block(root, slot, flaw == Flaw::Payload);
        }
        self.pool.refuse(root, from, flaw);
        Ok(())
    }

    /// Says that a block that was added is here, with its columns, and saves it with those
    /// that the node keeps.
    fn save_block(&mut self, block: Block, mut columns: Vec<(u64, Vec<u8>)>) -> Result<(), String> {
        let place = block.place;
        self.columns
            .drop_unkept(&self.node.spec_at(place.slot), &mut columns);
        match &mut self.saving {
            Some(saving) => {
                let records = Arc::new(self.node.block_records(block, columns)?);
                self.node.database.expect(&records);
                saving.give(SaveJob {
                    records,
                    start: None,
                    removals: Vec::new(),
                    after: After::Block,
                });
            }
            None => self.node.save(block, columns)?,
        }
        self.publish_block(place);
        Ok(())
    }

    /// Tells the Beacon API's clients of a block that is in fork choice, at once.
    fn publish_block(&mut self, place: Place) {
        let Place { slot, root } = place;
        let store = &self.node.store;
        let Some(at) = store.find(&root) else {
            return;
        };
        let Some(entry) = store.entries.get(at) else {
            return;
        };
        let bid = entry
            .has_late_payload()
            .then_some((entry.bid.builder_index, &entry.bid.block_hash));
        self.teller.block(slot, &root, bid, store.is_optimistic(at));
    }

    /// Adds the payload of a block that is in the chain, once the execution client has
    /// judged it, and it and its columns are saved.
    fn add_payload(&mut self, ready: ReadyPayload) -> Result<(), String> {
        let (root, slot) = (ready.root, ready.slot);
        let Some(at) = self.judged.iter().position(|judged| judged.root == root) else {
            // What was said of it is lost, so it is judged again.
            let now = milliseconds();
            self.pool.put_payload_back(ready, now);
            self.pool.end_execution(&root, false, now);
            return Ok(());
        };
        if at >= self.judged.len() {
            return Ok(());
        }
        let Judged {
            requests, verdict, ..
        } = self.judged.swap_remove(at);
        self.pool.forget_payload(&root);
        if let Err(reason) = self.node.add_judged_payload(&root, requests, verdict) {
            let line = format!("{slot} {} has no payload: {reason}", to_hex(&root));
            self.journal.say(About::Blocks, &line);
            return Ok(());
        }
        self.publish_imported(slot, &root);
        Ok(())
    }

    /// Tells the Beacon API's clients that a payload is in fork choice now.
    fn publish_imported(&mut self, slot: u64, root: &Root) {
        let store = &self.node.store;
        let Some(place) = store.find(root) else {
            return;
        };
        let Some(entry) = store.entries.get(place) else {
            return;
        };
        let (builder, hash) = (entry.bid.builder_index, entry.bid.block_hash);
        let is_optimistic = store.is_optimistic(place);
        self.teller
            .payload(slot, builder, &hash, root, is_optimistic);
    }

    /// Looks for payloads that have to be here: those that waiting blocks build on, and that
    /// of the head once it's late.
    fn miss_payloads(&mut self, now: u64) {
        let store = &self.node.store;
        let mut missing = Vec::new();
        let mut lost = Vec::new();
        for (root, from, block) in self.pool.blocks() {
            if let Some(before) = self.node.payload_before(block) {
                let verdict = store
                    .find(&before)
                    .and_then(|place| store.payload_verdict(place));
                match verdict {
                    Some(PayloadVerdict::Invalid(_)) => lost.push((root, from)),
                    _ => missing.push(before),
                }
            }
        }
        for (root, from) in lost {
            self.pool.refuse(root, from, Flaw::Payload);
        }
        for root in missing {
            self.expect(&root);
            self.pool.need_payload(&root, now);
        }
        let Some(root) = self.node.payload_of_head() else {
            return;
        };
        self.expect(&root);
        let store = &self.node.store;
        if let Some(entry) = store.find(&root).and_then(|place| store.entries.get(place)) {
            if self.pool.has_columns(&root) {
                self.desk.see_blobs(entry.slot, &root);
            }
            let s = &store.s;
            let due = store
                .genesis_time_ms
                .saturating_add(entry.slot.saturating_mul(s.slot_duration_ms))
                .saturating_add(store.moment_ms(s.payload_due_bps))
                .saturating_add(LATE);
            self.pool.ask_for_payload_from(&root, due);
        }
    }

    fn ask(&mut self, now: u64) {
        self.miss_payloads(now);
        let newest = self.node.newest_slot();
        let final_slot = self.final_slot();
        let store = &self.node.store;
        let is_known = |root: &Root| store.find(root).is_some();
        let spec = self.node.settings.spec;
        for ask in self.pool.next(spec, now, newest, final_slot, &is_known) {
            self.orders.put(Order::Ask(ask));
        }
        // Messages about now are of no use until the blocks before them are here.
        let slot = self.node.store.current_slot();
        if !self.follows && self.pool.is_near(newest, slot) {
            self.follows = true;
            log("This node is near the newest block, and joins the gossip");
            self.orders.put(Order::Follow(true));
        } else if self.follows && self.pool.has_fallen_behind(newest) {
            self.follows = false;
            log("This node has fallen behind, and leaves the gossip until it has caught up");
            self.orders.put(Order::Follow(false));
        }
    }

    /// Tells the network what other nodes should hear of this one.
    fn tell_status(&self) {
        let store = &self.node.store;
        let finalized = store.finalized;
        let Some(head) = store
            .find(&self.node.head)
            .and_then(|place| store.entries.get(place))
        else {
            return;
        };
        self.orders.put(Order::Status(StatusV2 {
            fork_digest: [0; 4],
            // The genesis has no root here, as in all clients.
            finalized_root: if finalized.epoch == 0 {
                NO_ROOT
            } else {
                finalized.root
            },
            finalized_epoch: finalized.epoch,
            head_root: head.root,
            head_slot: head.slot,
            earliest_available_slot: self.earliest,
        }))
    }
}
