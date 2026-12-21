// The thread with the chain. It decides about everything that the network brings, puts the
// blocks in order, and adds them. While the execution client is away, blocks wait, and all
// else goes on.

use crate::api::{Api, Told};
use crate::clock::{milliseconds, pause, seconds};
use crate::desk::{Desk, Own};
use crate::files::parse_block;
use crate::network::{Event, Order};
use crate::node::{NO_ROOT, Node, log};
use crate::queue::Queue;
use crate::serve::Library;
use crate::server::Server;
use beacon_api::{Identity, Peer};
use follow::{Block, Place};
use gossip::{Gate, Refusal, Seen, Topic};
use gossipsub::Verdict;
use json::{Json, to_hex};
use kzg::Setup;
use peers::{Blame, Fault, Flaw, Pool, Ready};
use reqresp::{Answer, StatusV2};
use sidecars::{are_columns_proved, is_column_included, is_column_proved, is_column_whole};
use types::network::{
    DataColumnSidecar, SignedAggregateAndProof, SignedContributionAndProof, SingleAttestation,
    SyncCommitteeMessage,
};
use types::{
    Attestation, AttesterSlashing, Fork, ProposerSlashing, Root, SignedBeaconBlock,
    SignedBlsToExecutionChange, SignedVoluntaryExit, Spec, Ssz, encode,
};

/// How long to wait for news, in milliseconds.
const REST: u64 = 5;

/// How many blocks are added before the head is looked for and saved, while others are far
/// ahead.
const BATCH: usize = 32;

/// How often the network is told what this node has, in milliseconds.
const STATUS_TIME: u64 = 1000;

/// When a block is tried again about which the execution client had no answer, in
/// milliseconds.
const RETRY_TIME: u64 = 2000;

/// How many votes wait for the next slot.
const MOST_VOTES: usize = 4096;

/// Columns of one block that came in an answer. They are proved together.
struct Unproved {
    number: u64,
    from: u64,
    root: Root,
    sidecars: Vec<DataColumnSidecar>,
}

/// What this node shows to its user and to other programs.
pub struct Front {
    pub server: Server,
    /// The network's configuration file.
    pub config: Json,
    /// It has no record before the network has begun.
    pub identity: Identity,
    /// Nodes on the same chain, and their numbers.
    pub numbers: Vec<u64>,
    pub peers: Vec<Peer>,
    pub told: Told,
}

pub struct Chain<'a> {
    node: Node<'a>,
    front: Option<Front>,
    pool: Pool,
    seen: Seen,
    desk: Desk,
    setup: Setup,
    /// The columns that this node keeps.
    columns: Vec<u64>,
    /// The slot from which on it has all blocks and their columns.
    earliest: u64,
    events: Queue<Event>,
    orders: Queue<Order>,
    unproved: Vec<Unproved>,
    /// Votes count from the slot after theirs on.
    votes: Vec<Attestation>,
    /// The slot when the last votes were counted.
    slot: u64,
    follows: bool,
    has_told_blobs: bool,
    next_status: u64,
}

fn verdict(result: &Result<(), Refusal>) -> Verdict {
    match result {
        Ok(()) => Verdict::Accept,
        Err(Refusal::Ignore(_) | Refusal::Known(_)) => Verdict::Ignore,
        Err(Refusal::Reject(_)) => Verdict::Reject,
    }
}

/// Whether a column belongs to its block, but for the proofs of its cells.
fn is_column_right(s: &Spec, sidecar: &DataColumnSidecar) -> bool {
    s.has(Fork::Fulu)
        && is_column_whole(s, sidecar, &sidecar.kzg_commitments)
        && is_column_included(s, sidecar)
}

const UNREADABLE: Refusal = Refusal::Reject("it can't be read");

fn read<T: Ssz>(s: &Spec, data: &[u8]) -> Result<T, Refusal> {
    match T::read(s, data) {
        Ok(value) => Ok(value),
        Err(_) => Err(UNREADABLE),
    }
}

impl<'a> Chain<'a> {
    pub fn new(
        node: Node<'a>,
        front: Option<Front>,
        setup: Setup,
        columns: Vec<u64>,
        earliest: u64,
        events: Queue<Event>,
        orders: Queue<Order>,
    ) -> Chain<'a> {
        let pool = Pool::new(node.newest_slot());
        Chain {
            node,
            front,
            pool,
            seen: Seen::new(),
            desk: Desk::new(),
            setup,
            columns,
            earliest,
            events,
            orders,
            unproved: Vec::new(),
            votes: Vec::new(),
            slot: 0,
            follows: false,
            has_told_blobs: false,
            next_status: 0,
        }
    }

    /// Goes on until something is wrong with this node, or the network has failed.
    pub fn run(mut self) -> Result<bool, String> {
        loop {
            self.hear()?;
            let now = milliseconds();
            self.node.tick();
            self.start_slot()?;
            if self.node.finds_engine() {
                self.node.settle()?;
            }
            self.add_ready()?;
            self.ask(now);
            self.show();
            self.serve_validators();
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
        let is_syncing = !self.follows || self.pool.is_far_behind(self.node.newest_slot());
        let Some(front) = &mut self.front else {
            return;
        };
        if front.identity.enr.is_empty() {
            return;
        }
        for event in front.told.news(&self.node) {
            front.server.publish(&event);
        }
        let mut api = Api {
            node: &mut self.node,
            seen: &mut self.seen,
            desk: &mut self.desk,
            votes: &mut self.votes,
            orders: &self.orders,
            setup: &self.setup,
            columns: &self.columns,
            config: &front.config,
            identity: &front.identity,
            peers: &front.peers,
            is_syncing,
        };
        front
            .server
            .round(&mut api, &|api: &Api| api.metrics(), seconds());
    }

    /// Does what the validators here need besides answers.
    fn serve_validators(&mut self) {
        for own in std::mem::take(&mut self.desk.blocks) {
            let Own { block, columns } = own;
            let root = block.place.root;
            let s = self.node.spec_at(block.place.slot);
            let needs = self.needs(&s, &block.signed);
            self.pool.take_block(None, 0, block, needs, milliseconds());
            for (column, ssz) in columns {
                self.pool.take_column(&root, column, ssz);
            }
        }
        if self.follows {
            self.desk.prepare(&mut self.node);
        }
        let store = &self.node.store;
        let (slot, epoch) = (store.current_slot(), store.current_epoch());
        if let Some((votes, sync)) = self.desk.new_subnets(slot, epoch) {
            self.orders.put(Order::Subnets { votes, sync });
        }
    }

    fn publish(&mut self, event: &beacon_api::Event) {
        if let Some(front) = &mut self.front {
            front.server.publish(event);
        }
    }

    /// Takes in all news.
    fn hear(&mut self) -> Result<(), String> {
        let is_alone = self.events.is_alone();
        let events = self.events.take();
        if events.is_empty() {
            if is_alone {
                return Err("the network has stopped".to_string());
            }
            pause(REST);
        }
        for event in events {
            self.take(event)?;
        }
        Ok(())
    }

    fn take(&mut self, event: Event) -> Result<(), String> {
        let now = milliseconds();
        match event {
            Event::Record(text) => {
                if let Some(front) = &mut self.front {
                    front.identity.enr = text;
                }
            }
            Event::MetaData(metadata) => {
                if let Some(front) = &mut self.front {
                    front.identity.metadata = metadata;
                }
            }
            Event::Met(number, peer) => {
                if let Some(front) = &mut self.front {
                    front.numbers.push(number);
                    front.peers.push(peer);
                }
            }
            Event::Status(peer, status, columns) => self.pool.update(peer, status, columns),
            Event::Gone(peer) => {
                let all = std::mem::take(&mut self.unproved);
                for unproved in all {
                    if unproved.from != peer {
                        self.unproved.push(unproved);
                    }
                }
                self.pool.remove(peer, now);
                if let Some(front) = &mut self.front
                    && let Some(place) = front.numbers.iter().position(|number| *number == peer)
                    && place < front.peers.len()
                {
                    front.numbers.remove(place);
                    front.peers.remove(place);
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
                from,
                answer,
            } => self.take_part(number, from, answer),
            Event::End(number, is_good) => {
                self.prove_columns(number);
                self.pool.end(number, is_good, now);
            }
            Event::Asked {
                peer,
                stream,
                request,
            } => {
                let chunks = Library {
                    node: &self.node,
                    columns: &self.columns,
                    earliest: self.earliest,
                }
                .answer(&request)?;
                self.orders.put(Order::Answer {
                    peer,
                    stream,
                    chunks,
                });
            }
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
            Topic::Column(subnet) => {
                let sidecar: DataColumnSidecar = read(&s, &data)?;
                let setup = &self.setup;
                let now = milliseconds();
                let result = Gate::new(&mut self.node.store, &mut self.seen, now)
                    .column(&sidecar, subnet, setup);
                let root = sidecar.signed_block_header.message.root(&s);
                if matches!(result, Err(Refusal::Ignore(_) | Refusal::Known(_)))
                    && self.pool.needs_column(&root, sidecar.index)
                    && is_column_right(&s, &sidecar)
                    && is_column_proved(setup, &sidecar, &sidecar.kzg_commitments)
                {
                    // Its block waits here for its parent, and can use it already.
                    self.pool.take_column(&root, sidecar.index, data);
                    return result;
                }
                result?;
                if self.node.store.find(&root).is_none() {
                    self.pool.take_column(&root, sidecar.index, data);
                }
                Ok(())
            }
            Topic::Aggregate => {
                let signed: SignedAggregateAndProof = read(&s, &data)?;
                self.gate().aggregate(&signed)?;
                let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
                self.desk
                    .keep_aggregate(&mut gate, &signed.message.aggregate);
                if self.votes.len() < MOST_VOTES {
                    self.votes.push(signed.message.aggregate);
                }
                Ok(())
            }
            Topic::AttesterSlashing => {
                let slashing: AttesterSlashing = read(&s, &data)?;
                self.gate().attester_slashing(&slashing)?;
                // What can't count here is still good for others.
                let _ = self.node.store.on_attester_slashing(&slashing);
                self.desk.pools.operations.add_attester_slashing(&slashing);
                Ok(())
            }
            Topic::ProposerSlashing => {
                let slashing: ProposerSlashing = read(&s, &data)?;
                self.gate().proposer_slashing(&slashing)?;
                self.desk.pools.operations.add_proposer_slashing(&slashing);
                Ok(())
            }
            Topic::Exit => {
                let exit: SignedVoluntaryExit = read(&s, &data)?;
                self.gate().voluntary_exit(&exit)?;
                self.desk.pools.operations.add_exit(&exit);
                Ok(())
            }
            Topic::CredentialsChange => {
                let change: SignedBlsToExecutionChange = read(&s, &data)?;
                self.gate().credentials_change(&change)?;
                self.desk.pools.operations.add_credentials_change(&change);
                Ok(())
            }
            Topic::Contribution => {
                let signed: SignedContributionAndProof = read(&s, &data)?;
                self.gate().contribution(&signed)?;
                self.desk
                    .keep_contribution(&s, &signed.message.contribution);
                Ok(())
            }
            Topic::Vote(subnet) => self.judge_vote(&s, subnet, &data),
            Topic::SyncMessage(subnet) => {
                let message: SyncCommitteeMessage = read(&s, &data)?;
                self.gate().sync_message(&message, subnet)?;
                let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
                self.desk.keep_sync(&mut gate, &message, subnet);
                Ok(())
            }
        }
    }

    /// The vote of one validator. Until Deneb, it looks like one of many.
    fn judge_vote(&mut self, s: &Spec, subnet: u64, data: &[u8]) -> Result<(), Refusal> {
        if s.has(Fork::Electra) {
            let vote: SingleAttestation = read(s, data)?;
            self.gate().single_attestation(&vote, subnet)?;
            let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
            self.desk.keep_vote(&mut gate, &vote);
        } else {
            let vote: Attestation = read(s, data)?;
            self.gate().attestation(&vote, subnet)?;
            let mut gate = Gate::new(&mut self.node.store, &mut self.seen, milliseconds());
            self.desk.keep_aggregate(&mut gate, &vote);
        }
        Ok(())
    }

    fn judge_block(&mut self, fork: Fork, from: u64, ssz: Vec<u8>) -> Result<(), Refusal> {
        let Ok((s, signed)) = parse_block(self.node.settings.spec, &ssz, "") else {
            return Err(UNREADABLE);
        };
        if s.fork != fork {
            return Err(Refusal::Reject("a block is of another fork than its topic"));
        }
        let result = self.gate().block(&signed);
        let is_of_use = match result {
            Ok(()) => true,
            Err(Refusal::Reject(_) | Refusal::Known(_)) => false,
            // Its parent may still come. The signature shows that a validator made it.
            Err(Refusal::Ignore(_)) => {
                let store = &self.node.store;
                let slot = signed.message.slot;
                store.find(&signed.message.parent_root).is_none()
                    && slot > self.final_slot()
                    && slot <= store.current_slot().saturating_add(1)
                    && self.gate().is_signed(&signed)
            }
        };
        if is_of_use {
            self.hold(None, from, &s, signed, ssz);
        }
        result
    }

    /// Lets a block wait until all that it needs is here.
    fn hold(
        &mut self,
        number: Option<u64>,
        from: u64,
        s: &Spec,
        signed: SignedBeaconBlock,
        ssz: Vec<u8>,
    ) {
        let place = Place {
            slot: signed.message.slot,
            root: signed.message.root(s),
        };
        if self.node.store.find(&place.root).is_some() {
            return;
        }
        let needs = self.needs(s, &signed);
        let block = Block { place, signed, ssz };
        self.pool
            .take_block(number, from, block, needs, milliseconds());
    }

    /// The columns without which a block can't be added.
    fn needs(&mut self, s: &Spec, signed: &SignedBeaconBlock) -> Vec<u64> {
        let message = &signed.message;
        if !s.has(Fork::Deneb) || message.body.blob_kzg_commitments.is_empty() {
            return Vec::new();
        }
        let kept = s
            .min_epochs_for_data_column_sidecars_requests
            .saturating_mul(s.slots_per_epoch);
        let is_old = self.node.store.current_slot() > message.slot.saturating_add(kept);
        if is_old {
            return Vec::new();
        }
        if !s.has(Fork::Fulu) {
            if !self.has_told_blobs {
                self.has_told_blobs = true;
                log("Whether blobs from before Fulu can be had isn't checked");
            }
            return Vec::new();
        }
        self.columns.clone()
    }

    /// Takes a block or a column that this node has asked for.
    fn take_part(&mut self, number: u64, from: u64, answer: Answer) {
        match answer {
            Answer::Block(signed) => {
                let s = self.node.spec_at(signed.message.slot);
                let ssz = encode(&s, &signed);
                self.hold(Some(number), from, &s, signed, ssz);
            }
            Answer::Column(sidecar) => {
                let s = self.node.spec_at(sidecar.signed_block_header.message.slot);
                let root = sidecar.signed_block_header.message.root(&s);
                if !self.pool.needs_column(&root, sidecar.index) {
                    return;
                }
                if is_column_right(&s, &sidecar) {
                    self.collect_column(number, from, root, sidecar);
                } else {
                    self.orders.put(Order::Blame(from, Fault::Wrong));
                }
            }
            _ => {}
        }
    }

    /// Keeps a column until all of its block are here that come in the same answer.
    fn collect_column(&mut self, number: u64, from: u64, root: Root, sidecar: DataColumnSidecar) {
        let mut is_next_block = false;
        for unproved in self.unproved.iter_mut() {
            if unproved.number == number {
                if unproved.root == root {
                    for other in &unproved.sidecars {
                        if other.index == sidecar.index {
                            return;
                        }
                    }
                    unproved.sidecars.push(sidecar);
                    return;
                }
                is_next_block = true;
            }
        }
        if is_next_block {
            self.prove_columns(number);
        }
        self.unproved.push(Unproved {
            number,
            from,
            root,
            sidecars: vec![sidecar],
        });
    }

    /// Hands the columns of an answer to the block that waits for them, if they are right.
    fn prove_columns(&mut self, number: u64) {
        let all = std::mem::take(&mut self.unproved);
        for unproved in all {
            if unproved.number != number {
                self.unproved.push(unproved);
            } else if are_columns_proved(&self.setup, &unproved.sidecars) {
                for sidecar in &unproved.sidecars {
                    let s = self.node.spec_at(sidecar.signed_block_header.message.slot);
                    let ssz = encode(&s, sidecar);
                    self.pool.take_column(&unproved.root, sidecar.index, ssz);
                }
            } else {
                self.orders.put(Order::Blame(unproved.from, Fault::Wrong));
            }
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
        if self.node.spec_at(slot).has(Fork::Gloas) {
            return Err("the fork Gloas has begun, which this node can't follow yet".to_string());
        }
        self.desk.on_slot(&self.node.spec_at(slot), slot);
        let votes = std::mem::take(&mut self.votes);
        for vote in votes {
            if vote.data.slot >= slot {
                self.votes.push(vote);
            } else {
                // Its block or its target can be gone by now.
                let _ = self.node.store.on_attestation(&vote, false);
            }
        }
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        let is_new_epoch = slot.checked_rem(per_epoch) == Some(0);
        if is_new_epoch {
            let epoch = self.node.store.current_epoch().saturating_sub(1);
            let start = epoch.saturating_mul(per_epoch);
            self.seen.prune(start.min(self.final_slot()), per_epoch);
            self.desk.on_finalized(&mut self.node);
            let lack = match self.pool.oldest() {
                Some((oldest, count)) => format!(", that of slot {oldest} for {count} columns"),
                None => String::new(),
            };
            log(&format!(
                "Slot {slot}: connected with {} nodes of this chain, {} blocks wait{lack}",
                self.pool.helper_count(),
                self.pool.len()
            ));
        }
        if self.follows {
            // The votes can change the head, and the execution client hears of it again.
            self.node.settle()?;
        }
        Ok(())
    }

    /// Adds the blocks that have all they need.
    fn add_ready(&mut self) -> Result<(), String> {
        let mut count = 0usize;
        while count < BATCH {
            let store = &self.node.store;
            let is_known = |root: &Root| store.find(root).is_some();
            if self.node.is_engine_away() {
                break;
            }
            let Some(ready) = self.pool.take_ready(&is_known, milliseconds()) else {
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
        let added = self.node.try_to_add(&ready.block.signed);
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
            let place = self.node.store.find(&root);
            let is_optimistic = place.is_some_and(|place| self.node.store.is_optimistic(place));
            self.publish(&beacon_api::Event::block(slot, &root, None, is_optimistic));
            for (column, _) in &columns {
                self.publish(&beacon_api::Event::data_column_sidecar(
                    slot, &root, *column,
                ));
            }
            return self.node.save(block, columns);
        };
        let flaw = if !self.node.payloads.complaint.is_empty() {
            Flaw::Payload
        } else if self.gate().is_signed(&block.signed) {
            Flaw::Block
        } else {
            Flaw::Signature
        };
        log(&format!("{slot} {} isn't valid: {reason}", to_hex(&root)));
        if flaw != Flaw::Signature {
            self.seen.on_failed_block(root, slot, flaw == Flaw::Payload);
        }
        self.pool.refuse(root, from, flaw);
        Ok(())
    }

    fn ask(&mut self, now: u64) {
        let newest = self.node.newest_slot();
        let final_slot = self.final_slot();
        let store = &self.node.store;
        let is_known = |root: &Root| store.find(root).is_some();
        let spec = self.node.settings.spec;
        for ask in self.pool.next(spec, now, newest, final_slot, &is_known) {
            self.orders.put(Order::Ask(ask));
        }
        // Messages about now are of no use until the blocks before them are here.
        if !self.follows && self.pool.helper_count() > 0 && !self.pool.is_far_behind(newest) {
            self.follows = true;
            log("This node is near the newest block, and joins the gossip");
            self.orders.put(Order::Follow(true));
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
