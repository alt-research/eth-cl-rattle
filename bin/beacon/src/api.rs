// What the Beacon API and the metrics get to know from the chain.

use crate::apart::{Base, Matter, Question};
use crate::archive::{Archive, Built};
use crate::beside::Beside;
use crate::blinding::Blinding;
use crate::desk::Desk;
use crate::network::Order;
use crate::node::{NO_ROOT, Node};
use crate::queue::Queue;
use crate::serve::Piece;
use crate::slashing::Report;
use crate::telling::Teller;
use crate::votes::Waiting;
use beacon_api::{
    About, Absence, BlockPlace, ClientVersion, Event, Genesis, HeadChange, Id, Identity, Length,
    Peer, Refusal, Reorg, Request, Response, Stored, Syncing, Taken, Topic as Subject,
};
use fork_choice::{Entry, Verdict};
use gossip::{Seen, Topic};
use json::Json;
use kzg::Setup;
use p2p_address::PeerId;
use peers::Pool;
use transition::Shared;
use types::{Checkpoint, Fork, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec};

/// The chain, for one round of requests.
pub struct Api<'n, 'a> {
    pub node: &'n mut Node<'a>,
    pub seen: &'n mut Seen,
    pub desk: &'n mut Desk,
    /// Votes for the fork choice.
    pub votes: &'n mut Waiting,
    pub orders: &'n Queue<Order>,
    /// Tells clients of what others hand in.
    pub teller: &'n Teller,
    /// The blocks that came and wait for their columns or parents.
    pub held: &'n Pool,
    pub setup: &'n Setup,
    /// The columns that this node keeps.
    pub columns: &'n [u64],
    /// The network's configuration file.
    pub config: &'n Json,
    pub identity: &'n Identity,
    pub peers: &'n [Peer],
    /// How many of them are in each subnet.
    pub subnet_peers: &'n [(Topic, usize)],
    /// How often the execution client was asked for blobs, and how often it had them.
    pub blobs: Option<(u64, u64)>,
    /// What the slasher has done, if it runs.
    pub slasher: Option<Report>,
    /// Fork choice or the network is not ready for validator duties.
    pub waiting_for_chain: bool,
    /// Makes old states, with --archive.
    pub archive: Option<&'n Archive>,
    /// Fills old blocks and payloads that are kept without their bodies.
    pub blinding: Option<&'n Blinding>,
    /// Answers questions about states on other threads. Without it, this one does.
    pub beside: Option<&'n mut Beside>,
}

/// A state isn't moved on by more epochs than this for a client: each takes about as long as an
/// epoch's start.
const MOST_EPOCHS: u64 = 16;

/// A state that the archive made.
fn archived(built: &Built) -> Base {
    Base {
        fork: built.s.fork,
        state: built.state.clone(),
        root: Some(built.root),
        slot: built.slot,
        is_finalized: true,
        is_optimistic: false,
    }
}

fn no_rewards() -> Refusal {
    Refusal::Unknown("the state for these rewards isn't kept any more".to_string())
}

impl Api<'_, '_> {
    fn head(&self) -> Option<&Entry> {
        let store = &self.node.store;
        store.entries.get(store.find(&self.node.head)?)
    }

    /// The last slot of what is final.
    pub fn final_slot(&self) -> u64 {
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        self.node.store.finalized.epoch.saturating_mul(per_epoch)
    }

    fn place_of(&self, place: usize) -> Option<BlockPlace> {
        let store = &self.node.store;
        let entry = store.entries.get(place)?;
        let is_canonical = self.node.is_in_chain(&entry.root);
        Some(BlockPlace {
            root: entry.root,
            slot: entry.slot,
            is_canonical,
            is_finalized: is_canonical && entry.slot <= self.final_slot(),
            is_optimistic: store.is_optimistic(place),
        })
    }

    /// A block that the fork choice has forgotten, so it is final, or has lost.
    fn old_place(root: Root, slot: u64, is_final: bool) -> BlockPlace {
        BlockPlace {
            root,
            slot,
            is_canonical: is_final,
            is_finalized: is_final,
            is_optimistic: false,
        }
    }

    fn of_root(&self, root: &Root) -> Option<BlockPlace> {
        if let Some(place) = self.node.store.find(root) {
            return self.place_of(place);
        }
        if let Some(first) = &self.node.first_block
            && first.root == *root
        {
            return Some(Self::old_place(*root, 0, true));
        }
        let slot = self.node.database.slot_of_block(root)?;
        if slot == 0 && self.node.first_block.is_some() {
            return None;
        }
        let place = store::Place { slot, root: *root };
        let is_final = self.node.final_chain(slot, slot).has(&place);
        Some(Self::old_place(*root, slot, is_final))
    }

    fn all_at(&self, slot: u64) -> Vec<BlockPlace> {
        let store = &self.node.store;
        let mut found = Vec::new();
        for place in 0..store.entries.len() {
            if let Some(block) = self.place_of(place)
                && block.slot == slot
            {
                found.push(block);
            }
        }
        if slot == 0
            && let Some(first) = &self.node.first_block
        {
            if found.is_empty() {
                found.push(Self::old_place(first.root, 0, true));
            }
            return found;
        }
        let mut old = self.node.database.blocks_between(slot, slot);
        old.retain(|place| store.find(&place.root).is_none());
        if !old.is_empty() {
            let chain = self.node.final_chain(slot, slot);
            for place in &old {
                found.push(Self::old_place(place.root, slot, chain.has(place)));
            }
        }
        found
    }

    fn checkpoint(&self, is_final: bool) -> Checkpoint {
        if is_final {
            self.node.store.finalized
        } else {
            self.node.store.justified
        }
    }

    fn start_of(&self, checkpoint: &Checkpoint) -> u64 {
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        checkpoint.epoch.saturating_mul(per_epoch)
    }

    /// The last block up to a slot in the head's chain, if fork choice has it.
    pub fn last_until(&self, slot: u64) -> Option<Root> {
        let store = &self.node.store;
        let mut next = store.find(&self.node.head);
        for _ in 0..store.entries.len() {
            let entry = store.entries.get(next?)?;
            if entry.slot <= slot {
                return Some(entry.root);
            }
            next = entry.parent;
        }
        None
    }

    /// The state right after a block. `None` if it has left the memory: it isn't made again for a
    /// client.
    fn state_of(&self, root: &Root) -> Option<Base> {
        let block = self.of_root(root)?;
        let store = &self.node.store;
        let entry = store.entries.get(store.find(root)?)?;
        let state = entry.state()?.clone();
        Some(Base {
            fork: entry.fork,
            root: Some(self.node.state_root_of(root)?),
            slot: state.slot,
            state,
            is_finalized: block.is_finalized,
            is_optimistic: block.is_optimistic,
        })
    }

    /// The state at a slot after a block, with no other block in between. `None` if that is so
    /// far that making it would take too long.
    pub fn state_at(&self, block: &Root, slot: u64) -> Option<Base> {
        let store = &self.node.store;
        let place = store.find(block)?;
        let entry = store.entries.get(place)?;
        if slot <= entry.slot {
            return self.state_of(block);
        }
        let (fork, state, _) = store.nearest(place, slot)?;
        if store
            .epoch_of(slot)
            .saturating_sub(store.epoch_of(state.slot))
            > MOST_EPOCHS
        {
            return None;
        }
        Some(Base {
            fork,
            state,
            root: None,
            slot,
            is_finalized: slot <= self.final_slot(),
            is_optimistic: store.is_optimistic(place),
        })
    }

    fn state_at_checkpoint(&self, is_final: bool) -> Option<Base> {
        let checkpoint = self.checkpoint(is_final);
        self.state_at(&checkpoint.root, self.start_of(&checkpoint))
    }

    /// The states among which the one is that a request names. Only states that aren't final,
    /// and those that the archive made, are here.
    fn states(&self, id: &Id) -> Matter {
        let (found, root) = match id {
            Id::Head => (vec![self.state_of(&self.node.head)], None),
            Id::Finalized => (vec![self.state_at_checkpoint(true)], None),
            Id::Justified => (vec![self.state_at_checkpoint(false)], None),
            Id::Genesis => {
                let block = beacon_api::Node::find_block(self, id);
                let state = block.and_then(|block| self.state_of(&block.root));
                (vec![state.or_else(|| self.archived_at(0))], None)
            }
            Id::Slot(slot) if *slot > self.node.store.current_slot() => (Vec::new(), None),
            Id::Slot(slot) => {
                let state = match self.last_until(*slot) {
                    Some(block) => self.state_at(&block, *slot),
                    None => self.archived_at(*slot),
                };
                (vec![state], None)
            }
            Id::Root(root) => match self.node.block_of_state(root) {
                Some(block) => (vec![self.state_of(&block)], None),
                None => match self.archive.and_then(|archive| archive.built_with(root)) {
                    Some(built) => (vec![Some(archived(built))], None),
                    // That of an empty slot is found by its slot, not by its root, unless an
                    // epoch begins with it that is justified or final.
                    None => {
                        let mut found = Vec::new();
                        for is_final in [true, false] {
                            let base = self.state_at_checkpoint(is_final);
                            found.push(base.filter(|base| base.root.is_none()));
                        }
                        (found, Some(*root))
                    }
                },
            },
        };
        let mut bases = Vec::new();
        for base in found {
            bases.extend(base);
        }
        if bases.is_empty() && self.is_state_coming(id) {
            return Matter::Coming;
        }
        Matter::State(bases, root)
    }

    fn archived_at(&self, slot: u64) -> Option<Base> {
        let built = self.archive?.built(slot)?;
        Some(archived(built))
    }

    /// Whether the archive makes an old state. Its answer waits.
    fn is_state_coming(&self, id: &Id) -> bool {
        let Some(archive) = self.archive else {
            return false;
        };
        let slot = match id {
            Id::Slot(slot) => *slot,
            Id::Genesis => 0,
            _ => return false,
        };
        if slot > self.final_slot() || self.last_until(slot).is_some() {
            return false;
        }
        archive.is_making(self.node.database.index(), slot)
    }

    /// The last state in which attestations of an epoch can be included, the last one of the
    /// next epoch. It says what they bring.
    fn state_for_rewards(&self, epoch: u64) -> Result<Base, Refusal> {
        let per_epoch = self.node.settings.spec.slots_per_epoch;
        let slot = epoch
            .checked_add(2)
            .and_then(|end| end.checked_mul(per_epoch)?.checked_sub(1))
            .ok_or_else(|| Refusal::Bad("there is no such epoch".to_string()))?;
        if slot > self.node.store.current_slot() {
            let reason = "the rewards of this epoch aren't fixed yet";
            return Err(Refusal::Unknown(reason.to_string()));
        }
        let block = self.last_until(slot).ok_or_else(no_rewards)?;
        self.state_at(&block, slot).ok_or_else(no_rewards)
    }

    /// A block that isn't final, or is the last final one, and the state before it, or after it.
    fn block_with_state(
        &self,
        block: &BlockPlace,
        before: bool,
    ) -> Result<(Base, Vec<u8>), Refusal> {
        if !self.node.spec_at(block.slot).has(Fork::Altair) {
            // A proposer gets them at the end of the epoch, and there is no sync committee.
            let reason = "blocks before altair have no rewards of their own";
            return Err(Refusal::Bad(reason.to_string()));
        }
        let store = &self.node.store;
        let entry = store
            .find(&block.root)
            .and_then(|place| store.entries.get(place));
        let entry = entry.ok_or_else(no_rewards)?;
        let ssz = match self.node.database.block(&block.root) {
            Ok(Some(ssz)) => ssz,
            // The genesis may be outside the ordinary block store and has no rewards.
            Ok(None) => return Err(no_rewards()),
            Err(reason) => return Err(Refusal::Failed(reason)),
        };
        let base = if before {
            // There is none if the fork choice has forgotten the parent.
            self.state_at(&entry.parent_root, block.slot)
        } else {
            self.state_of(&block.root)
        };
        Ok((base.ok_or_else(no_rewards)?, ssz))
    }

    /// All that the answer to a question needs.
    pub fn question(&self, request: &Request, about: &About) -> Question {
        let matter = match about {
            About::State(id) => self.states(id),
            About::Epoch(epoch) => Matter::Epoch(self.state_for_rewards(*epoch)),
            About::Proposer(id) | About::SyncCommittee(id) => {
                let before = matches!(about, About::Proposer(_));
                match beacon_api::Node::find_block(self, id) {
                    Some(place) => {
                        Matter::Block(Some(place), self.block_with_state(&place, before))
                    }
                    None => Matter::Block(None, Err(no_rewards())),
                }
            }
        };
        Question {
            request: request.clone(),
            matter,
            shared: Shared::with_committees_of(&self.node.store.shared),
        }
    }

    /// Text for Prometheus, with the names that all clients have agreed on.
    pub fn metrics(&self) -> String {
        let store = &self.node.store;
        let mut text = String::new();
        for (name, value) in [
            ("beacon_slot", store.current_slot()),
            ("beacon_head_slot", self.head().map_or(0, |head| head.slot)),
            ("beacon_finalized_epoch", store.finalized.epoch),
            ("beacon_current_justified_epoch", store.justified.epoch),
            ("beacon_fork_choice_blocks", store.entries.len() as u64),
            ("libp2p_peers", self.peers.len() as u64),
        ] {
            text += &format!("# TYPE {name} gauge\n{name} {value}\n");
        }
        // By direction and transport, with Lighthouse's and Grandine's name and labels.
        let name = "libp2p_peers_multi";
        text += &format!("# TYPE {name} gauge\n");
        for transport in ["tcp", "quic"] {
            for (direction, is_inbound) in [("inbound", true), ("outbound", false)] {
                let mut count = 0u64;
                for peer in self.peers {
                    let is_quic = peer.address.contains("/quic-v1");
                    if peer.is_inbound == is_inbound && is_quic == (transport == "quic") {
                        count = count.saturating_add(1);
                    }
                }
                text += &format!(
                    "{name}{{direction=\"{direction}\",transport=\"{transport}\"}} {count}\n"
                );
            }
        }
        // As Teku names them.
        let name = "network_subnet_peer_count";
        if !self.subnet_peers.is_empty() {
            text += &format!("# TYPE {name} gauge\n");
        }
        for (topic, count) in self.subnet_peers {
            let subnet = match topic {
                Topic::Vote(subnet) => format!("attestation_{subnet}"),
                Topic::SyncMessage(subnet) => format!("sync_committee_{subnet}"),
                Topic::Column(subnet) => format!("data_column_sidecar_{subnet}"),
                _ => continue,
            };
            text += &format!("{name}{{subnet=\"{subnet}\"}} {count}\n");
        }
        // As the other clients name them.
        if let Some((asked, found)) = self.blobs {
            for (what, count) in [("requests", asked), ("responses", found)] {
                let name = format!("beacon_engine_getBlobsV2_{what}_total");
                text += &format!("# TYPE {name} counter\n{name} {count}\n");
            }
        }
        if let Some(report) = &self.slasher {
            text += &report.metrics();
        }
        text
    }
}

impl beacon_api::Node for Api<'_, '_> {
    fn spec(&self) -> &Spec {
        self.node.settings.spec
    }

    fn config(&self) -> &Json {
        self.config
    }

    fn version(&self) -> &str {
        crate::version()
    }

    fn execution_client(&self) -> Option<ClientVersion> {
        let client = self.node.payloads.client.clone()?;
        Some(ClientVersion {
            code: client.code,
            name: client.name,
            version: client.version,
            commit: client.commit,
        })
    }

    fn identity(&self) -> Identity {
        self.identity.clone()
    }

    fn peers(&self) -> &[Peer] {
        self.peers
    }

    fn is_peer_id(&self, text: &str) -> bool {
        PeerId::from_text(text).is_some()
    }

    fn syncing(&self) -> Syncing {
        let store = &self.node.store;
        let head_slot = self.head().map_or(0, |head| head.slot);
        let is_optimistic = match store.find(&self.node.head) {
            Some(place) => self.node.has_engine() && store.is_optimistic(place),
            None => false,
        };
        // Report lag immediately, even if peer statuses still describe
        // the previous slot. Both fields use the same canonical head.
        let distance = store.current_slot().saturating_sub(head_slot);
        Syncing {
            head_slot,
            distance,
            is_syncing: self.waiting_for_chain || distance > Pool::HEAD_TOLERANCE,
            is_optimistic,
            is_execution_offline: self.node.is_engine_away(),
        }
    }

    fn genesis(&self) -> Option<Genesis> {
        Some(Genesis {
            time: self.node.genesis.time,
            validators_root: self.node.genesis.validators_root,
        })
    }

    fn find_block(&self, id: &Id) -> Option<BlockPlace> {
        match id {
            Id::Head => self.of_root(&self.node.head),
            Id::Finalized => self.of_root(&self.checkpoint(true).root),
            Id::Justified => self.of_root(&self.checkpoint(false).root),
            Id::Root(root) => self.of_root(root),
            Id::Genesis => self.find_block(&Id::Slot(0)),
            Id::Slot(slot) => self
                .all_at(*slot)
                .into_iter()
                .find(|block| block.is_canonical),
        }
    }

    fn find_blocks(&self, slot: Option<u64>, parent: Option<&Root>) -> Vec<BlockPlace> {
        let store = &self.node.store;
        let mut found = Vec::new();
        if let Some(slot) = slot {
            for block in self.all_at(slot) {
                let entry = store
                    .find(&block.root)
                    .and_then(|place| store.entries.get(place));
                let is_child =
                    |parent: &Root| entry.is_some_and(|entry| entry.parent_root == *parent);
                if parent.is_none_or(is_child) {
                    found.push(block);
                }
            }
            return found;
        }
        for (place, entry) in store.entries.iter().enumerate() {
            if parent.is_none_or(|parent| entry.parent_root == *parent)
                && let Some(block) = self.place_of(place)
            {
                found.push(block);
            }
        }
        found
    }

    fn block(&self, root: &Root) -> Option<Stored<'_, SignedBeaconBlock>> {
        if let Some(first) = &self.node.first_block
            && first.root == *root
        {
            return Some(Stored::Value(&first.signed));
        }
        let ssz = match self.node.database.block(root).ok()? {
            Some(ssz) => ssz,
            None => self.blinding?.filled(root)?,
        };
        Some(Stored::Encoded(ssz))
    }

    /// An old block that is kept blinded is there once it was filled again.
    fn why_no_block(&self, root: &Root) -> Absence {
        let database = &self.node.database;
        let (Some(slot), Ok(Some(content))) =
            (database.slot_of_block(root), database.blinded_block(root))
        else {
            return Absence::Unknown;
        };
        let piece = Piece::BlindedBlock {
            slot,
            content,
            is_in_range: false,
        };
        match self.blinding {
            Some(blinding) if blinding.is_coming(root, piece) => Absence::Coming,
            _ => Absence::Unavailable,
        }
    }

    /// There are none before Gloas. An old one that is kept blinded is there once it was
    /// filled again.
    fn envelope(&self, root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)> {
        let ssz = match self.node.database.envelope(root).ok()? {
            Some(ssz) => ssz,
            None => self.blinding?.filled(root)?,
        };
        let store = &self.node.store;
        // What the fork choice has forgotten is final.
        let verdict = store
            .find(root)
            .and_then(|place| store.payload_verdict(place));
        let is_optimistic = matches!(verdict, Some(Verdict::Unknown));
        Some((Stored::Encoded(ssz), is_optimistic))
    }

    /// Answers questions about states on other threads, unless that takes no time.
    fn take_over(&mut self, request: &Request, about: &About, length: Length) -> Option<Taken> {
        let question = self.question(request, about);
        let moves = question.moves();
        // One that has to be moved on has no root yet, either.
        let is_quick = question.is_empty() || length == Length::Instant && !question.hashes();
        if !is_quick && let Some(beside) = &mut self.beside {
            return Some(
                match beside.put(question, length == Length::Long || moves) {
                    Some(number) => Taken::Number(number),
                    None => Taken::Answer(Response::busy()),
                },
            );
        }
        let answer = question.answer(self.node.settings.spec, &|| false);
        Some(Taken::Answer(answer))
    }

    fn taken_over(&mut self, number: u64) -> Option<Response> {
        match &mut self.beside {
            Some(beside) => beside.answer(number),
            None => Some(Response::busy()),
        }
    }

    fn still_asked(&mut self, numbers: &[u64]) {
        if let Some(beside) = &mut self.beside {
            beside.keep(numbers);
        }
    }

    /// An old payload that is kept blinded. Its answer waits until it is filled again.
    fn is_envelope_coming(&self, root: &Root) -> bool {
        let Some(blinding) = self.blinding else {
            return false;
        };
        let database = &self.node.database;
        match (database.slot_of_envelope(root), database.blinded(root)) {
            (Some(slot), Ok(Some(content))) => {
                blinding.is_coming(root, Piece::Blinded { slot, content })
            }
            _ => false,
        }
    }
}

/// What clients were last told of.
#[derive(Default)]
pub struct Told {
    /// The last head, as its last event said it.
    head: HeadChange,
    /// The last final epoch.
    epoch: u64,
}

impl Told {
    /// Tells clients what has changed since the last call.
    pub fn tell(&mut self, node: &Node, teller: &Teller) {
        let store = &node.store;
        let Some(place) = store.find(&node.head) else {
            return;
        };
        let Some(entry) = store.entries.get(place) else {
            return;
        };
        let is_optimistic = store.is_optimistic(place);
        let is_full = !entry.has_late_payload() || node.is_full;
        // Whoever hears of a head can ask for its block, so it has to be here. The database and
        // the state roots are asked only of a new head, since this runs each time the chain's
        // thread wakes.
        let is_new = entry.root != self.head.block
            && (entry.root == node.anchor.root
                || node.database.slot_of_block(&entry.root).is_some());
        if is_new {
            let state = node.state_root_of(&entry.root).unwrap_or(NO_ROOT);
            let per_epoch = node.settings.spec.slots_per_epoch;
            let epoch = entry.slot.checked_div(per_epoch).unwrap_or(0);
            let old_epoch = self.head.slot.checked_div(per_epoch).unwrap_or(0);
            let old = self.head;
            if old.block != NO_ROOT && !node.is_in_chain(&old.block) {
                let depth = old.slot.saturating_sub(self.common_slot(node));
                teller.tell(Subject::ChainReorg, || {
                    Event::chain_reorg(&Reorg {
                        slot: entry.slot,
                        depth,
                        old_block: old.block,
                        new_block: entry.root,
                        old_state: old.state,
                        new_state: state,
                        epoch,
                        is_optimistic,
                    })
                });
            }
            self.head = HeadChange {
                slot: entry.slot,
                block: entry.root,
                state,
                is_epoch_transition: epoch > old_epoch,
                previous_dependent_root: last_before(node, entry, epoch.saturating_sub(1)),
                current_dependent_root: last_before(node, entry, epoch),
                is_optimistic,
                is_full,
            };
            teller.tell(Subject::Head, || Event::head(&self.head));
            teller.tell(Subject::HeadV2, || Event::head_v2(entry.fork, &self.head));
        } else if entry.root == self.head.block && is_full != self.head.is_full {
            // From Gloas on, the payload comes after its block, and votes can still leave it out.
            self.head.is_full = is_full;
            self.head.is_optimistic = is_optimistic;
            teller.tell(Subject::HeadV2, || Event::head_v2(entry.fork, &self.head));
        }
        if store.finalized.epoch > self.epoch {
            self.epoch = store.finalized.epoch;
            let state = node.state_root_of(&store.finalized.root).unwrap_or(NO_ROOT);
            teller.tell(Subject::FinalizedCheckpoint, || {
                Event::finalized_checkpoint(&store.finalized, &state, is_optimistic)
            });
        }
    }

    /// The slot of the last block that the old head's chain and the new one share.
    fn common_slot(&self, node: &Node) -> u64 {
        let store = &node.store;
        let mut next = store.find(&self.head.block);
        for _ in 0..store.entries.len() {
            let Some(entry) = next.and_then(|place| store.entries.get(place)) else {
                break;
            };
            if node.is_in_chain(&entry.root) {
                return entry.slot;
            }
            next = entry.parent;
        }
        store
            .finalized
            .epoch
            .saturating_mul(node.settings.spec.slots_per_epoch)
    }
}

/// The last block before an epoch in the chain of a block, or the genesis. The duties of
/// the epoch after it depend on that.
fn last_before(node: &Node, entry: &Entry, epoch: u64) -> Root {
    let s = node.settings.spec;
    let start = epoch.saturating_mul(s.slots_per_epoch);
    let slot = start.saturating_sub(1);
    // That of the head doesn't leave the memory.
    let Some(state) = entry.state() else {
        return NO_ROOT;
    };
    if slot >= state.slot {
        return entry.root;
    }
    let place = slot.checked_rem(s.slots_per_historical_root).unwrap_or(0);
    match state.block_roots.get(place as usize) {
        Some(root) => *root,
        None => NO_ROOT,
    }
}
