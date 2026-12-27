// What the Beacon API and the metrics get to know from the chain.

use crate::archive::Archive;
use crate::blinding::Blinding;
use crate::desk::Desk;
use crate::network::Order;
use crate::node::{NO_ROOT, Node};
use crate::queue::Queue;
use crate::serve::Piece;
use crate::slashing::Report;
use beacon_api::{
    BlockPlace, ClientVersion, Event, Genesis, HeadChange, Id, Identity, Peer, Reorg, StatePlace,
    Stored, Syncing,
};
use fork_choice::{Entry, Verdict};
use gossip::{Seen, Topic};
use json::Json;
use kzg::Setup;
use peers::Pool;
use transition::{Shared, Step};
use types::{
    Attestation, BeaconState, Checkpoint, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    Spec, Ssz,
};

/// What `--version` and the Beacon API say.
pub const VERSION: &str = "eth-cl-rattle/v0.4.0/x86_64-linux";

/// The chain, for one round of requests.
pub struct Api<'n, 'a> {
    pub node: &'n mut Node<'a>,
    pub seen: &'n mut Seen,
    pub desk: &'n mut Desk,
    /// Votes for the fork choice.
    pub votes: &'n mut Vec<Attestation>,
    pub orders: &'n Queue<Order>,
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
    pub is_syncing: bool,
    /// Makes old states, with --archive.
    pub archive: Option<&'n Archive>,
    /// Fills old payloads that are kept without their bodies.
    pub blinding: Option<&'n Blinding>,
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

    /// A block that the fork choice has forgotten, so it is final.
    fn old_place(root: Root, slot: u64) -> BlockPlace {
        BlockPlace {
            root,
            slot,
            is_canonical: true,
            is_finalized: true,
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
            return Some(Self::old_place(*root, 0));
        }
        let ssz = self.node.database.block(root).ok()??;
        let (slot, _) = store::block_place(&ssz)?;
        Some(Self::old_place(*root, slot))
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
        for place in self.node.database.blocks_between(slot, slot) {
            if store.find(&place.root).is_none() {
                found.push(Self::old_place(place.root, slot));
            }
        }
        if slot == 0
            && found.is_empty()
            && let Some(first) = &self.node.first_block
        {
            found.push(Self::old_place(first.root, 0));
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

    /// A block's state, moved on to a later slot. `None` if the slot isn't later.
    fn advanced(&self, block: &Root, slot: u64) -> Option<(Spec, BeaconState)> {
        let store = &self.node.store;
        let entry = store.entries.get(store.find(block)?)?;
        // One that has left the memory isn't made again for a client.
        let before = entry.state()?;
        if before.slot >= slot {
            return None;
        }
        let mut state = before.clone();
        let mut shared = Shared::new();
        let s = self.node.settings.spec.at(entry.fork);
        let mut step = Step::new(&s, &mut state, &mut shared);
        step.process_slots(slot).ok()?;
        let s = step.s.clone();
        Some((s, state))
    }

    /// The state right after a block.
    fn state_of(&self, root: &Root) -> Option<StatePlace> {
        let block = self.of_root(root)?;
        let state = self.node.store.find(root)?;
        let entry = self.node.store.entries.get(state)?;
        Some(StatePlace {
            root: self.node.state_root_of(root)?,
            slot: entry.state_slot(),
            is_finalized: block.is_finalized,
            is_optimistic: block.is_optimistic,
        })
    }

    /// The state at a slot after a block, with no other block in between.
    fn state_at(&self, block: &Root, slot: u64) -> Option<StatePlace> {
        let mut place = self.state_of(block)?;
        if let Some((s, state)) = self.advanced(block, slot) {
            place.root = state.root(&s);
            place.slot = state.slot;
        }
        place.is_finalized = place.slot <= self.final_slot();
        Some(place)
    }

    fn state_at_checkpoint(&self, is_final: bool) -> Option<StatePlace> {
        let checkpoint = self.checkpoint(is_final);
        self.state_at(&checkpoint.root, self.start_of(&checkpoint))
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
        VERSION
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

    fn syncing(&self) -> Syncing {
        let store = &self.node.store;
        let head_slot = self.head().map_or(0, |head| head.slot);
        let is_optimistic = match store.find(&self.node.head) {
            Some(place) => self.node.has_engine() && store.is_optimistic(place),
            None => false,
        };
        Syncing {
            head_slot,
            distance: store.current_slot().saturating_sub(head_slot),
            is_syncing: self.is_syncing,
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
        Some(Stored::Encoded(self.node.database.block(root).ok()??))
    }

    /// There are none before Gloas. An old one that is kept blinded is there once it was
    /// filled again.
    fn envelope(&self, root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)> {
        let ssz = match self.node.database.envelope(root).ok()? {
            Some(ssz) => ssz,
            None => self.blinding?.envelope(root)?,
        };
        let store = &self.node.store;
        // What the fork choice has forgotten is final.
        let verdict = store
            .find(root)
            .and_then(|place| store.payload_verdict(place));
        let is_optimistic = matches!(verdict, Some(Verdict::Unknown));
        Some((Stored::Encoded(ssz), is_optimistic))
    }

    /// Only states that aren't final, and those that the archive made. That of an empty slot
    /// is found by its slot, not by its root.
    fn find_state(&self, id: &Id) -> Option<StatePlace> {
        match id {
            Id::Head => self.state_of(&self.node.head),
            Id::Finalized => self.state_at_checkpoint(true),
            Id::Justified => self.state_at_checkpoint(false),
            Id::Root(root) => match self.node.block_of_state(root) {
                Some(block) => self.state_of(&block),
                None => {
                    for is_final in [true, false] {
                        let place = self.state_at_checkpoint(is_final)?;
                        if place.root == *root {
                            return Some(place);
                        }
                    }
                    let built = self.archive?.built_with(root)?;
                    self.archive?.place(built.slot)
                }
            },
            Id::Genesis => {
                let block = self.find_block(id);
                match block.and_then(|block| self.state_of(&block.root)) {
                    Some(place) => Some(place),
                    None => self.archive?.place(0),
                }
            }
            Id::Slot(slot) if *slot > self.node.store.current_slot() => None,
            Id::Slot(slot) => match self.last_until(*slot) {
                Some(block) => self.state_at(&block, *slot),
                None => self.archive?.place(*slot),
            },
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

    /// An old state that the archive makes. Its answer waits.
    fn is_coming(&self, id: &Id) -> bool {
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

    fn state(&self, place: &StatePlace) -> Option<Stored<'_, BeaconState>> {
        if let Some(built) = self
            .archive
            .and_then(|archive| archive.built_with(&place.root))
        {
            return Some(Stored::Value(&built.state));
        }
        let store = &self.node.store;
        if let Some(block) = self.node.block_of_state(&place.root) {
            let entry = store.entries.get(store.find(&block)?)?;
            return entry.state().map(Stored::Value);
        }
        // As SSZ, it would only be read again, and both take longer than making it.
        let (_, state) = self.state_of_empty_slot(place)?;
        Some(Stored::Made(Box::new(state)))
    }
}

impl Api<'_, '_> {
    /// The state at a slot that had no block.
    fn state_of_empty_slot(&self, place: &StatePlace) -> Option<(Spec, BeaconState)> {
        // A justified block may be outside of the head's chain.
        let mut blocks = Vec::new();
        for is_final in [true, false] {
            let checkpoint = self.checkpoint(is_final);
            if self.start_of(&checkpoint) == place.slot {
                blocks.push(checkpoint.root);
            }
        }
        if let Some(block) = self.last_until(place.slot)
            && !blocks.contains(&block)
        {
            blocks.push(block);
        }
        for block in &blocks {
            if let Some((s, state)) = self.advanced(block, place.slot)
                && state.root(&s) == place.root
            {
                return Some((s, state));
            }
        }
        None
    }

    /// Looks at any state that this node has, with the rules of its fork.
    pub fn at_state<T>(
        &mut self,
        place: &StatePlace,
        look: impl FnOnce(&mut Step) -> T,
    ) -> Option<T> {
        if let Some(block) = self.node.block_of_state(&place.root) {
            let store = &mut self.node.store;
            let place = store.find(&block)?;
            return store.at_block(place, look).ok();
        }
        if let Some(built) = self
            .archive
            .and_then(|archive| archive.built_with(&place.root))
        {
            let mut state = built.state.clone();
            return Some(look(&mut Step::new(
                &built.s,
                &mut state,
                &mut self.node.store.shared,
            )));
        }
        let (s, mut state) = self.state_of_empty_slot(place)?;
        Some(look(&mut Step::new(
            &s,
            &mut state,
            &mut self.node.store.shared,
        )))
    }
}

/// What clients were last told of.
#[derive(Default)]
pub struct Told {
    head: Root,
    slot: u64,
    state: Root,
    epoch: u64,
}

impl Told {
    /// What has changed since the last call.
    pub fn news(&mut self, node: &Node) -> Vec<Event> {
        let mut events = Vec::new();
        let store = &node.store;
        let Some(place) = store.find(&node.head) else {
            return events;
        };
        let Some(entry) = store.entries.get(place) else {
            return events;
        };
        let is_optimistic = store.is_optimistic(place);
        // Whoever hears of a head can ask for its block, so it has to be here. The database and
        // the state roots are asked only of a new head, since this runs each time the chain's
        // thread wakes.
        let is_new = entry.root != self.head
            && (entry.root == node.anchor.root
                || node.database.slot_of_block(&entry.root).is_some());
        if is_new {
            let state = node.state_root_of(&entry.root).unwrap_or(NO_ROOT);
            let per_epoch = node.settings.spec.slots_per_epoch;
            let epoch = entry.slot.checked_div(per_epoch).unwrap_or(0);
            let old_epoch = self.slot.checked_div(per_epoch).unwrap_or(0);
            if self.head != NO_ROOT && !node.is_in_chain(&self.head) {
                let depth = self.slot.saturating_sub(self.common_slot(node));
                events.push(Event::chain_reorg(&Reorg {
                    slot: entry.slot,
                    depth,
                    old_block: self.head,
                    new_block: entry.root,
                    old_state: self.state,
                    new_state: state,
                    epoch,
                    is_optimistic,
                }));
            }
            let head = HeadChange {
                slot: entry.slot,
                block: entry.root,
                state,
                is_epoch_transition: epoch > old_epoch,
                previous_dependent_root: last_before(node, entry, epoch.saturating_sub(1)),
                current_dependent_root: last_before(node, entry, epoch),
                is_optimistic,
                is_full: true,
            };
            events.push(Event::head(&head));
            events.push(Event::head_v2(entry.fork, &head));
            self.head = entry.root;
            self.slot = entry.slot;
            self.state = state;
        }
        if store.finalized.epoch > self.epoch {
            self.epoch = store.finalized.epoch;
            let state = node.state_root_of(&store.finalized.root).unwrap_or(NO_ROOT);
            events.push(Event::finalized_checkpoint(
                &store.finalized,
                &state,
                is_optimistic,
            ));
        }
        events
    }

    /// The slot of the last block that the old head's chain and the new one share.
    fn common_slot(&self, node: &Node) -> u64 {
        let store = &node.store;
        let mut next = store.find(&self.head);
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
