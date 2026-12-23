// The blocks and states of a folder, as a node.

use crate::samples::Samples;
use beacon_api::{
    BlockPlace, Event, Genesis, Id, Identity, MetaData, Node, Peer, StatePlace, Stored, Syncing,
};
use json::Json;
use std::fs;
use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::{
    BeaconState, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

struct Block {
    root: Root,
    value: SignedBeaconBlock,
    is_canonical: bool,
    envelope: Option<SignedExecutionPayloadEnvelope>,
}

struct State {
    root: Root,
    value: BeaconState,
}

pub struct Chain {
    spec: Spec,
    config: Json,
    identity: Identity,
    /// In the order of their slots.
    blocks: Vec<Block>,
    states: Vec<State>,
    /// For light clients, if the folder has these.
    finality: Option<LightClientFinalityUpdate>,
    optimistic: Option<LightClientOptimisticUpdate>,
}

/// All files of a folder, or none if it isn't there.
fn files(folder: &str) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(folder) {
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            if let Ok(bytes) = fs::read(entry.path()) {
                found.push(bytes);
            }
        }
    }
    found
}

/// The number at a place, by which the slot is found before the fork is known.
fn number_at(bytes: &[u8], at: usize) -> u64 {
    match bytes.get(at..).and_then(|bytes| bytes.first_chunk::<8>()) {
        Some(number) => u64::from_le_bytes(*number),
        None => 0,
    }
}

/// The slot of a signed block, which starts with the block's place, after the signature.
fn slot_of(block: &[u8]) -> u64 {
    match block.first_chunk::<4>() {
        Some(place) => number_at(block, u32::from_le_bytes(*place) as usize),
        None => 0,
    }
}

fn epoch_of(s: &Spec, slot: u64) -> u64 {
    slot.checked_div(s.slots_per_epoch).unwrap_or(0)
}

/// The settings for a slot.
fn spec_at(s: &Spec, slot: u64) -> Spec {
    s.at(s.fork_at(epoch_of(s, slot)))
}

fn read_identity(folder: &str) -> Option<Identity> {
    let file = json::parse(&fs::read(format!("{folder}/identity.json")).ok()?).ok()?;
    let data = file.get("data")?;
    let texts = |name: &str| {
        let mut found = Vec::new();
        if let Some(list) = data.get(name) {
            for item in list.items() {
                found.push(item.text().unwrap_or("").to_string());
            }
        }
        found
    };
    let metadata = data.get("metadata")?;
    let number = |name: &str| metadata.get(name)?.text()?.parse().ok();
    Some(Identity {
        peer_id: data.get("peer_id")?.text()?.to_string(),
        enr: data.get("enr")?.text()?.to_string(),
        p2p_addresses: texts("p2p_addresses"),
        discovery_addresses: texts("discovery_addresses"),
        metadata: MetaData {
            sequence_number: number("seq_number")?,
            attestation_subnets: <[u8; 8]>::try_from(metadata.get("attnets")?.bytes()?.as_slice())
                .ok()?,
            sync_subnets: *metadata.get("syncnets")?.bytes()?.first()?,
            custody_group_count: number("custody_group_count")?,
        },
    })
}

impl Chain {
    pub fn read(folder: &str) -> Result<Chain, String> {
        let text = fs::read(format!("{folder}/config.yaml")).map_err(|e| e.to_string())?;
        let spec = config::read(&text)?;
        let config = yaml::parse(&text).map_err(|e| format!("not YAML at {}", e.0))?;
        let mut blocks: Vec<Block> = Vec::new();
        for bytes in files(&format!("{folder}/blocks")) {
            let s = spec_at(&spec, slot_of(&bytes));
            let value = SignedBeaconBlock::read(&s, &bytes)
                .map_err(|fault| format!("a block can't be read: {fault:?}"))?;
            blocks.push(Block {
                root: value.message.root(&s),
                value,
                is_canonical: false,
                envelope: None,
            });
        }
        blocks.sort_by_key(|block| block.value.message.slot);
        let mut states: Vec<State> = Vec::new();
        for bytes in files(&format!("{folder}/states")) {
            // Past a time and a root.
            let s = spec_at(&spec, number_at(&bytes, 40));
            let value = BeaconState::read(&s, &bytes)
                .map_err(|fault| format!("a state can't be read: {fault:?}"))?;
            states.push(State {
                root: value.root(&s),
                value,
            });
        }
        states.sort_by_key(|state| state.value.slot);
        for bytes in files(&format!("{folder}/envelopes")) {
            for fork in types::FORKS {
                if fork < types::Fork::Gloas {
                    continue;
                }
                let s = spec.at(fork);
                let Ok(value) = SignedExecutionPayloadEnvelope::read(&s, &bytes) else {
                    continue;
                };
                for block in &mut blocks {
                    if block.root == value.message.beacon_block_root {
                        block.envelope = Some(value);
                        break;
                    }
                }
                break;
            }
        }
        // The last block is the head, and what it builds on is canonical.
        let mut next = blocks.last().map(|block| block.root);
        for block in blocks.iter_mut().rev() {
            if Some(block.root) == next {
                block.is_canonical = true;
                next = Some(block.value.message.parent_root);
            }
        }
        let identity = read_identity(folder).unwrap_or(Identity {
            peer_id: String::new(),
            enr: String::new(),
            p2p_addresses: Vec::new(),
            discovery_addresses: Vec::new(),
            metadata: MetaData {
                sequence_number: 0,
                attestation_subnets: [0; 8],
                sync_subnets: 0,
                custody_group_count: 0,
            },
        });
        // The updates are for the end of the chain, so they have its fork.
        let last = blocks.last().map_or(0, |block| block.value.message.slot);
        let s = spec_at(&spec, last);
        let update = |name: &str| fs::read(format!("{folder}/{name}.ssz")).ok();
        let finality = update("finality_update")
            .and_then(|bytes| LightClientFinalityUpdate::read(&s, &bytes).ok());
        let optimistic = update("optimistic_update")
            .and_then(|bytes| LightClientOptimisticUpdate::read(&s, &bytes).ok());
        Ok(Chain {
            spec,
            config,
            identity,
            blocks,
            states,
            finality,
            optimistic,
        })
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.blocks.len(), self.states.len())
    }

    /// What was finalized and justified by the end.
    fn checkpoints(&self) -> Option<(types::Checkpoint, types::Checkpoint)> {
        let state = &self.states.last()?.value;
        Some((
            state.finalized_checkpoint,
            state.current_justified_checkpoint,
        ))
    }

    fn is_final(&self, slot: u64) -> bool {
        match self.checkpoints() {
            Some((finalized, _)) => {
                slot <= finalized.epoch.saturating_mul(self.spec.slots_per_epoch)
            }
            None => false,
        }
    }

    fn place(&self, block: &Block) -> BlockPlace {
        let slot = block.value.message.slot;
        BlockPlace {
            root: block.root,
            slot,
            is_canonical: block.is_canonical,
            is_finalized: block.is_canonical && self.is_final(slot),
            is_optimistic: false,
        }
    }

    /// One event of each topic, about the last block with a vote.
    fn samples(&self) -> Vec<Event> {
        for block in self.blocks.iter().rev() {
            let message = &block.value.message;
            if let Some(attestation) = message.body.attestations.first() {
                let samples = Samples {
                    s: &spec_at(&self.spec, message.slot),
                    root: block.root,
                    block: message,
                    attestation,
                    finality: self.finality.as_ref(),
                    optimistic: self.optimistic.as_ref(),
                };
                return samples.events();
            }
        }
        Vec::new()
    }

    /// The events of one block, after so many others. After the last block come the
    /// samples, and then the first block again.
    pub fn events(&self, count: usize) -> Vec<Event> {
        let mut found = Vec::new();
        let length = self.blocks.len().saturating_add(1);
        let place = count.checked_rem(length).unwrap_or(0);
        let Some(block) = self.blocks.get(place) else {
            return self.samples();
        };
        let message = &block.value.message;
        let s = spec_at(&self.spec, message.slot);
        let bid = &message.body.signed_execution_payload_bid.message;
        let has_bid = s.has(types::Fork::Gloas);
        let about = has_bid.then_some((bid.builder_index, &bid.block_hash));
        found.push(Event::block_gossip(message.slot, &block.root));
        found.push(Event::block(message.slot, &block.root, about, false));
        if let Some(envelope) = &block.envelope {
            let (builder, hash) = (
                envelope.message.builder_index,
                &envelope.message.payload.block_hash,
            );
            for is_optimistic in [None, Some(false)] {
                found.push(Event::execution_payload(
                    message.slot,
                    builder,
                    hash,
                    &block.root,
                    is_optimistic,
                ));
            }
            let available = Event::execution_payload_available(message.slot, &block.root);
            found.push(available);
        }
        found
    }
}

impl beacon_api::Validating for Chain {}

impl beacon_api::Exploring for Chain {}

impl Node for Chain {
    fn spec(&self) -> &Spec {
        &self.spec
    }

    fn config(&self) -> &Json {
        &self.config
    }

    fn version(&self) -> &str {
        "eth-cl-rattle/folder"
    }

    fn identity(&self) -> Identity {
        self.identity.clone()
    }

    fn peers(&self) -> &[Peer] {
        &[]
    }

    fn syncing(&self) -> Syncing {
        let head_slot = match self.blocks.last() {
            Some(block) => block.value.message.slot,
            None => 0,
        };
        Syncing {
            head_slot,
            distance: 0,
            is_syncing: false,
            is_optimistic: false,
            is_execution_offline: false,
        }
    }

    fn genesis(&self) -> Option<Genesis> {
        let state = &self.states.first()?.value;
        Some(Genesis {
            time: state.genesis_time,
            validators_root: state.genesis_validators_root,
        })
    }

    fn find_block(&self, id: &Id) -> Option<BlockPlace> {
        let root = match id {
            Id::Head => self.blocks.last()?.root,
            // Without a root, nothing is final yet but the start.
            Id::Finalized => match self.checkpoints()?.0.root {
                root if root == [0; 32] => return self.find_block(&Id::Genesis),
                root => root,
            },
            Id::Justified => self.checkpoints()?.1.root,
            Id::Root(root) => *root,
            Id::Genesis | Id::Slot(_) => {
                let slot = if let Id::Slot(slot) = id { *slot } else { 0 };
                for block in &self.blocks {
                    if block.is_canonical && block.value.message.slot == slot {
                        return Some(self.place(block));
                    }
                }
                return None;
            }
        };
        for block in &self.blocks {
            if block.root == root {
                return Some(self.place(block));
            }
        }
        None
    }

    fn find_blocks(&self, slot: Option<u64>, parent: Option<&Root>) -> Vec<BlockPlace> {
        let mut found = Vec::new();
        for block in &self.blocks {
            let message = &block.value.message;
            if slot.is_none_or(|slot| slot == message.slot)
                && parent.is_none_or(|parent| *parent == message.parent_root)
            {
                found.push(self.place(block));
            }
        }
        found
    }

    /// As SSZ, like from a database.
    fn block(&self, root: &Root) -> Option<Stored<'_, SignedBeaconBlock>> {
        for block in &self.blocks {
            if block.root == *root {
                let s = spec_at(&self.spec, block.value.message.slot);
                return Some(Stored::Encoded(encode(&s, &block.value)));
            }
        }
        None
    }

    fn envelope(&self, root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)> {
        for block in &self.blocks {
            if block.root == *root {
                return Some((Stored::Value(block.envelope.as_ref()?), false));
            }
        }
        None
    }

    fn find_state(&self, id: &Id) -> Option<StatePlace> {
        let slot = match id {
            Id::Head => self.states.last()?.value.slot,
            Id::Genesis => 0,
            Id::Slot(slot) => *slot,
            Id::Finalized | Id::Justified => {
                let (finalized, justified) = self.checkpoints()?;
                let is_first = *id == Id::Finalized;
                let checkpoint = if is_first { finalized } else { justified };
                checkpoint.epoch.saturating_mul(self.spec.slots_per_epoch)
            }
            // No state has this slot.
            Id::Root(_) => u64::MAX,
        };
        for state in &self.states {
            if state.value.slot == slot || *id == Id::Root(state.root) {
                return Some(StatePlace {
                    root: state.root,
                    slot: state.value.slot,
                    is_finalized: self.is_final(state.value.slot),
                    is_optimistic: false,
                });
            }
        }
        None
    }

    fn state(&self, place: &StatePlace) -> Option<Stored<'_, BeaconState>> {
        for state in &self.states {
            if state.root == place.root {
                return Some(Stored::Value(&state.value));
            }
        }
        None
    }
}
