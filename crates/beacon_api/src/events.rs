// Server-sent events.

use crate::text::{Object, put};
use crate::values::{ToJson, put_list, to_json};
use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::network::{
    PayloadAttestationMessage, SignedContributionAndProof, SignedProposerPreferences,
    SingleAttestation,
};
use types::{
    Address, Attestation, AttesterSlashing, Checkpoint, Fork, ProposerSlashing, Root,
    SignedBlsToExecutionChange, SignedExecutionPayloadBid, SignedVoluntaryExit, Spec, Withdrawal,
};

/// Declares the topics with their names.
macro_rules! topics {
    ($($topic:ident $name:literal,)*) => {
        /// What an event is about.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Topic {
            $($topic,)*
        }

        impl Topic {
            pub fn name(&self) -> &'static str {
                match self {
                    $(Topic::$topic => $name,)*
                }
            }

            pub fn from_name(name: &str) -> Option<Topic> {
                match name {
                    $($name => Some(Topic::$topic),)*
                    _ => None,
                }
            }
        }
    };
}

topics! {
    Head "head",
    HeadV2 "head_v2",
    Block "block",
    BlockGossip "block_gossip",
    Attestation "attestation",
    SingleAttestation "single_attestation",
    VoluntaryExit "voluntary_exit",
    BlsToExecutionChange "bls_to_execution_change",
    ProposerSlashing "proposer_slashing",
    AttesterSlashing "attester_slashing",
    FinalizedCheckpoint "finalized_checkpoint",
    ChainReorg "chain_reorg",
    ContributionAndProof "contribution_and_proof",
    LightClientFinalityUpdate "light_client_finality_update",
    LightClientOptimisticUpdate "light_client_optimistic_update",
    PayloadAttributes "payload_attributes",
    DataColumnSidecar "data_column_sidecar",
    ExecutionPayload "execution_payload",
    ExecutionPayloadGossip "execution_payload_gossip",
    ExecutionPayloadAvailable "execution_payload_available",
    ExecutionPayloadBid "execution_payload_bid",
    PayloadAttestationMessage "payload_attestation_message",
    FastConfirmation "fast_confirmation",
    ProposerPreferences "proposer_preferences",
}

impl Topic {
    /// Its bit in `Topics`.
    fn bit(&self) -> u32 {
        1u32.checked_shl(*self as u32).unwrap_or(0)
    }
}

/// Some of the topics, such as those that a client asked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Topics {
    bits: u32,
}

impl Topics {
    /// Reads their names. The error is the first that isn't one, and it is empty
    /// if there are no names.
    pub(crate) fn parse(names: &[&str]) -> Result<Topics, String> {
        let mut topics = Topics::default();
        for name in names {
            let Some(topic) = Topic::from_name(name) else {
                return Err(name.to_string());
            };
            topics.add(topic);
        }
        if topics == Topics::default() {
            return Err(String::new());
        }
        Ok(topics)
    }

    pub fn has(&self, topic: Topic) -> bool {
        self.bits & topic.bit() != 0
    }

    pub fn add(&mut self, topic: Topic) {
        self.bits |= topic.bit();
    }

    pub fn join(&mut self, others: Topics) {
        self.bits |= others.bits;
    }

    /// Whether some topic is in both.
    pub fn meets(&self, others: Topics) -> bool {
        self.bits & others.bits != 0
    }
}

/// A new head of the chain.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct HeadChange {
    pub slot: u64,
    pub block: Root,
    pub state: Root,
    /// Whether the head is the first one in its epoch.
    pub is_epoch_transition: bool,
    /// The last block before the epoch before the head's.
    pub previous_dependent_root: Root,
    /// The last block before the head's epoch.
    pub current_dependent_root: Root,
    pub is_optimistic: bool,
    /// Whether the head is the block with its payload. Before Gloas, that is
    /// always so.
    pub is_full: bool,
}

/// The head moved to another branch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reorg {
    pub slot: u64,
    pub depth: u64,
    pub old_block: Root,
    pub new_block: Root,
    pub old_state: Root,
    pub new_state: Root,
    pub epoch: u64,
    pub is_optimistic: bool,
}

/// What the payload for a slot is built from. Most of it is what the execution client is told.
#[derive(Clone, Copy)]
pub struct NextPayload<'a> {
    pub slot: u64,
    pub proposer: u64,
    /// The block that this one builds on.
    pub parent_root: Root,
    /// The number of the payload before, up to Fulu.
    pub parent_number: u64,
    pub parent_hash: Root,
    /// The payloads that are safe and final, from Gloas on.
    pub safe_hash: Root,
    pub finalized_hash: Root,
    /// When the slot starts, in seconds.
    pub timestamp: u64,
    pub prev_randao: Root,
    pub fee_recipient: Address,
    /// From Capella on.
    pub withdrawals: &'a [Withdrawal],
    /// From Gloas on.
    pub target_gas_limit: u64,
}

/// An event in the form in which all who asked for its topic get it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Event {
    topic: Topic,
    bytes: Vec<u8>,
}

impl Event {
    /// An event with its data as JSON on one line. The functions below make them.
    pub fn new(topic: Topic, json: &[u8]) -> Event {
        let mut bytes = Vec::new();
        put(&mut bytes, "event: ");
        put(&mut bytes, topic.name());
        put(&mut bytes, "\ndata: ");
        bytes.extend_from_slice(json);
        put(&mut bytes, "\n\n");
        Event { topic, bytes }
    }

    pub fn topic(&self) -> Topic {
        self.topic
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// An event with a value and nothing else.
    fn plain<T: ToJson>(topic: Topic, s: &Spec, value: &T) -> Event {
        Event::new(topic, &to_json(s, value))
    }

    /// An event that names the fork of its value.
    fn versioned<T: ToJson>(topic: Topic, s: &Spec, value: &T) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.text(&mut out, "version", s.fork.name());
        object.name(&mut out, "data");
        value.put_json(s, &mut out);
        object.close(&mut out);
        Event::new(topic, &out)
    }

    pub fn head(head: &HeadChange) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", head.slot);
        object.hex(&mut out, "block", &head.block);
        object.hex(&mut out, "state", &head.state);
        object.bool(&mut out, "epoch_transition", head.is_epoch_transition);
        let (previous, current) = (&head.previous_dependent_root, &head.current_dependent_root);
        object.hex(&mut out, "previous_duty_dependent_root", previous);
        object.hex(&mut out, "current_duty_dependent_root", current);
        object.bool(&mut out, "execution_optimistic", head.is_optimistic);
        object.close(&mut out);
        Event::new(Topic::Head, &out)
    }

    /// What replaces `head`. The fork is that of the head's slot.
    pub fn head_v2(fork: Fork, head: &HeadChange) -> Event {
        let mut out = Vec::new();
        let mut outer = Object::open(&mut out);
        outer.text(&mut out, "version", fork.name());
        outer.name(&mut out, "data");
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", head.slot);
        object.hex(&mut out, "block", &head.block);
        object.hex(&mut out, "state", &head.state);
        let status = if head.is_full { "full" } else { "empty" };
        object.text(&mut out, "payload_status", status);
        object.bool(&mut out, "epoch_transition", head.is_epoch_transition);
        let (current, next) = (&head.previous_dependent_root, &head.current_dependent_root);
        object.hex(&mut out, "current_epoch_dependent_root", current);
        object.hex(&mut out, "next_epoch_dependent_root", next);
        object.bool(&mut out, "execution_optimistic", head.is_optimistic);
        object.close(&mut out);
        outer.close(&mut out);
        Event::new(Topic::HeadV2, &out)
    }

    /// A block in fork choice. From Gloas on, its bid names a builder and the hash
    /// of a payload.
    pub fn block(slot: u64, root: &Root, bid: Option<(u64, &Root)>, is_optimistic: bool) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", slot);
        object.hex(&mut out, "block", root);
        object.bool(&mut out, "execution_optimistic", is_optimistic);
        if let Some((builder, hash)) = bid {
            object.number(&mut out, "builder_index", builder);
            object.hex(&mut out, "block_hash", hash);
        }
        object.close(&mut out);
        Event::new(Topic::Block, &out)
    }

    pub fn block_gossip(slot: u64, root: &Root) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", slot);
        object.hex(&mut out, "block", root);
        object.close(&mut out);
        Event::new(Topic::BlockGossip, &out)
    }

    pub fn finalized_checkpoint(
        checkpoint: &Checkpoint,
        state: &Root,
        is_optimistic: bool,
    ) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.hex(&mut out, "block", &checkpoint.root);
        object.hex(&mut out, "state", state);
        object.number(&mut out, "epoch", checkpoint.epoch);
        object.bool(&mut out, "execution_optimistic", is_optimistic);
        object.close(&mut out);
        Event::new(Topic::FinalizedCheckpoint, &out)
    }

    pub fn chain_reorg(reorg: &Reorg) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", reorg.slot);
        object.number(&mut out, "depth", reorg.depth);
        object.hex(&mut out, "old_head_block", &reorg.old_block);
        object.hex(&mut out, "new_head_block", &reorg.new_block);
        object.hex(&mut out, "old_head_state", &reorg.old_state);
        object.hex(&mut out, "new_head_state", &reorg.new_state);
        object.number(&mut out, "epoch", reorg.epoch);
        object.bool(&mut out, "execution_optimistic", reorg.is_optimistic);
        object.close(&mut out);
        Event::new(Topic::ChainReorg, &out)
    }

    /// The attributes of a payload that is to be built. `s` has the rules of its slot.
    pub fn payload_attributes(s: &Spec, next: &NextPayload) -> Event {
        let mut out = Vec::new();
        let mut outer = Object::open(&mut out);
        outer.text(&mut out, "version", s.fork.name());
        outer.name(&mut out, "data");
        let mut object = Object::open(&mut out);
        object.number(&mut out, "proposer_index", next.proposer);
        object.number(&mut out, "proposal_slot", next.slot);
        object.hex(&mut out, "parent_block_root", &next.parent_root);
        if !s.has(Fork::Gloas) {
            object.number(&mut out, "parent_block_number", next.parent_number);
        }
        object.hex(&mut out, "parent_block_hash", &next.parent_hash);
        if s.has(Fork::Gloas) {
            object.hex(&mut out, "safe_block_hash", &next.safe_hash);
            object.hex(&mut out, "finalized_block_hash", &next.finalized_hash);
        }
        object.name(&mut out, "payload_attributes");
        let mut inner = Object::open(&mut out);
        inner.number(&mut out, "timestamp", next.timestamp);
        inner.hex(&mut out, "prev_randao", &next.prev_randao);
        inner.hex(&mut out, "suggested_fee_recipient", &next.fee_recipient);
        if s.has(Fork::Capella) {
            inner.name(&mut out, "withdrawals");
            put_list(next.withdrawals, s, &mut out);
        }
        if s.has(Fork::Deneb) {
            inner.hex(&mut out, "parent_beacon_block_root", &next.parent_root);
        }
        if s.has(Fork::Gloas) {
            inner.number(&mut out, "slot_number", next.slot);
            inner.number(&mut out, "target_gas_limit", next.target_gas_limit);
        }
        inner.close(&mut out);
        object.close(&mut out);
        outer.close(&mut out);
        Event::new(Topic::PayloadAttributes, &out)
    }

    pub fn data_column_sidecar(slot: u64, block: &Root, index: u64) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.hex(&mut out, "block_root", block);
        object.number(&mut out, "index", index);
        object.number(&mut out, "slot", slot);
        object.close(&mut out);
        Event::new(Topic::DataColumnSidecar, &out)
    }

    /// The payload of a block. `is_optimistic` is only for payloads in fork choice,
    /// and `None` for one that has just passed the gossip checks.
    pub fn execution_payload(
        slot: u64,
        builder: u64,
        hash: &Root,
        block: &Root,
        is_optimistic: Option<bool>,
    ) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", slot);
        object.number(&mut out, "builder_index", builder);
        object.hex(&mut out, "block_hash", hash);
        object.hex(&mut out, "block_root", block);
        let topic = match is_optimistic {
            Some(is_optimistic) => {
                object.bool(&mut out, "execution_optimistic", is_optimistic);
                Topic::ExecutionPayload
            }
            None => Topic::ExecutionPayloadGossip,
        };
        object.close(&mut out);
        Event::new(topic, &out)
    }

    pub fn execution_payload_available(slot: u64, block: &Root) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.number(&mut out, "slot", slot);
        object.hex(&mut out, "block_root", block);
        object.close(&mut out);
        Event::new(Topic::ExecutionPayloadAvailable, &out)
    }

    pub fn fast_confirmation(slot: u64, block: &Root, current_slot: u64) -> Event {
        let mut out = Vec::new();
        let mut object = Object::open(&mut out);
        object.hex(&mut out, "block", block);
        object.number(&mut out, "slot", slot);
        object.number(&mut out, "current_slot", current_slot);
        object.close(&mut out);
        Event::new(Topic::FastConfirmation, &out)
    }

    pub fn attestation(s: &Spec, value: &Attestation) -> Event {
        Event::plain(Topic::Attestation, s, value)
    }

    pub fn single_attestation(s: &Spec, value: &SingleAttestation) -> Event {
        Event::plain(Topic::SingleAttestation, s, value)
    }

    pub fn voluntary_exit(s: &Spec, value: &SignedVoluntaryExit) -> Event {
        Event::plain(Topic::VoluntaryExit, s, value)
    }

    pub fn bls_to_execution_change(s: &Spec, value: &SignedBlsToExecutionChange) -> Event {
        Event::plain(Topic::BlsToExecutionChange, s, value)
    }

    pub fn proposer_slashing(s: &Spec, value: &ProposerSlashing) -> Event {
        Event::plain(Topic::ProposerSlashing, s, value)
    }

    pub fn attester_slashing(s: &Spec, value: &AttesterSlashing) -> Event {
        Event::plain(Topic::AttesterSlashing, s, value)
    }

    pub fn contribution_and_proof(s: &Spec, value: &SignedContributionAndProof) -> Event {
        Event::plain(Topic::ContributionAndProof, s, value)
    }

    pub fn light_client_finality_update(s: &Spec, value: &LightClientFinalityUpdate) -> Event {
        Event::versioned(Topic::LightClientFinalityUpdate, s, value)
    }

    pub fn light_client_optimistic_update(s: &Spec, value: &LightClientOptimisticUpdate) -> Event {
        Event::versioned(Topic::LightClientOptimisticUpdate, s, value)
    }

    pub fn execution_payload_bid(s: &Spec, value: &SignedExecutionPayloadBid) -> Event {
        Event::versioned(Topic::ExecutionPayloadBid, s, value)
    }

    pub fn payload_attestation_message(s: &Spec, value: &PayloadAttestationMessage) -> Event {
        Event::versioned(Topic::PayloadAttestationMessage, s, value)
    }

    pub fn proposer_preferences(s: &Spec, value: &SignedProposerPreferences) -> Event {
        Event::versioned(Topic::ProposerPreferences, s, value)
    }
}
