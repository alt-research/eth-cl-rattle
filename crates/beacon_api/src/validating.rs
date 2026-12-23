// What validators ask of a node, and what they hand in.

use types::builder::{
    BlindedBeaconBlock, BuilderEntry, BuilderPreferencesEntry, SignedBlindedBeaconBlock,
    SignedValidatorRegistration,
};
use types::network::{PayloadAttestationMessage, SignedProposerPreferences};
use types::network::{SignedAggregateAndProof, SignedContributionAndProof, SingleAttestation};
use types::network::{SyncCommitteeContribution, SyncCommitteeMessage};
use types::{
    Address, Attestation, AttestationData, BeaconBlock, ExecutionPayloadEnvelope, Fork,
    PayloadAttestation, PayloadAttestationData, Pubkey, Root, Signature, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedVoluntaryExit,
};

/// Why a node doesn't do what it's asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// What was asked makes no sense (400).
    Bad(String),
    /// The node doesn't have it (404).
    Unknown(String),
    /// Something went wrong here (500).
    Failed(String),
    /// This node doesn't do that at all (501).
    Missing,
    /// The node is behind the chain, so that its answer would be wrong (503).
    Behind,
    /// The node is at it, and waits for others, such as builders. The same request is asked
    /// again with this ticket in a later round, so that the chain goes on meanwhile.
    Later(u64),
}

/// Duties, and the block that they depend on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Duties<T> {
    /// They change if this block isn't in the chain any more.
    pub dependent_root: Root,
    pub is_optimistic: bool,
    pub list: Vec<T>,
}

/// One vote that someone has to give.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VoteDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub committee_index: u64,
    pub committee_length: u64,
    pub committees_at_slot: u64,
    /// The validator's place in the committee.
    pub position: u64,
    pub slot: u64,
}

/// One block that someone has to make.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
}

/// A place, or some, in a sync committee.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub positions: Vec<u64>,
}

/// A slot in which someone has to say whether the block's payload is there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PayloadDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
}

/// A committee that a validator will vote in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CommitteeWish {
    pub validator_index: u64,
    pub committee_index: u64,
    pub committees_at_slot: u64,
    pub slot: u64,
    /// Whether the validator puts the committee's votes together, so that the node has to
    /// hear them all.
    pub is_aggregator: bool,
}

/// The places of a validator in a sync committee.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncWish {
    pub validator_index: u64,
    pub positions: Vec<u64>,
    /// The first epoch in which it doesn't matter any more.
    pub until_epoch: u64,
}

/// A block that isn't signed yet, and its blobs.
#[derive(Clone, PartialEq)]
pub struct NewBlock {
    pub fork: Fork,
    pub block: BeaconBlock,
    pub proofs: Vec<Pubkey>,
    pub blobs: Vec<Vec<u8>>,
    /// What the fee recipient gets, in wei, with the highest byte first.
    pub payload_value: [u8; 32],
    /// The payload, which is signed on its own. From Gloas on.
    pub envelope: Option<ExecutionPayloadEnvelope>,
    /// The same block with only the header of a builder's payload, up to Fulu. If it is
    /// there, it is what the validator signs, and `block` and the blobs are left out.
    pub blinded: Option<BlindedBeaconBlock>,
    /// From Gloas on, the address of the builder whose bid the block takes, if the node asked
    /// it itself. The validator client names it again when it hands in the signed block.
    pub builder_url: Option<String>,
}

/// What a validator wants of builders for a block.
#[derive(Clone, PartialEq)]
pub struct Wishes {
    /// How much a builder's payload counts against the node's own, in percent: 0 for never
    /// a builder's, `u64::MAX` for one whenever possible.
    pub boost_factor: u64,
    /// The least that a builder has to pay, in Gwei, from Gloas on.
    pub min_bid: u64,
    /// The builders that the node asks itself, from Gloas on, each with what the proposer
    /// signed for it. Those that can't be read are left out.
    pub builders: Vec<BuilderEntry>,
    /// The node's number for this request, if it said before that the block comes later.
    pub ticket: Option<u64>,
}

impl Wishes {
    /// What the Beacon API says when a validator doesn't say anything.
    pub fn none() -> Wishes {
        Wishes {
            boost_factor: 100,
            min_bid: 0,
            builders: Vec::new(),
            ticket: None,
        }
    }
}

/// A signed blinded block, up to Fulu.
#[derive(Clone, PartialEq)]
pub struct SignedBlinded {
    pub fork: Fork,
    pub signed: SignedBlindedBeaconBlock,
}

/// A signed block and its blobs.
#[derive(Clone, PartialEq)]
pub struct SignedContents {
    pub fork: Fork,
    pub signed: SignedBeaconBlock,
    pub proofs: Vec<Pubkey>,
    pub blobs: Vec<Vec<u8>>,
}

/// A signed payload.
#[derive(Clone, PartialEq)]
pub struct SignedEnvelope {
    pub fork: Fork,
    pub signed: SignedExecutionPayloadEnvelope,
    /// The proofs and the blobs. `None` if the node that made the block shall have them.
    pub blobs: Option<(Vec<Pubkey>, Vec<Vec<u8>>)>,
}

/// What a validator has signed besides blocks and payloads.
#[derive(Clone, PartialEq)]
pub enum Handed {
    Vote(SingleAttestation),
    Aggregate(SignedAggregateAndProof),
    SyncMessage(SyncCommitteeMessage),
    Contribution(SignedContributionAndProof),
    Exit(SignedVoluntaryExit),
    PayloadVote(PayloadAttestationMessage),
    Preferences(SignedProposerPreferences),
    Bid(SignedExecutionPayloadBid),
}

/// What has to be checked of a block or a payload before it is published.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// What every node checks before it hands one on.
    Gossip,
    /// All that can be checked without an execution client.
    Consensus,
    /// Also that the proposer hasn't signed another block of the slot, as far as is known.
    ConsensusAndEquivocation,
}

/// What a node does for validators. A node that serves none leaves all of this out.
pub trait Validating {
    fn vote_duties(&mut self, _epoch: u64, _indices: &[u64]) -> Result<Duties<VoteDuty>, Refusal> {
        Err(Refusal::Missing)
    }

    /// Those of all validators. The root in version 2 is the one that the votes' duties of
    /// the epoch depend on. In version 1, it is a later one before Fulu.
    fn block_duties(&mut self, _epoch: u64, _version: u8) -> Result<Duties<BlockDuty>, Refusal> {
        Err(Refusal::Missing)
    }

    /// They depend on no block that matters.
    fn sync_duties(&mut self, _epoch: u64, _indices: &[u64]) -> Result<Duties<SyncDuty>, Refusal> {
        Err(Refusal::Missing)
    }

    /// The places in the payload committees, from Gloas on.
    fn payload_duties(
        &mut self,
        _epoch: u64,
        _indices: &[u64],
    ) -> Result<Duties<PayloadDuty>, Refusal> {
        Err(Refusal::Missing)
    }

    /// What the payload committee of a slot should say now. `None` if there is no block to
    /// say it of, and then nobody signs anything.
    fn payload_data(&mut self, _slot: u64) -> Result<Option<PayloadAttestationData>, Refusal> {
        Err(Refusal::Missing)
    }

    /// What payload committees have said, of one slot or of all that are known.
    fn payload_votes(&mut self, _slot: Option<u64>) -> Result<Vec<PayloadAttestation>, Refusal> {
        Err(Refusal::Missing)
    }

    /// What proposers want from builders, for one slot, one dependent root, or all.
    fn preferences(
        &mut self,
        _slot: Option<u64>,
        _dependent_root: Option<&Root>,
    ) -> Result<Vec<SignedProposerPreferences>, Refusal> {
        Err(Refusal::Missing)
    }

    /// The payload of a block that was made here, to sign it.
    fn new_envelope(
        &mut self,
        _slot: u64,
        _block_root: &Root,
    ) -> Result<ExecutionPayloadEnvelope, Refusal> {
        Err(Refusal::Missing)
    }

    /// Publishes a payload. `false` is as with `take_block`.
    fn take_envelope(&mut self, _envelope: SignedEnvelope, _level: Level) -> Result<bool, Refusal> {
        Err(Refusal::Missing)
    }

    /// What a committee should vote for.
    fn vote_data(&mut self, _slot: u64, _committee: u64) -> Result<AttestationData, Refusal> {
        Err(Refusal::Missing)
    }

    /// The most votes for some data that are known, put together.
    fn aggregate(
        &mut self,
        _data_root: &Root,
        _slot: u64,
        _committee: u64,
    ) -> Result<(Fork, Attestation), Refusal> {
        Err(Refusal::Missing)
    }

    fn contribution(
        &mut self,
        _slot: u64,
        _subcommittee: u64,
        _block_root: &Root,
    ) -> Result<SyncCommitteeContribution, Refusal> {
        Err(Refusal::Missing)
    }

    fn new_block(
        &mut self,
        _slot: u64,
        _randao: &Signature,
        _graffiti: &Root,
        _wishes: &Wishes,
    ) -> Result<NewBlock, Refusal> {
        Err(Refusal::Missing)
    }

    /// Publishes a block whose payload a builder has, which the builder gives or publishes
    /// itself. `false` is as with `take_block`.
    fn take_blinded(&mut self, _blinded: SignedBlinded, _level: Level) -> Result<bool, Refusal> {
        Err(Refusal::Missing)
    }

    /// Submits proposers' preferences to builders, from Gloas on: each entry to the builder at
    /// its address, or why it can't be read. Gives those that failed, by their places in the
    /// list, and why. While builders are still answering, this is `Refusal::Later`, and the
    /// answer comes from `preferences_submitted`.
    fn submit_preferences(
        &mut self,
        _fork: Fork,
        _entries: Vec<Result<BuilderPreferencesEntry, String>>,
    ) -> Result<Vec<(u64, String)>, Refusal> {
        Err(Refusal::Missing)
    }

    /// The same for a ticket of `Refusal::Later`.
    fn preferences_submitted(&mut self, _ticket: u64) -> Result<Vec<(u64, String)>, Refusal> {
        Err(Refusal::Missing)
    }

    /// Tells builders who gets the fees of some validators' blocks. A node without builders
    /// has nobody to tell.
    fn register(&mut self, _registrations: &[SignedValidatorRegistration]) -> Result<(), Refusal> {
        Ok(())
    }

    /// Publishes a block. `false` says that it went out, but that this node can't use it
    /// (202).
    /// Hands a block that a validator client published, and that takes a builder's bid, to
    /// that builder, from Gloas on: at `url` if the client named one, as `Eth-Builder-Url`
    /// does, or else the builder that the node asked for the bid. Nothing waits for it.
    fn hand_to_builder(&mut self, _signed: &SignedBeaconBlock, _url: Option<&str>) {}

    fn take_block(&mut self, _contents: SignedContents, _level: Level) -> Result<bool, Refusal> {
        Err(Refusal::Missing)
    }

    /// Checks something, publishes it and uses it.
    fn take(&mut self, _handed: Handed) -> Result<(), Refusal> {
        Err(Refusal::Missing)
    }

    fn join_committees(&mut self, _wishes: &[CommitteeWish]) -> Result<(), Refusal> {
        Err(Refusal::Missing)
    }

    fn join_sync_committees(&mut self, _wishes: &[SyncWish]) -> Result<(), Refusal> {
        Err(Refusal::Missing)
    }

    /// Who gets the fees of the blocks of some validators.
    fn prepare(&mut self, _recipients: &[(u64, Address)]) -> Result<(), Refusal> {
        Err(Refusal::Missing)
    }

    /// Whether validators were seen at work in an epoch, in the order of `indices`.
    fn liveness(&mut self, _epoch: u64, _indices: &[u64]) -> Result<Vec<bool>, Refusal> {
        Err(Refusal::Missing)
    }
}
