// What block explorers and others who look at the chain ask of a node, and the operations
// that anyone can hand in.

use crate::node::{BlockPlace, StatePlace};
use crate::validating::Refusal;
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate, LightClientUpdate,
};
use types::network::DataColumnSidecar;
use types::{
    Attestation, AttesterSlashing, Checkpoint, Fork, ProposerSlashing, Root,
    SignedBlsToExecutionChange, SignedVoluntaryExit,
};

/// What someone with some effective balance gets for an epoch who does everything right.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IdealReward {
    pub effective_balance: u64,
    pub head: u64,
    pub target: u64,
    pub source: u64,
    /// Only in Phase 0, as below.
    pub inclusion_delay: Option<u64>,
}

/// What a validator gets for its attestation of an epoch, or loses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AttestationReward {
    pub validator_index: u64,
    pub head: i64,
    pub target: i64,
    pub source: i64,
    pub inclusion_delay: Option<u64>,
    pub inactivity: i64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AttestationRewards {
    pub is_optimistic: bool,
    pub is_finalized: bool,
    pub ideal: Vec<IdealReward>,
    pub each: Vec<AttestationReward>,
}

/// What a proposer gets for the parts of its block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockRewards {
    pub proposer_index: u64,
    pub total: u64,
    pub attestations: u64,
    pub sync_aggregate: u64,
    pub proposer_slashings: u64,
    pub attester_slashings: u64,
}

/// The validators who attest together.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Committee {
    pub index: u64,
    pub slot: u64,
    pub validators: Vec<u64>,
}

/// A block that nothing builds on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Leaf {
    pub root: Root,
    pub slot: u64,
    pub is_optimistic: bool,
    /// Whether it is meant with its payload. Before Gloas, it always is.
    pub is_full: bool,
}

/// What blocks can include, whoever finds it.
#[derive(Clone, PartialEq)]
pub enum Operation {
    AttesterSlashing(AttesterSlashing),
    ProposerSlashing(ProposerSlashing),
    CredentialsChange(SignedBlsToExecutionChange),
}

/// The best update of a period for light clients, with its fork and the digest of the
/// rules at its attested header.
#[derive(Clone, PartialEq)]
pub struct LightUpdate {
    pub fork: Fork,
    pub digest: [u8; 4],
    pub update: LightClientUpdate,
}

/// Which of a block's nodes in the fork choice: from Gloas on, a block has one with its
/// payload and one without, and one above both. Before, there is one, which is full.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PayloadState {
    Pending,
    Empty,
    Full,
}

/// What the execution client says of the payloads up to a node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Validity {
    Valid,
    Invalid,
    Optimistic,
}

/// A node of the fork choice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChoiceNode {
    pub slot: u64,
    pub root: Root,
    pub state: PayloadState,
    /// For a Gloas block's nodes with and without the payload, the block itself.
    pub parent_root: Root,
    /// `None` if the parent isn't in the fork choice any more.
    pub parent_state: Option<PayloadState>,
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
    pub weight: u64,
    pub validity: Validity,
    /// For the nodes of a Gloas block without its payload, that of the parent.
    pub execution_block_hash: Root,
    /// That of the block's own payload, which version 1 shows for all.
    pub block_hash: Root,
    /// Of the payload committee: how many places have voted, how many say that the
    /// payload came in time, and how many that its blobs are there.
    pub payload_votes: u64,
    pub payload_present: u64,
    pub payload_available: u64,
}

/// All that the fork choice knows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ForkChoice {
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
    pub nodes: Vec<ChoiceNode>,
}

/// What a node shows of the chain besides blocks and states. A node can leave out what it
/// doesn't do.
pub trait Exploring {
    /// The rewards for the attestations of an epoch. `None` asks for all validators who had
    /// a duty then. Of those that are named, the others get nothing.
    fn attestation_rewards(
        &mut self,
        _epoch: u64,
        _validators: Option<&[u64]>,
    ) -> Result<AttestationRewards, Refusal> {
        Err(Refusal::Missing)
    }

    fn block_rewards(&mut self, _block: &BlockPlace) -> Result<BlockRewards, Refusal> {
        Err(Refusal::Missing)
    }

    /// What the members of the sync committee get for a block, or lose. Each is there once.
    fn sync_rewards(&mut self, _block: &BlockPlace) -> Result<Vec<(u64, i64)>, Refusal> {
        Err(Refusal::Missing)
    }

    /// All committees of an epoch.
    fn committees(&mut self, _state: &StatePlace, _epoch: u64) -> Result<Vec<Committee>, Refusal> {
        Err(Refusal::Missing)
    }

    /// The validators in the sync committee of an epoch, in its order.
    fn sync_committee(&mut self, _state: &StatePlace, _epoch: u64) -> Result<Vec<u64>, Refusal> {
        Err(Refusal::Missing)
    }

    /// Those who say whether a slot's payload came.
    fn payload_committee(&mut self, _state: &StatePlace, _slot: u64) -> Result<Vec<u64>, Refusal> {
        Err(Refusal::Missing)
    }

    /// The columns of a block's blobs that the node keeps. `None` asks for all of them.
    fn columns(
        &self,
        _block: &BlockPlace,
        _indices: Option<&[u64]>,
    ) -> Result<Vec<DataColumnSidecar>, Refusal> {
        Err(Refusal::Missing)
    }

    /// A block's blobs, or those that some versioned hashes name.
    fn blobs(
        &self,
        _block: &BlockPlace,
        _hashes: Option<&[Root]>,
    ) -> Result<Vec<Vec<u8>>, Refusal> {
        Err(Refusal::Missing)
    }

    fn leaves(&mut self) -> Result<Vec<Leaf>, Refusal> {
        Err(Refusal::Missing)
    }

    /// Votes that blocks can include, and their fork. A slot and a committee can narrow it
    /// down.
    fn pooled_votes(
        &mut self,
        _slot: Option<u64>,
        _committee: Option<u64>,
    ) -> Result<(Fork, Vec<Attestation>), Refusal> {
        Err(Refusal::Missing)
    }

    fn pooled_attester_slashings(&self) -> Result<Vec<AttesterSlashing>, Refusal> {
        Err(Refusal::Missing)
    }

    fn pooled_proposer_slashings(&self) -> Result<Vec<ProposerSlashing>, Refusal> {
        Err(Refusal::Missing)
    }

    fn pooled_exits(&self) -> Result<Vec<SignedVoluntaryExit>, Refusal> {
        Err(Refusal::Missing)
    }

    fn pooled_credentials_changes(&self) -> Result<Vec<SignedBlsToExecutionChange>, Refusal> {
        Err(Refusal::Missing)
    }

    /// Checks an operation, publishes it and keeps it for a block.
    fn take_operation(&mut self, _operation: Operation) -> Result<(), Refusal> {
        Err(Refusal::Missing)
    }

    /// Where a light client can start: at a final block.
    fn light_bootstrap(&mut self, _block: &Root) -> Result<(Fork, LightClientBootstrap), Refusal> {
        Err(Refusal::Missing)
    }

    /// The best updates of some periods in a row, as far as the node has them.
    fn light_updates(&mut self, _start: u64, _count: u64) -> Result<Vec<LightUpdate>, Refusal> {
        Err(Refusal::Missing)
    }

    fn light_finality_update(&mut self) -> Result<(Fork, LightClientFinalityUpdate), Refusal> {
        Err(Refusal::Missing)
    }

    fn light_optimistic_update(&mut self) -> Result<(Fork, LightClientOptimisticUpdate), Refusal> {
        Err(Refusal::Missing)
    }

    fn fork_choice(&mut self) -> Result<ForkChoice, Refusal> {
        Err(Refusal::Missing)
    }
}
