// The messages of gossip of which there are the most: votes for blocks and payloads, and
// signatures of the sync committee.

use crate::chain::read;
use gossip::{Gate, Refusal, Topic, Unsettled};
use types::network::{
    PayloadAttestationMessage, SignedAggregateAndProof, SignedContributionAndProof,
    SingleAttestation, SyncCommitteeMessage,
};
use types::{Attestation, Fork, Spec};

pub enum Vote {
    /// Of one validator, as until Deneb, in the form that aggregates have.
    Early(Attestation, u64),
    One(SingleAttestation, u64),
    Aggregate(SignedAggregateAndProof),
    Sync(SyncCommitteeMessage, u64),
    Contribution(SignedContributionAndProof),
    Payload(PayloadAttestationMessage),
}

impl Vote {
    /// Whether messages of a topic are votes.
    pub fn has_topic(topic: Topic) -> bool {
        matches!(
            topic,
            Topic::Vote(_)
                | Topic::Aggregate
                | Topic::SyncMessage(_)
                | Topic::Contribution
                | Topic::PayloadVote
        )
    }

    /// How many signatures a message of a topic has.
    pub fn signatures_in(topic: Topic) -> usize {
        match topic {
            Topic::Aggregate | Topic::Contribution => 3,
            _ => 1,
        }
    }

    /// `s` has the rules of the message's fork.
    pub fn read(s: &Spec, topic: Topic, data: &[u8]) -> Result<Vote, Refusal> {
        Ok(match topic {
            Topic::Vote(subnet) if s.has(Fork::Electra) => Vote::One(read(s, data)?, subnet),
            Topic::Vote(subnet) => Vote::Early(read(s, data)?, subnet),
            Topic::Aggregate => Vote::Aggregate(read(s, data)?),
            Topic::SyncMessage(subnet) => Vote::Sync(read(s, data)?, subnet),
            Topic::Contribution => Vote::Contribution(read(s, data)?),
            Topic::PayloadVote => Vote::Payload(read(s, data)?),
            _ => return Err(Refusal::Ignore("a message isn't a vote")),
        })
    }

    /// Checks all but whether it's signed.
    pub fn check(&self, gate: &mut Gate) -> Result<Unsettled, Refusal> {
        match self {
            Vote::Early(vote, subnet) => gate.attestation_unsettled(vote, *subnet),
            Vote::One(vote, subnet) => gate.single_attestation_unsettled(vote, *subnet),
            Vote::Aggregate(signed) => gate.aggregate_unsettled(signed),
            Vote::Sync(message, subnet) => gate.sync_message_unsettled(message, *subnet),
            Vote::Contribution(signed) => gate.contribution_unsettled(signed),
            Vote::Payload(message) => gate.payload_attestation_unsettled(message),
        }
    }
}
