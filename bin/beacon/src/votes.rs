// The messages of gossip of which there are the most: votes for blocks and payloads, and
// signatures of the sync committee.

use crate::chain::read;
use fork_choice::Store;
use gossip::{Gate, Refusal, Topic, Unsettled};
use types::network::{
    PayloadAttestationMessage, SignedAggregateAndProof, SignedContributionAndProof,
    SingleAttestation, SyncCommitteeMessage,
};
use types::{Attestation, AttestationData, Fork, Spec};

/// How many votes wait for the next slot, at most. With a million validators, about as many as
/// the second number vote in a slot, but only a node in all subnets hears each by itself.
const MOST_AGGREGATES: usize = 4096;
const MOST_SINGLE: usize = 1 << 15;

/// Checked votes, which count in fork choice from the slot after theirs on.
pub struct Waiting {
    aggregates: Vec<Attestation>,
    /// Of one validator each. From Izar on, votes aren't put together on their way, so the
    /// newest ones only come like this.
    single: Vec<(AttestationData, u64)>,
}

impl Waiting {
    pub fn new() -> Waiting {
        Waiting {
            aggregates: Vec::new(),
            single: Vec::new(),
        }
    }

    /// Counts the votes of a slot that is over at once, and keeps others until then.
    pub fn add(&mut self, aggregate: Attestation, store: &mut Store) {
        if aggregate.data.slot < store.current_slot() {
            // Its block or its target can be gone by now.
            let _ = store.on_checked_attestation(&aggregate);
        } else if self.aggregates.len() < MOST_AGGREGATES {
            self.aggregates.push(aggregate);
        }
    }

    /// The same for the vote of one validator.
    pub fn add_single(&mut self, vote: &SingleAttestation, store: &mut Store) {
        if vote.data.slot < store.current_slot() {
            let _ = store.on_checked_vote(&vote.data, vote.attester_index);
        } else if self.single.len() < MOST_SINGLE {
            self.single.push((vote.data, vote.attester_index));
        }
    }

    /// Counts the votes of all slots before this one.
    pub fn count(&mut self, store: &mut Store, slot: u64) {
        let aggregates = std::mem::take(&mut self.aggregates);
        for vote in aggregates {
            if vote.data.slot >= slot {
                self.aggregates.push(vote);
            } else {
                // Its block or its target can be gone by now.
                let _ = store.on_checked_attestation(&vote);
            }
        }
        let single = std::mem::take(&mut self.single);
        for (data, attester) in single {
            if data.slot >= slot {
                self.single.push((data, attester));
            } else {
                let _ = store.on_checked_vote(&data, attester);
            }
        }
    }
}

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
