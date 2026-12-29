// The topics of the beacon chain, such as `/eth2/6a95a1a9/beacon_block/ssz_snappy`. The
// eight digits name the fork, so that each has its own.

use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::network::{
    DataColumnSidecar, PayloadAttestationMessage, SignedAggregateAndProof,
    SignedContributionAndProof, SignedProposerPreferences, SingleAttestation, SyncCommitteeMessage,
};
use types::{
    Attestation, AttesterSlashing, Fork, ProposerSlashing, SignedBeaconBlock,
    SignedBlsToExecutionChange, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
    SignedVoluntaryExit, Spec, Ssz,
};

/// What a topic is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Topic {
    Block,
    Aggregate,
    Exit,
    ProposerSlashing,
    AttesterSlashing,
    CredentialsChange,
    Contribution,
    /// From Gloas on, a payload in its envelope, apart from its block.
    Payload,
    /// Whether a member of the payload committee saw the payload in time.
    PayloadVote,
    /// What a builder pays for having its payload in a block.
    Bid,
    /// What a proposer wants from builders.
    Preferences,
    /// The latest header that the sync committee signed, for light clients, and what was
    /// final then.
    LightFinality,
    LightOptimistic,
    /// The columns of one subnet.
    Column(u64),
    /// The single votes of one subnet.
    Vote(u64),
    /// The signatures of a part of the sync committee.
    SyncMessage(u64),
}

/// All topics that have no subnets.
const SINGLE: [Topic; 13] = [
    Topic::Block,
    Topic::Aggregate,
    Topic::Exit,
    Topic::ProposerSlashing,
    Topic::AttesterSlashing,
    Topic::CredentialsChange,
    Topic::Contribution,
    Topic::Payload,
    Topic::PayloadVote,
    Topic::Bid,
    Topic::Preferences,
    Topic::LightFinality,
    Topic::LightOptimistic,
];

const COLUMN: &str = "data_column_sidecar_";
const VOTE: &str = "beacon_attestation_";
const SYNC_MESSAGE: &str = "sync_committee_";
const DIGITS: &[u8; 16] = b"0123456789abcdef";

impl Topic {
    fn word(self) -> &'static str {
        match self {
            Topic::Block => "beacon_block",
            Topic::Aggregate => "beacon_aggregate_and_proof",
            Topic::Exit => "voluntary_exit",
            Topic::ProposerSlashing => "proposer_slashing",
            Topic::AttesterSlashing => "attester_slashing",
            Topic::CredentialsChange => "bls_to_execution_change",
            Topic::Contribution => "sync_committee_contribution_and_proof",
            Topic::Payload => "execution_payload",
            Topic::PayloadVote => "payload_attestation_message",
            Topic::Bid => "execution_payload_bid",
            Topic::Preferences => "proposer_preferences",
            Topic::LightFinality => "light_client_finality_update",
            Topic::LightOptimistic => "light_client_optimistic_update",
            Topic::Column(_) => COLUMN,
            Topic::Vote(_) => VOTE,
            Topic::SyncMessage(_) => SYNC_MESSAGE,
        }
    }

    /// The name on the network, under the rules that a digest stands for.
    pub fn name(self, digest: [u8; 4]) -> Vec<u8> {
        let mut out = b"/eth2/".to_vec();
        for byte in digest {
            for digit in [byte >> 4, byte & 15] {
                if let Some(digit) = DIGITS.get(digit as usize) {
                    out.push(*digit);
                }
            }
        }
        out.push(b'/');
        out.extend_from_slice(self.word().as_bytes());
        match self {
            Topic::Column(subnet) | Topic::Vote(subnet) | Topic::SyncMessage(subnet) => {
                put_number(&mut out, subnet)
            }
            _ => {}
        }
        out.extend_from_slice(b"/ssz_snappy");
        out
    }

    /// The most bytes of SSZ that a message can have under these rules, if its type has a limit.
    /// A longer one can't be read.
    pub fn most_bytes(self, s: &Spec) -> Option<usize> {
        match self {
            Topic::Block => SignedBeaconBlock::most_bytes(s),
            Topic::Aggregate => SignedAggregateAndProof::most_bytes(s),
            Topic::Exit => SignedVoluntaryExit::most_bytes(s),
            Topic::ProposerSlashing => ProposerSlashing::most_bytes(s),
            Topic::AttesterSlashing => AttesterSlashing::most_bytes(s),
            Topic::CredentialsChange => SignedBlsToExecutionChange::most_bytes(s),
            Topic::Contribution => SignedContributionAndProof::most_bytes(s),
            Topic::Payload => SignedExecutionPayloadEnvelope::most_bytes(s),
            Topic::PayloadVote => PayloadAttestationMessage::most_bytes(s),
            Topic::Bid => SignedExecutionPayloadBid::most_bytes(s),
            Topic::Preferences => SignedProposerPreferences::most_bytes(s),
            Topic::LightFinality => LightClientFinalityUpdate::most_bytes(s),
            Topic::LightOptimistic => LightClientOptimisticUpdate::most_bytes(s),
            Topic::Column(_) => DataColumnSidecar::most_bytes(s),
            Topic::Vote(_) => {
                if s.has(Fork::Electra) {
                    SingleAttestation::most_bytes(s)
                } else {
                    Attestation::most_bytes(s)
                }
            }
            Topic::SyncMessage(_) => SyncCommitteeMessage::most_bytes(s),
        }
    }

    /// The digest and the topic of a name.
    pub fn read(name: &[u8]) -> Option<([u8; 4], Topic)> {
        let rest = name.strip_prefix(b"/eth2/")?;
        let digits = rest.first_chunk::<8>()?;
        let mut digest = [0; 4];
        for (byte, pair) in digest.iter_mut().zip(digits.chunks(2)) {
            for digit in pair {
                *byte = *byte << 4 | digit_value(*digit)?;
            }
        }
        let word = rest
            .get(8..)?
            .strip_prefix(b"/")?
            .strip_suffix(b"/ssz_snappy")?;
        for topic in SINGLE {
            if topic.word().as_bytes() == word {
                return Some((digest, topic));
            }
        }
        let topic = if let Some(digits) = word.strip_prefix(COLUMN.as_bytes()) {
            Topic::Column(read_number(digits)?)
        } else if let Some(digits) = word.strip_prefix(VOTE.as_bytes()) {
            Topic::Vote(read_number(digits)?)
        } else {
            Topic::SyncMessage(read_number(word.strip_prefix(SYNC_MESSAGE.as_bytes())?)?)
        };
        Some((digest, topic))
    }
}

fn digit_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn put_number(out: &mut Vec<u8>, number: u64) {
    let mut digits = Vec::new();
    let mut left = number;
    // No number has more digits.
    for _ in 0..20 {
        digits.push(b'0' + (left % 10) as u8);
        left /= 10;
        if left == 0 {
            break;
        }
    }
    digits.reverse();
    out.extend_from_slice(&digits);
}

/// Reads a number of up to four digits, in the one way to write it.
fn read_number(digits: &[u8]) -> Option<u64> {
    let is_padded = digits.len() > 1 && digits.first() == Some(&b'0');
    if digits.is_empty() || digits.len() > 4 || is_padded {
        return None;
    }
    let mut number = 0u64;
    for digit in digits {
        match digit {
            b'0'..=b'9' => {
                number = number
                    .saturating_mul(10)
                    .saturating_add((*digit - b'0') as u64)
            }
            _ => return None,
        }
    }
    Some(number)
}
