// How large the messages of each topic can get, under the rules of each fork.

use crate::Topic;
use types::light::{LightClientFinalityUpdate, LightClientHeader, LightClientOptimisticUpdate};
use types::network::{
    DataColumnSidecar, PayloadAttestationMessage, SignedAggregateAndProof,
    SignedContributionAndProof, SignedProposerPreferences, SingleAttestation, SyncCommitteeMessage,
};
use types::{
    Attestation, AttesterSlashing, Bits, Capacity, FORKS, Fork, IndexedAttestation,
    ProposerSlashing, Seq, SignedBeaconBlock, SignedBlsToExecutionChange,
    SignedExecutionPayloadBid, SignedVoluntaryExit, Spec, Ssz, encode,
};

/// The most that any message may have.
const MOST: usize = 10 << 20;

/// One element more or less than there may be in a list, or as many.
fn filled<T: Ssz + Clone, C: Capacity>(s: &Spec, item: T, extra: usize) -> Seq<T, C> {
    let most = C::shape(s).limit().unwrap() as usize;
    Seq::new(vec![item; most + extra])
}

fn all_bits<C: Capacity>(s: &Spec, extra: usize) -> Bits<C> {
    // One bit more wouldn't always take another byte.
    Bits::zeros(C::shape(s).limit().unwrap() as usize + 8 * extra)
}

fn vote(s: &Spec, extra: usize) -> Attestation {
    Attestation {
        aggregation_bits: all_bits(s, extra),
        ..Attestation::zero(s)
    }
}

fn slashing(s: &Spec, extra: usize) -> AttesterSlashing {
    let vote = IndexedAttestation {
        attesting_indices: filled(s, 0, extra),
        ..IndexedAttestation::zero(s)
    };
    AttesterSlashing {
        attestation_1: vote.clone(),
        attestation_2: vote,
    }
}

fn header(s: &Spec, extra: usize) -> LightClientHeader {
    let mut header = LightClientHeader::zero(s);
    header.execution.extra_data = filled(s, 0, extra);
    header
}

/// A block of the first two forks, with as many operations as it can have.
fn block(s: &Spec, extra: usize) -> SignedBeaconBlock {
    let mut block = SignedBeaconBlock::zero(s);
    let body = &mut block.message.body;
    body.proposer_slashings = filled(s, ProposerSlashing::zero(s), 0);
    body.attester_slashings = filled(s, slashing(s, 0), 0);
    body.attestations = filled(s, vote(s, 0), 0);
    body.deposits = filled(s, types::Deposit::zero(s), extra);
    body.voluntary_exits = filled(s, SignedVoluntaryExit::zero(s), 0);
    block
}

fn column(s: &Spec, extra: usize) -> DataColumnSidecar {
    let mut sidecar = DataColumnSidecar::zero(s);
    sidecar.column = filled(s, Seq::zero(s), extra);
    sidecar.kzg_commitments = filled(s, [0; 48], 0);
    sidecar.kzg_proofs = filled(s, [0; 48], 0);
    sidecar
}

/// A message, and whether it can be read.
fn sent<T: Ssz>(s: &Spec, message: T) -> (Vec<u8>, bool) {
    let ssz = encode(s, &message);
    let can_be_read = T::read(s, &ssz).is_ok();
    (ssz, can_be_read)
}

/// The largest message of a topic, or one with one element too many.
fn largest(s: &Spec, topic: Topic, extra: usize) -> (Vec<u8>, bool) {
    match topic {
        Topic::Block => sent(s, block(s, extra)),
        Topic::Aggregate => {
            let mut signed = SignedAggregateAndProof::zero(s);
            signed.message.aggregate = vote(s, extra);
            sent(s, signed)
        }
        Topic::Exit => sent(s, SignedVoluntaryExit::zero(s)),
        Topic::ProposerSlashing => sent(s, ProposerSlashing::zero(s)),
        Topic::AttesterSlashing => sent(s, slashing(s, extra)),
        Topic::CredentialsChange => sent(s, SignedBlsToExecutionChange::zero(s)),
        Topic::Contribution => sent(s, SignedContributionAndProof::zero(s)),
        Topic::PayloadVote => sent(s, PayloadAttestationMessage::zero(s)),
        Topic::Bid => {
            let mut signed = SignedExecutionPayloadBid::zero(s);
            signed.message.blob_kzg_commitments = filled(s, [0; 48], extra);
            sent(s, signed)
        }
        Topic::Preferences => sent(s, SignedProposerPreferences::zero(s)),
        Topic::LightFinality => {
            let mut update = LightClientFinalityUpdate::zero(s);
            update.attested_header = header(s, extra);
            update.finalized_header = header(s, 0);
            sent(s, update)
        }
        Topic::LightOptimistic => {
            let mut update = LightClientOptimisticUpdate::zero(s);
            update.attested_header = header(s, extra);
            sent(s, update)
        }
        Topic::Column(_) => sent(s, column(s, extra)),
        Topic::Vote(_) if s.has(Fork::Electra) => sent(s, SingleAttestation::zero(s)),
        Topic::Vote(_) => sent(s, vote(s, extra)),
        Topic::SyncMessage(_) => sent(s, SyncCommitteeMessage::zero(s)),
        Topic::Payload => panic!("payloads have no limit"),
    }
}

const TOPICS: [Topic; 16] = [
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
    Topic::Column(3),
    Topic::Vote(3),
    Topic::SyncMessage(3),
];

/// The limit of each topic is exactly what its largest message has.
#[test]
fn the_largest_messages() {
    for fork in FORKS {
        for s in [Spec::mainnet(fork), Spec::minimal(fork)] {
            for topic in TOPICS {
                let place = format!("{topic:?} in {}", fork.name());
                let most = topic.most_bytes(&s).unwrap_or(usize::MAX);
                // Those with an execution payload, and the many signatures of Izar.
                let is_open = match topic {
                    Topic::Payload => true,
                    Topic::Block => fork >= Fork::Bellatrix,
                    Topic::Aggregate | Topic::AttesterSlashing => fork >= Fork::Izar,
                    _ => false,
                };
                assert_eq!(most > MOST, is_open, "{place}: {most}");
                if is_open {
                    continue;
                }
                let (ssz, can_be_read) = largest(&s, topic, 0);
                assert!(can_be_read && ssz.len() == most, "{place}: {most}");
                // With one element more it is longer, unless it always has the same size.
                let (ssz, can_be_read) = largest(&s, topic, 1);
                assert_eq!(ssz.len() == most, can_be_read, "{place}");
            }
        }
    }
}

#[test]
fn sizes_on_mainnet() {
    for (fork, topic, most) in [
        (Fork::Deneb, Topic::Vote(1), 485),
        (Fork::Deneb, Topic::Aggregate, 693),
        (Fork::Deneb, Topic::AttesterSlashing, 33_232),
        (Fork::Fulu, Topic::Vote(1), 240),
        (Fork::Fulu, Topic::Aggregate, 16_829),
        (Fork::Fulu, Topic::AttesterSlashing, 2_097_616),
        (Fork::Fulu, Topic::SyncMessage(1), 144),
        (Fork::Fulu, Topic::Contribution, 360),
        (Fork::Fulu, Topic::Exit, 112),
        (Fork::Fulu, Topic::ProposerSlashing, 416),
        (Fork::Fulu, Topic::CredentialsChange, 172),
        (Fork::Fulu, Topic::Column(1), 8_782_180),
        (Fork::Gloas, Topic::PayloadVote, 146),
        (Fork::Gloas, Topic::Column(1), 8_585_272),
    ] {
        assert_eq!(
            topic.most_bytes(&Spec::mainnet(fork)),
            Some(most),
            "{topic:?}"
        );
    }
    assert_eq!(Topic::Payload.most_bytes(&Spec::mainnet(Fork::Gloas)), None);
}
