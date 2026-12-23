// What a validator signs.
//
// Two kinds of messages can get a validator slashed: blocks and votes. Their roots come as a
// `Promise`, which slashing protection has to have on the disk before anyone signs it. The
// roots of all others come as `Harmless`, which only this file can make. So a program that
// signs nothing but these two types can't sign a vote or a block by mistake.
//
// A remote signer wants the message itself, and not only its root, so each comes with a
// `Message` too. The signer's signature is checked against the root that is made here, so a
// `Message` that isn't the root's can't get anything else signed.

use hashes::sha256;
use slashing_protection::Pubkey;
use transition::constants::{
    DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER,
    DOMAIN_BEACON_PROPOSER, DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_PROPOSER_PREFERENCES,
    DOMAIN_PTC_ATTESTER, DOMAIN_RANDAO, DOMAIN_SELECTION_PROOF, DOMAIN_SYNC_COMMITTEE,
    DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
};
use transition::signing::{domain, signing_root};
use types::builder::{
    BlindedBeaconBlock, BuilderRequestAuth, DOMAIN_BUILDER_REQUEST_AUTH, ValidatorRegistration,
};
use types::network::{
    AggregateAndProof, ContributionAndProof, ProposerPreferences, SyncAggregatorSelectionData,
};
use types::{
    AttestationData, BeaconBlock, BeaconBlockHeader, ExecutionPayloadEnvelope, Fork,
    PayloadAttestationData, PqSignature, Root, Seq, Signature, Spec, Ssz, VoluntaryExit,
};

/// `DOMAIN_APPLICATION_BUILDER` of the builder specs.
const DOMAIN_APPLICATION_BUILDER: [u8; 4] = [0, 0, 0, 1];

/// `TARGET_AGGREGATORS_PER_COMMITTEE` of the consensus specs.
const AGGREGATORS: u64 = 16;
/// `TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE`.
const SYNC_AGGREGATORS: u64 = 16;
/// `SYNC_COMMITTEE_SUBNET_COUNT`.
pub const SUBCOMMITTEES: u64 = 4;

/// A signature by a key of either kind. What is sent has a place for each, and the one that its
/// fork doesn't know stays empty.
#[derive(Clone, PartialEq)]
pub struct Seal {
    pub signature: Signature,
    pub pq_signature: PqSignature,
}

impl Seal {
    /// By a BLS key, until Izar.
    pub fn new(signature: Signature) -> Seal {
        Seal {
            signature,
            pq_signature: Seq::new(Vec::new()),
        }
    }

    /// By a leanXMSS key, from Izar on.
    pub fn post_quantum(pq_signature: PqSignature) -> Seal {
        Seal {
            signature: [0; 96],
            pq_signature,
        }
    }

    /// The bytes that are sent.
    pub fn bytes(&self) -> &[u8] {
        if self.pq_signature.is_empty() {
            &self.signature
        } else {
            &self.pq_signature
        }
    }
}

/// What a validator is about to say, as far as it could get slashed for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Saying {
    Block { slot: u64 },
    Vote { source: u64, target: u64 },
}

/// A message that a validator can get slashed for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Promise {
    pub pubkey: Pubkey,
    pub saying: Saying,
    pub signing_root: Root,
}

/// What is signed, as the Remote Signing API names it. A block is only its header, whose root
/// is the block's.
#[derive(Clone, PartialEq)]
pub enum Message {
    Block(BeaconBlockHeader),
    Vote(AttestationData),
    Randao {
        epoch: u64,
    },
    /// Whether one aggregates in a slot.
    Selection {
        slot: u64,
    },
    Aggregate(AggregateAndProof),
    SyncMessage {
        slot: u64,
        root: Root,
    },
    SyncSelection(SyncAggregatorSelectionData),
    Contribution(ContributionAndProof),
    Payload(ExecutionPayloadEnvelope),
    PayloadVote(PayloadAttestationData),
    /// What a validator tells builders, up to Fulu.
    Registration(ValidatorRegistration),
    /// The same for one block, from Gloas on.
    Preferences(ProposerPreferences),
    /// That a proposer asks a builder for its bid, or tells it what it wants.
    RequestAuth(BuilderRequestAuth),
    /// A validator leaves for good, signed for a version that `exits::version` chose.
    Exit {
        exit: VoluntaryExit,
        version: [u8; 4],
    },
}

impl Message {
    /// The message of a block.
    pub fn block(s: &Spec, block: &BeaconBlock) -> Message {
        Message::Block(BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body_root: block.body.root(s),
        })
    }

    /// The same for a block with a builder's payload, whose body has the root of the whole one.
    pub fn blinded_block(s: &Spec, block: &BlindedBeaconBlock) -> Message {
        Message::Block(BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body_root: block.body.root(s),
        })
    }
}

/// The signing root of a message that nobody gets slashed for, and the message.
#[derive(Clone, PartialEq)]
pub struct Harmless {
    signing_root: Root,
    message: Message,
}

impl Harmless {
    pub fn signing_root(&self) -> &Root {
        &self.signing_root
    }

    pub fn message(&self) -> &Message {
        &self.message
    }
}

/// A network, whose forks and genesis are part of all that is signed.
#[derive(Clone)]
pub struct Chain {
    pub spec: Spec,
    pub genesis_validators_root: Root,
}

impl Chain {
    pub fn epoch_of(&self, slot: u64) -> u64 {
        slot.checked_div(self.spec.slots_per_epoch).unwrap_or(0)
    }

    /// The period whose sync committee signs in a slot. What is signed in a slot goes into the
    /// block of the next one, so the last slot of a period belongs to the next committee.
    pub fn sync_period(&self, slot: u64) -> u64 {
        let epoch = self.epoch_of(slot.saturating_add(1));
        let length = self.spec.epochs_per_sync_committee_period;
        epoch.checked_div(length).unwrap_or(0)
    }

    /// The rules in a slot.
    pub fn spec_at(&self, slot: u64) -> Spec {
        self.spec.at(self.spec.fork_at(self.epoch_of(slot)))
    }

    /// The epoch whose fork a message is signed in, as in the roots below.
    pub fn epoch_of_message(&self, message: &Message) -> u64 {
        let slot = match message {
            Message::Vote(data) => return data.target.epoch,
            Message::Randao { epoch } => return *epoch,
            Message::Block(header) => header.slot,
            Message::Selection { slot } | Message::SyncMessage { slot, .. } => *slot,
            Message::Aggregate(message) => message.aggregate.data.slot,
            Message::SyncSelection(data) => data.slot,
            Message::Contribution(message) => message.contribution.slot,
            Message::Payload(envelope) => envelope.payload.slot_number,
            Message::PayloadVote(data) => data.slot,
            Message::Preferences(preferences) => preferences.proposal_slot,
            Message::RequestAuth(auth) => auth.slot,
            Message::Exit { exit, .. } => return exit.epoch,
            // It is of no fork.
            Message::Registration(_) => return 0,
        };
        self.epoch_of(slot)
    }

    fn domain(&self, purpose: [u8; 4], epoch: u64) -> Root {
        let version = self.spec.version_of(self.spec.fork_at(epoch));
        domain(&self.spec, purpose, version, self.genesis_validators_root)
    }

    /// Whether a key of one kind may sign a message. Until Izar, only BLS keys sign, and from
    /// then on only the post-quantum ones, which reveal no signature as RANDAO, and have no
    /// aggregates and no sync committees. Builders still know proposers by their BLS keys.
    pub fn is_for(&self, is_post_quantum: bool, message: &Message) -> bool {
        let is_izar = self.spec.fork_at(self.epoch_of_message(message)) >= Fork::Izar;
        match message {
            Message::Block(_)
            | Message::Vote(_)
            | Message::Payload(_)
            | Message::PayloadVote(_)
            | Message::Preferences(_) => is_izar == is_post_quantum,
            Message::Registration(_) | Message::RequestAuth(_) | Message::Exit { .. } => {
                !is_post_quantum
            }
            Message::Randao { .. }
            | Message::Selection { .. }
            | Message::Aggregate(_)
            | Message::SyncMessage { .. }
            | Message::SyncSelection(_)
            | Message::Contribution(_) => !is_izar && !is_post_quantum,
        }
    }

    fn root<T: Ssz>(&self, object: &T, purpose: [u8; 4], slot: u64) -> Root {
        let domain = self.domain(purpose, self.epoch_of(slot));
        signing_root(&self.spec_at(slot), object, &domain)
    }

    fn harmless<T: Ssz>(
        &self,
        object: &T,
        purpose: [u8; 4],
        slot: u64,
        message: Message,
    ) -> Harmless {
        Harmless {
            signing_root: self.root(object, purpose, slot),
            message,
        }
    }

    /// `block` has to be of the fork of its slot.
    pub fn block(&self, pubkey: &Pubkey, block: &BeaconBlock) -> Promise {
        Promise {
            pubkey: *pubkey,
            saying: Saying::Block { slot: block.slot },
            signing_root: self.root(block, DOMAIN_BEACON_PROPOSER, block.slot),
        }
    }

    /// The same block with only the header of a builder's payload. It has the same root, so
    /// slashing protection sees it as the same block.
    pub fn blinded_block(&self, pubkey: &Pubkey, block: &BlindedBeaconBlock) -> Promise {
        Promise {
            pubkey: *pubkey,
            saying: Saying::Block { slot: block.slot },
            signing_root: self.root(block, DOMAIN_BEACON_PROPOSER, block.slot),
        }
    }

    /// What a validator tells builders. It is signed for the network, but not for a fork.
    pub fn registration(&self, registration: &ValidatorRegistration) -> Harmless {
        let version = self.spec.version_of(Fork::Phase0);
        let domain = domain(&self.spec, DOMAIN_APPLICATION_BUILDER, version, [0; 32]);
        Harmless {
            signing_root: signing_root(&self.spec, registration, &domain),
            message: Message::Registration(*registration),
        }
    }

    /// That a proposer asks a builder, from Gloas on. Like a registration, it is signed for
    /// the network, but not for a fork.
    pub fn request_auth(&self, auth: &BuilderRequestAuth) -> Harmless {
        let version = self.spec.version_of(Fork::Phase0);
        let domain = domain(&self.spec, DOMAIN_BUILDER_REQUEST_AUTH, version, [0; 32]);
        Harmless {
            signing_root: signing_root(&self.spec, auth, &domain),
            message: Message::RequestAuth(auth.clone()),
        }
    }

    /// What a proposer wants of builders' bids, from Gloas on.
    pub fn preferences(&self, preferences: &ProposerPreferences) -> Harmless {
        let slot = preferences.proposal_slot;
        let message = Message::Preferences(preferences.clone());
        self.harmless(preferences, DOMAIN_PROPOSER_PREFERENCES, slot, message)
    }

    pub fn vote(&self, pubkey: &Pubkey, data: &AttestationData) -> Promise {
        let domain = self.domain(DOMAIN_BEACON_ATTESTER, data.target.epoch);
        Promise {
            pubkey: *pubkey,
            saying: Saying::Vote {
                source: data.source.epoch,
                target: data.target.epoch,
            },
            signing_root: signing_root(&self.spec_at(data.slot), data, &domain),
        }
    }

    pub fn randao(&self, slot: u64) -> Harmless {
        let epoch = self.epoch_of(slot);
        let message = Message::Randao { epoch };
        self.harmless(&epoch, DOMAIN_RANDAO, slot, message)
    }

    /// Its signature says who aggregates the votes of a committee.
    pub fn selection(&self, slot: u64) -> Harmless {
        let message = Message::Selection { slot };
        self.harmless(&slot, DOMAIN_SELECTION_PROOF, slot, message)
    }

    pub fn aggregate(&self, message: &AggregateAndProof) -> Harmless {
        let slot = message.aggregate.data.slot;
        let whole = Message::Aggregate(message.clone());
        self.harmless(message, DOMAIN_AGGREGATE_AND_PROOF, slot, whole)
    }

    /// A member of a sync committee signs the root of the head.
    pub fn sync_message(&self, slot: u64, head: &Root) -> Harmless {
        let message = Message::SyncMessage { slot, root: *head };
        self.harmless(head, DOMAIN_SYNC_COMMITTEE, slot, message)
    }

    pub fn sync_selection(&self, slot: u64, subcommittee: u64) -> Harmless {
        let data = SyncAggregatorSelectionData {
            slot,
            subcommittee_index: subcommittee,
        };
        let message = Message::SyncSelection(data.clone());
        self.harmless(&data, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, slot, message)
    }

    pub fn contribution(&self, message: &ContributionAndProof) -> Harmless {
        let slot = message.contribution.slot;
        let whole = Message::Contribution(message.clone());
        self.harmless(message, DOMAIN_CONTRIBUTION_AND_PROOF, slot, whole)
    }

    /// The payload for a block of ours. Only the one that the block promises is of use, so
    /// nobody gets slashed for another one.
    pub fn payload(&self, envelope: &ExecutionPayloadEnvelope) -> Harmless {
        let slot = envelope.payload.slot_number;
        let message = Message::Payload(envelope.clone());
        self.harmless(envelope, DOMAIN_BEACON_BUILDER, slot, message)
    }

    /// What a member of a payload committee has seen.
    pub fn payload_vote(&self, data: &PayloadAttestationData) -> Harmless {
        let message = Message::PayloadVote(*data);
        self.harmless(data, DOMAIN_PTC_ATTESTER, data.slot, message)
    }
}

/// Whether the hash of a signature is one of `1 / modulo` of all.
fn is_selected(proof: &Signature, modulo: u64) -> bool {
    let hash = sha256(proof);
    let mut first = [0; 8];
    first.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(first).checked_rem(modulo.max(1)) == Some(0)
}

/// Whether the signature of `Chain::selection` makes someone an aggregator.
pub fn is_aggregator(committee_length: u64, proof: &Signature) -> bool {
    is_selected(proof, committee_length / AGGREGATORS)
}

/// The same for `Chain::sync_selection`.
pub fn is_sync_aggregator(s: &Spec, proof: &Signature) -> bool {
    is_selected(
        proof,
        s.sync_committee_size / SUBCOMMITTEES / SYNC_AGGREGATORS,
    )
}
