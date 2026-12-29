// What the chain's thread tells the Beacon API's clients. It asks first whether any of them wants
// an event's topic, and only then makes the event: with thousands of votes in a second, their JSON
// alone would take it much time. The reception's thread passes the events on.
//
// This learns from Lighthouse, Lodestar and Grandine, which ask for a topic's listeners first, and
// from Lighthouse's limit for the events of each topic.

use crate::locks::Mutex;
use crate::queue::{Bell, Queue};
use beacon_api::{Event, NextPayload, Topic, Topics};
use std::sync::Arc;
use types::network::{
    PayloadAttestationMessage, SignedContributionAndProof, SignedProposerPreferences,
    SingleAttestation,
};
use types::{
    Attestation, AttesterSlashing, ProposerSlashing, Root, SignedBlsToExecutionChange,
    SignedExecutionPayloadBid, SignedVoluntaryExit, Spec,
};

/// How many bytes of events may wait for the reception's thread, which else looks after each. With
/// all votes of a large network, that is what comes in some seconds.
const MOST_UNHEARD: usize = 16 << 20;

/// What both sides know.
struct Line {
    /// What clients want events of.
    wanted: Topics,
    /// How many bytes of events wait.
    unheard: usize,
    /// The topics of events for which there was no room.
    missed: Topics,
}

/// The chain's side.
pub struct Teller {
    line: Arc<Mutex<Line>>,
    events: Queue<Event>,
    /// `MOST_UNHEARD`, which tests make smaller.
    pub(crate) most_unheard: usize,
}

/// The reception's side.
pub struct Audience {
    line: Arc<Mutex<Line>>,
    events: Queue<Event>,
}

impl Teller {
    /// Both sides. Events ring the bell.
    pub fn new(bell: &Bell) -> (Teller, Audience) {
        let line = Arc::new(Mutex::new(Line {
            wanted: Topics::default(),
            unheard: 0,
            missed: Topics::default(),
        }));
        let events = Queue::new();
        events.ring(bell);
        let audience = Audience {
            line: Arc::clone(&line),
            events: events.other_end(),
        };
        let teller = Teller {
            line,
            events,
            most_unheard: MOST_UNHEARD,
        };
        (teller, audience)
    }

    /// One that nobody listens to.
    pub fn alone() -> Teller {
        let (teller, _) = Teller::new(&Bell::new());
        teller
    }

    /// Whether a client wants events of a topic. Once one of them is lost, no more are made until
    /// the reception's thread knows.
    pub fn is_wanted(&self, topic: Topic) -> bool {
        let line = self.line.lock();
        line.wanted.has(topic) && !line.missed.has(topic)
    }

    /// Tells the clients that want events of a topic of one, and makes it only if there are any.
    /// What it is about has to be on the board already, as clients ask for it.
    pub fn tell(&self, topic: Topic, make: impl FnOnce() -> Event) {
        if !self.is_wanted(topic) {
            return;
        }
        let event = make();
        {
            let mut line = self.line.lock();
            let unheard = line.unheard.saturating_add(event.as_bytes().len());
            if unheard > self.most_unheard {
                line.missed.add(topic);
                return;
            }
            line.unheard = unheard;
        }
        self.events.put(event);
    }

    /// A block is in fork choice. From Gloas on, its bid names a builder and the hash of the
    /// payload.
    pub fn block(&self, slot: u64, root: &Root, bid: Option<(u64, &Root)>, is_optimistic: bool) {
        self.tell(Topic::Block, || {
            Event::block(slot, root, bid, is_optimistic)
        });
    }

    /// A column has passed all checks, and wasn't here before.
    pub fn column(&self, slot: u64, block: &Root, index: u64) {
        self.tell(Topic::DataColumnSidecar, || {
            Event::data_column_sidecar(slot, block, index)
        });
    }

    /// A payload is in fork choice.
    pub fn payload(&self, slot: u64, builder: u64, hash: &Root, block: &Root, is_optimistic: bool) {
        self.tell(Topic::ExecutionPayload, || {
            Event::execution_payload(slot, builder, hash, block, Some(is_optimistic))
        });
    }

    /// A payload and its columns are here.
    pub fn payload_available(&self, slot: u64, block: &Root) {
        self.tell(Topic::ExecutionPayloadAvailable, || {
            Event::execution_payload_available(slot, block)
        });
    }

    /// The execution client is asked for a payload that is built from these. `s` has the rules of
    /// its slot.
    pub fn payload_attributes<'a>(&self, s: &Spec, next: impl FnOnce() -> NextPayload<'a>) {
        self.tell(Topic::PayloadAttributes, || {
            Event::payload_attributes(s, &next())
        });
    }

    /// The fast confirmation rule has run in the slot `now`, and this is the last block that it
    /// confirms.
    pub fn fast_confirmation(&self, slot: u64, block: &Root, now: u64) {
        self.tell(Topic::FastConfirmation, || {
            Event::fast_confirmation(slot, block, now)
        });
    }

    // The next ones are told once a message has passed the checks of its gossip topic, whether it
    // came by gossip or a client of the API handed it in. The gate lets each message pass once.
    // `s` can have the rules of any fork.

    pub fn block_gossip(&self, slot: u64, root: impl FnOnce() -> Root) {
        self.tell(Topic::BlockGossip, || Event::block_gossip(slot, &root()));
    }

    pub fn payload_gossip(&self, slot: u64, builder: u64, hash: &Root, block: &Root) {
        self.tell(Topic::ExecutionPayloadGossip, || {
            Event::execution_payload(slot, builder, hash, block, None)
        });
    }

    /// An aggregate, or a vote from before Electra.
    pub fn attestation(&self, s: &Spec, vote: &Attestation) {
        self.tell(Topic::Attestation, || {
            Event::attestation(&at(s, vote.data.slot), vote)
        });
    }

    pub fn single_attestation(&self, s: &Spec, vote: &SingleAttestation) {
        self.tell(Topic::SingleAttestation, || {
            Event::single_attestation(&at(s, vote.data.slot), vote)
        });
    }

    pub fn contribution(&self, s: &Spec, signed: &SignedContributionAndProof) {
        self.tell(Topic::ContributionAndProof, || {
            Event::contribution_and_proof(&at(s, signed.message.contribution.slot), signed)
        });
    }

    pub fn payload_vote(&self, s: &Spec, message: &PayloadAttestationMessage) {
        self.tell(Topic::PayloadAttestationMessage, || {
            Event::payload_attestation_message(&at(s, message.data.slot), message)
        });
    }

    pub fn bid(&self, s: &Spec, signed: &SignedExecutionPayloadBid) {
        self.tell(Topic::ExecutionPayloadBid, || {
            Event::execution_payload_bid(&at(s, signed.message.slot), signed)
        });
    }

    pub fn preferences(&self, s: &Spec, signed: &SignedProposerPreferences) {
        self.tell(Topic::ProposerPreferences, || {
            Event::proposer_preferences(&at(s, signed.message.proposal_slot), signed)
        });
    }

    pub fn exit(&self, s: &Spec, signed: &SignedVoluntaryExit) {
        self.tell(Topic::VoluntaryExit, || Event::voluntary_exit(s, signed));
    }

    pub fn credentials_change(&self, s: &Spec, signed: &SignedBlsToExecutionChange) {
        self.tell(Topic::BlsToExecutionChange, || {
            Event::bls_to_execution_change(s, signed)
        });
    }

    pub fn proposer_slashing(&self, s: &Spec, slashing: &ProposerSlashing) {
        self.tell(Topic::ProposerSlashing, || {
            Event::proposer_slashing(s, slashing)
        });
    }

    pub fn attester_slashing(&self, s: &Spec, slashing: &AttesterSlashing) {
        self.tell(Topic::AttesterSlashing, || {
            Event::attester_slashing(&at(s, slashing.attestation_1.data.slot), slashing)
        });
    }
}

/// The rules of a slot.
fn at(s: &Spec, slot: u64) -> Spec {
    s.at(s.fork_at(slot.checked_div(s.slots_per_epoch).unwrap_or(0)))
}

impl Audience {
    /// Says what clients want events of.
    pub fn want(&self, topics: Topics) {
        self.line.lock().wanted = topics;
    }

    /// One more client wants events of these.
    pub fn want_more(&self, topics: Topics) {
        self.line.lock().wanted.join(topics);
    }

    /// The events that came, and the topics of those for which there was no room.
    pub fn take(&self) -> (Vec<Event>, Topics) {
        let events = self.events.take();
        let mut length = 0usize;
        for event in &events {
            length = length.saturating_add(event.as_bytes().len());
        }
        let mut line = self.line.lock();
        line.unheard = line.unheard.saturating_sub(length);
        (events, std::mem::take(&mut line.missed))
    }
}
