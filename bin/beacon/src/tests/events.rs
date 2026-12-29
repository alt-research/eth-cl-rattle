// Messages that pass the checks of their gossip topics are events for the clients of the Beacon
// API: each once, whether it came by gossip or somebody handed it in. The node is a running one,
// and its clients read the stream as programs do.

use super::arrival::{Feed, Made, Stage, rules, run_on};
use super::bids::know_builders;
use super::execution::Mood;
use super::gloas::{Chain as Maker, FIRST, SLOT_MS, key};
use crate::clock::{milliseconds, pause};
use beacon_api::{ToJson, Validating, to_json};
use builder::gas_limit_towards;
use gossip::Topic;
use hashes::sha256;
use json::to_hex;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use transition::constants::{
    DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER,
    DOMAIN_BEACON_PROPOSER, DOMAIN_BLS_TO_EXECUTION_CHANGE, DOMAIN_CONTRIBUTION_AND_PROOF,
    DOMAIN_PROPOSER_PREFERENCES, DOMAIN_PTC_ATTESTER, DOMAIN_SELECTION_PROOF,
    DOMAIN_SYNC_COMMITTEE, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, DOMAIN_VOLUNTARY_EXIT,
};
use transition::edit::Edit;
use transition::{Shared, Step, signing};
use types::network::{
    PayloadAttestationMessage, SignedAggregateAndProof, SignedContributionAndProof,
    SignedProposerPreferences, SingleAttestation, SyncAggregatorSelectionData,
};
use types::{
    AttesterSlashing, BeaconState, Bits, Fork, IndexedAttestation, PayloadAttestationData,
    ProposerSlashing, Root, Seq, Signature, SignedBeaconBlock, SignedBeaconBlockHeader,
    SignedBlsToExecutionChange, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
    SignedVoluntaryExit, Spec, Ssz, Withdrawal, encode,
};

/// The events of messages.
const MESSAGES: &str = "block_gossip,execution_payload_gossip,attestation,single_attestation,\
                        contribution_and_proof,payload_attestation_message,execution_payload_bid,\
                        proposer_preferences,voluntary_exit,bls_to_execution_change,\
                        proposer_slashing,attester_slashing";

/// Validators without a withdrawal address.
const WITHOUT_ADDRESS: [u64; 2] = [50, 51];
/// One that signs what others should have signed.
const FORGER: u64 = 63;

/// What a client has heard: the topics and the data of the events.
struct Heard(Arc<Mutex<Vec<(String, String)>>>);

impl Heard {
    /// Listens to some topics until the node stops. The node has said that it tells of them once
    /// this returns.
    fn new(port: u16, topics: &str) -> Heard {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let request = format!(
            "GET /eth/v1/events?topics={topics} HTTP/1.1\r\nHost: localhost\r\n\
             Accept: text/event-stream\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut text = String::new();
        while !text.contains("\r\n\r\n") {
            assert!(read_more(&mut stream, &mut text));
        }
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        text.drain(..text.find("\r\n\r\n").unwrap() + 4);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let ours = Arc::clone(&heard);
        std::thread::spawn(move || {
            loop {
                while let Some(end) = text.find("\n\n") {
                    let event: String = text.drain(..end + 2).collect();
                    if let Some((topic, data)) = event.trim_end().split_once('\n') {
                        let topic = topic.strip_prefix("event: ").unwrap().to_string();
                        let data = data.strip_prefix("data: ").unwrap().to_string();
                        ours.lock().unwrap().push((topic, data));
                    }
                }
                if !read_more(&mut stream, &mut text) {
                    return;
                }
            }
        });
        Heard(heard)
    }

    /// The data of all events of a topic so far.
    fn of(&self, topic: &str) -> Vec<String> {
        let mut found = Vec::new();
        for (other, data) in self.0.lock().unwrap().iter() {
            if other == topic {
                found.push(data.clone());
            }
        }
        found
    }

    /// Waits until a topic has so many events.
    fn wait_for(&self, topic: &str, count: usize) {
        let end = milliseconds() + 3000;
        while self.of(topic).len() < count && milliseconds() < end {
            pause(2);
        }
        assert_eq!(self.of(topic).len(), count, "{topic}");
    }
}

fn read_more(stream: &mut TcpStream, text: &mut String) -> bool {
    let mut buffer = vec![0; 1 << 16];
    match stream.read(&mut buffer) {
        Ok(count) if count > 0 => {
            text.push_str(std::str::from_utf8(&buffer[..count]).unwrap());
            true
        }
        _ => false,
    }
}

/// Hands something in over the Beacon API. Gives the status of the answer.
fn post(port: u16, path: &str, body: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nEth-Consensus-Version: gloas\r\n\
         Eth-Blob-Data-Included: true\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

/// A message in the forms in which it goes to the node and comes back.
struct Letter {
    topic: Topic,
    ssz: Vec<u8>,
    /// What the Beacon API takes.
    body: String,
    /// What the event says.
    event: String,
}

impl Letter {
    /// One whose event is just a part of it, or all.
    fn new<T: Ssz + ToJson>(s: &Spec, topic: Topic, message: &T, event: &impl ToJson) -> Letter {
        let text = |json: Vec<u8>| String::from_utf8(json).unwrap();
        Letter {
            topic,
            ssz: encode(s, message),
            body: text(to_json(s, message)),
            event: text(to_json(s, event)),
        }
    }

    /// The Beacon API takes a list of them.
    fn in_a_list(mut self) -> Letter {
        self.body = format!("[{}]", self.body);
        self
    }

    /// The event names the fork.
    fn of_a_fork(mut self) -> Letter {
        self.event = format!(r#"{{"version":"gloas","data":{}}}"#, self.event);
        self
    }
}

/// Hands the node three messages of a kind, more than once each: a forged one, one that comes by
/// gossip first, and one that somebody hands in first.
fn exchange(feed: &mut Feed, heard: &Heard, name: &str, path: &str, letters: [Letter; 3]) {
    let [forged, first, second] = letters;
    feed.send(forged.topic, &forged.ssz);
    assert_eq!(post(feed.port, path, &forged.body), 400, "{name}");
    feed.send(first.topic, &first.ssz);
    heard.wait_for(name, 1);
    feed.send(first.topic, &first.ssz);
    post(feed.port, path, &first.body);
    assert_eq!(post(feed.port, path, &second.body), 200, "{name}");
    heard.wait_for(name, 2);
    feed.send(second.topic, &second.ssz);
    post(feed.port, path, &second.body);
    assert_eq!(heard.of(name), [first.event, second.event]);
}

/// The rules of Gloas.
fn late(maker: &Maker) -> Spec {
    maker.node.settings.spec.at(Fork::Gloas)
}

/// What a validator signs with the version of a fork.
fn sign_of<T: Ssz>(
    maker: &Maker,
    index: u64,
    object: &T,
    domain: [u8; 4],
    fork: Fork,
) -> Signature {
    let s = late(maker);
    let root = maker.node.store.genesis_validators_root;
    let domain = signing::domain(&s, domain, s.version_of(fork), root);
    let message = signing::signing_root(&s, object, &domain);
    key(index).sign(&message).to_bytes()
}

fn at_head<T>(maker: &mut Maker, look: impl FnOnce(&mut Step) -> T) -> T {
    let store = &mut maker.node.store;
    let place = store.find(&maker.node.head).unwrap();
    store.at_block(place, look).unwrap()
}

/// Two members of the payload committee say that a payload is here.
fn payload_votes(maker: &mut Maker, slot: u64) -> [Letter; 3] {
    let s = late(maker);
    let everyone: Vec<u64> = (0..64).collect();
    let duties = maker.api(|api| api.payload_duties(slot / 8, &everyone));
    let mut members = Vec::new();
    for duty in duties.unwrap().list {
        if duty.slot == slot && !members.contains(&duty.validator_index) {
            members.push(duty.validator_index);
        }
    }
    let data = PayloadAttestationData {
        beacon_block_root: maker.node.head,
        slot,
        payload_present: true,
        blob_data_available: true,
    };
    let vote = |index: u64, signer: u64| {
        let mut message = PayloadAttestationMessage::zero(&s);
        message.validator_index = index;
        message.data = data;
        message.signature = maker.sign(signer, &data, DOMAIN_PTC_ATTESTER, slot);
        Letter::new(&s, Topic::PayloadVote, &message, &message)
            .in_a_list()
            .of_a_fork()
    };
    [
        vote(members[0], FORGER),
        vote(members[0], members[0]),
        vote(members[1], members[1]),
    ]
}

/// Sync committee members put the votes of two subcommittees together.
fn contributions(maker: &mut Maker, slot: u64) -> [Letter; 3] {
    let s = late(maker);
    let root = maker.node.head;
    let members = at_head(maker, |step| {
        let mut members = Vec::new();
        for pubkey in step.state.current_sync_committee.pubkeys.iter() {
            let validators = &step.state.validators;
            let is_it = |place: &usize| validators.get(*place).unwrap().pubkey == *pubkey;
            members.push((0..validators.len()).find(is_it));
        }
        members
    });
    let contribution = |subnet: u64, signer: Option<u64>| {
        let member = members[members.len() / 4 * subnet as usize].unwrap() as u64;
        let selection = SyncAggregatorSelectionData {
            slot,
            subcommittee_index: subnet,
        };
        let mut signed = SignedContributionAndProof::zero(&s);
        let message = &mut signed.message;
        message.aggregator_index = member;
        message.selection_proof = maker.sign(
            member,
            &selection,
            DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
            slot,
        );
        message.contribution.slot = slot;
        message.contribution.beacon_block_root = root;
        message.contribution.subcommittee_index = subnet;
        message.contribution.aggregation_bits.set(0, true);
        message.contribution.signature = maker.sign(member, &root, DOMAIN_SYNC_COMMITTEE, slot);
        let signer = signer.unwrap_or(member);
        signed.signature = maker.sign(signer, &signed.message, DOMAIN_CONTRIBUTION_AND_PROOF, slot);
        Letter::new(&s, Topic::Contribution, &signed, &signed).in_a_list()
    };
    [
        contribution(0, Some(FORGER)),
        contribution(0, None),
        contribution(1, None),
    ]
}

/// The votes of three validators, one of them with the signature of another.
fn votes(feed: &mut Feed, slot: u64) -> [Letter; 3] {
    let s = late(feed.maker);
    let mut votes = Vec::new();
    for (subnet, ssz) in feed.votes(slot).into_iter().take(3) {
        votes.push((subnet, SingleAttestation::read(&s, &ssz).unwrap()));
    }
    votes[0].1.signature = votes[1].1.signature;
    let letter = |(subnet, vote): &(u64, SingleAttestation)| {
        Letter::new(&s, Topic::Vote(*subnet), vote, vote).in_a_list()
    };
    [letter(&votes[0]), letter(&votes[1]), letter(&votes[2])]
}

/// The votes of two committees, each put together by a member.
fn aggregates(maker: &mut Maker, slot: u64) -> [Letter; 3] {
    let s = late(maker);
    let data = maker.api(|api| api.vote_data(slot, 0)).unwrap();
    let committees = at_head(maker, |step| {
        let s = step.s.clone();
        let committees = step.committees(data.target.epoch).unwrap();
        [0, 1].map(|index| committees.get(&s, slot, index).to_vec())
    });
    let aggregate = |index: usize, signer: Option<u64>| {
        let member = u64::from(committees[index][0]);
        let mut signed = SignedAggregateAndProof::zero(&s);
        let message = &mut signed.message;
        message.aggregator_index = member;
        message.selection_proof = maker.sign(member, &slot, DOMAIN_SELECTION_PROOF, slot);
        message.aggregate.data = data;
        message.aggregate.aggregation_bits = Bits::zeros(committees[index].len());
        message.aggregate.aggregation_bits.set(0, true);
        message.aggregate.committee_bits.set(index, true);
        message.aggregate.signature = maker.sign(member, &data, DOMAIN_BEACON_ATTESTER, slot);
        let signer = signer.unwrap_or(member);
        signed.signature = maker.sign(signer, &signed.message, DOMAIN_AGGREGATE_AND_PROOF, slot);
        // The event has only the votes.
        Letter::new(&s, Topic::Aggregate, &signed, &signed.message.aggregate).in_a_list()
    };
    [
        aggregate(0, Some(FORGER)),
        aggregate(0, None),
        aggregate(1, None),
    ]
}

/// What the proposers of two slots wish for.
fn preferences(maker: &mut Maker, slots: [u64; 2]) -> [Letter; 3] {
    let s = late(maker);
    let mut proposers = Vec::new();
    for slot in slots {
        let epoch = slot / s.slots_per_epoch;
        let duties = maker.api(|api| api.block_duties(epoch, 1)).unwrap().list;
        let duty = duties.iter().find(|duty| duty.slot == slot).unwrap();
        let store = &maker.node.store;
        let head = store.find(&maker.node.head).unwrap();
        let decider = store.dependent_block(head, epoch).unwrap();
        let root = store.entries[decider].root;
        proposers.push((slot, duty.validator_index, root));
    }
    let wish = |(slot, proposer, root): (u64, u64, Root), signer: u64| {
        let mut signed = SignedProposerPreferences::zero(&s);
        signed.message.dependent_root = root;
        signed.message.proposal_slot = slot;
        signed.message.validator_index = proposer;
        signed.message.fee_recipient = [8; 20];
        signed.message.target_gas_limit = 36_000_000;
        signed.signature = maker.sign(signer, &signed.message, DOMAIN_PROPOSER_PREFERENCES, slot);
        Letter::new(&s, Topic::Preferences, &signed, &signed)
            .in_a_list()
            .of_a_fork()
    };
    [
        wish(proposers[0], FORGER),
        wish(proposers[0], proposers[0].1),
        wish(proposers[1], proposers[1].1),
    ]
}

/// What a builder bids for a slot whose proposer has said what it wishes for, first less and then
/// more. The payload would build on that of the head.
fn bids(maker: &mut Maker, slot: u64) -> [Letter; 3] {
    let s = late(maker);
    let mut signed = SignedExecutionPayloadBid::zero(&s);
    let bid = &mut signed.message;
    at_head(maker, |step| {
        let last = &step.state.latest_execution_payload_bid;
        bid.parent_block_hash = last.block_hash;
        bid.gas_limit = gas_limit_towards(last.gas_limit, 36_000_000);
        bid.prev_randao = step.randao_mix(step.current_epoch()).unwrap();
    });
    bid.parent_block_root = maker.node.head;
    bid.block_hash = [0xcc; 32];
    bid.fee_recipient = [8; 20];
    bid.slot = slot;
    [(5, FORGER), (5, 100), (6, 100)].map(|(value, signer)| {
        signed.message.value = value;
        signed.signature = maker.sign(signer, &signed.message, DOMAIN_BEACON_BUILDER, slot);
        Letter::new(&s, Topic::Bid, &signed, &signed).of_a_fork()
    })
}

/// Two validators want to leave.
fn exits(maker: &Maker) -> [Letter; 3] {
    let s = late(maker);
    [(40, FORGER), (40, 40), (41, 41)].map(|(index, signer)| {
        let mut signed = SignedVoluntaryExit::zero(&s);
        signed.message.validator_index = index;
        // Signed exits stay valid, so they have the version of Capella.
        let domain = DOMAIN_VOLUNTARY_EXIT;
        signed.signature = sign_of(maker, signer, &signed.message, domain, Fork::Capella);
        Letter::new(&s, Topic::Exit, &signed, &signed)
    })
}

/// Two validators name their withdrawal addresses.
fn credentials_changes(maker: &Maker) -> [Letter; 3] {
    let s = late(maker);
    let [one, other] = WITHOUT_ADDRESS;
    [(one, FORGER), (one, one), (other, other)].map(|(index, signer)| {
        let mut signed = SignedBlsToExecutionChange::zero(&s);
        signed.message.validator_index = index;
        signed.message.from_bls_pubkey = key(index).public_key().to_bytes();
        signed.message.to_execution_address = [9; 20];
        let domain = DOMAIN_BLS_TO_EXECUTION_CHANGE;
        signed.signature = sign_of(maker, signer, &signed.message, domain, Fork::Phase0);
        Letter::new(&s, Topic::CredentialsChange, &signed, &signed).in_a_list()
    })
}

/// Two validators have each signed two blocks for one slot.
fn proposer_slashings(maker: &Maker) -> [Letter; 3] {
    let s = late(maker);
    [(30, FORGER), (30, 30), (31, 31)].map(|(index, signer)| {
        let header = |state: u8| {
            let mut signed = SignedBeaconBlockHeader::zero(&s);
            signed.message.slot = FIRST;
            signed.message.proposer_index = index;
            signed.message.state_root = [state; 32];
            signed.signature = maker.sign(signer, &signed.message, DOMAIN_BEACON_PROPOSER, FIRST);
            signed
        };
        let mut slashing = ProposerSlashing::zero(&s);
        slashing.signed_header_1 = header(1);
        slashing.signed_header_2 = header(2);
        Letter::new(&s, Topic::ProposerSlashing, &slashing, &slashing)
    })
}

/// Two validators have each voted for two blocks in one epoch.
fn attester_slashings(maker: &Maker) -> [Letter; 3] {
    let s = late(maker);
    [(32, FORGER), (32, 32), (33, 33)].map(|(index, signer)| {
        let vote = |root: u8| {
            let mut vote = IndexedAttestation::zero(&s);
            vote.attesting_indices.push(index);
            vote.data.slot = FIRST;
            vote.data.beacon_block_root = [root; 32];
            vote.data.target.epoch = 1;
            vote.signature = maker.sign(signer, &vote.data, DOMAIN_BEACON_ATTESTER, FIRST);
            vote
        };
        let mut slashing = AttesterSlashing::zero(&s);
        slashing.attestation_1 = vote(1);
        slashing.attestation_2 = vote(2);
        Letter::new(&s, Topic::AttesterSlashing, &slashing, &slashing)
    })
}

/// A genesis with two validators that have no withdrawal address, and rules that let everybody
/// leave at once.
fn stage() -> Stage {
    let mut spec = rules();
    spec.shard_committee_period = 0;
    Stage {
        spec,
        change: |state: &mut BeaconState| {
            for index in WITHOUT_ADDRESS {
                let validator = state.validators.edit(index as usize).unwrap();
                let mut credentials = sha256(&validator.pubkey);
                credentials[0] = 0;
                validator.withdrawal_credentials = credentials;
            }
        },
        ready: know_builders,
    }
}

#[test]
fn each_message_is_an_event_once() {
    let (folder, _) = run_on("events", Mood::Well, true, &stage(), |feed| {
        feed.join();
        let heard = Heard::new(feed.port, MESSAGES);
        let slot = feed.next_slot();
        let made = feed.make(slot);
        let s = late(feed.maker);

        // A block with a wrong signature, the right one twice, and it is handed in, too. The same
        // for the payload.
        let signed = SignedBeaconBlock::read(&s, &made.block).unwrap();
        let mut forged = signed.clone();
        forged.signature = feed
            .maker
            .sign(FORGER, &signed.message, DOMAIN_BEACON_PROPOSER, slot);
        let blocks = "/eth/v2/beacon/blocks";
        let text = |value: &SignedBeaconBlock| String::from_utf8(to_json(&s, value)).unwrap();
        feed.send(Topic::Block, &encode(&s, &forged));
        assert_eq!(post(feed.port, blocks, &text(&forged)), 400);
        feed.send(Topic::Block, &made.block);
        heard.wait_for("block_gossip", 1);
        feed.send(Topic::Block, &made.block);
        assert_eq!(post(feed.port, blocks, &text(&signed)), 200);
        assert!(feed.wait_for("block", &made.root, 2000).is_some());
        let envelopes = "/eth/v1/beacon/execution_payload_envelopes";
        let first = SignedExecutionPayloadEnvelope::read(&s, &made.payload).unwrap();
        let mut forged = first.clone();
        forged.signature = feed
            .maker
            .sign(FORGER, &first.message, DOMAIN_BEACON_BUILDER, slot);
        feed.send(Topic::Payload, &encode(&s, &forged));
        assert_eq!(
            post(feed.port, envelopes, &with_blobs(feed.maker, &forged)),
            400
        );
        feed.send(Topic::Payload, &made.payload);
        heard.wait_for("execution_payload_gossip", 1);
        feed.send(Topic::Payload, &made.payload);
        assert_eq!(
            post(feed.port, envelopes, &with_blobs(feed.maker, &first)),
            200
        );
        feed.send_columns(&made);

        // Some only count in their slot.
        let pool = "/eth/v1/beacon/pool";
        let letters = payload_votes(feed.maker, slot);
        let path = format!("{pool}/payload_attestations");
        exchange(feed, &heard, "payload_attestation_message", &path, letters);
        let now = milliseconds().saturating_sub(feed.maker.node.store.genesis_time_ms) / SLOT_MS;
        let letters = contributions(feed.maker, now);
        let path = "/eth/v1/validator/contribution_and_proofs";
        exchange(feed, &heard, "contribution_and_proof", path, letters);
        let next = now + 1;
        let letters = preferences(feed.maker, [next, next + 1]);
        let path = "/eth/v1/validator/proposer_preferences";
        exchange(feed, &heard, "proposer_preferences", path, letters);

        let letters = votes(feed, slot);
        let path = "/eth/v2/beacon/pool/attestations";
        exchange(feed, &heard, "single_attestation", path, letters);
        let letters = aggregates(feed.maker, slot);
        let path = "/eth/v2/validator/aggregate_and_proofs";
        exchange(feed, &heard, "attestation", path, letters);

        assert!(
            feed.wait_for("execution_payload", &made.root, 2000)
                .is_some()
        );
        let start = feed.maker.node.store.genesis_time_ms + next * SLOT_MS;
        while milliseconds() < start {
            pause(5);
        }
        let letters = bids(feed.maker, next);
        let path = "/eth/v1/beacon/execution_payload_bids";
        exchange(feed, &heard, "execution_payload_bid", path, letters);

        let letters = exits(feed.maker);
        let path = format!("{pool}/voluntary_exits");
        exchange(feed, &heard, "voluntary_exit", &path, letters);
        let letters = credentials_changes(feed.maker);
        let path = format!("{pool}/bls_to_execution_changes");
        exchange(feed, &heard, "bls_to_execution_change", &path, letters);
        let letters = proposer_slashings(feed.maker);
        let path = format!("{pool}/proposer_slashings");
        exchange(feed, &heard, "proposer_slashing", &path, letters);
        let letters = attester_slashings(feed.maker);
        let path = "/eth/v2/beacon/pool/attester_slashings";
        exchange(feed, &heard, "attester_slashing", path, letters);

        // A block and a payload that are handed in first.
        let slot = feed.next_slot();
        let own = feed.make(slot);
        let signed = SignedBeaconBlock::read(&s, &own.block).unwrap();
        assert_eq!(post(feed.port, blocks, &text(&signed)), 200);
        feed.send(Topic::Block, &own.block);
        assert!(feed.wait_for("block", &own.root, 2000).is_some());
        let second = SignedExecutionPayloadEnvelope::read(&s, &own.payload).unwrap();
        let body = with_blobs(feed.maker, &second);
        assert_eq!(post(feed.port, envelopes, &body), 200);
        feed.send(Topic::Payload, &own.payload);
        pause(300);
        let block =
            |slot: u64, root: &Root| format!(r#"{{"slot":"{slot}","block":"{}"}}"#, to_hex(root));
        assert_eq!(
            heard.of("block_gossip"),
            [block(slot_of(&first), &made.root), block(slot, &own.root)]
        );
        assert_eq!(
            heard.of("execution_payload_gossip"),
            [about(&first), about(&second)]
        );
        // Nothing else has come: of twelve kinds, two each.
        assert_eq!(heard.0.lock().unwrap().len(), 24);
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

fn slot_of(signed: &SignedExecutionPayloadEnvelope) -> u64 {
    signed.message.payload.slot_number
}

/// What the event of a payload says.
fn about(signed: &SignedExecutionPayloadEnvelope) -> String {
    let message = &signed.message;
    format!(
        r#"{{"slot":"{}","builder_index":"{}","block_hash":"{}","block_root":"{}"}}"#,
        slot_of(signed),
        message.builder_index,
        to_hex(&message.payload.block_hash),
        to_hex(&message.beacon_block_root)
    )
}

/// The body with which a payload of the maker is handed in.
fn with_blobs(maker: &Maker, signed: &SignedExecutionPayloadEnvelope) -> String {
    let draft = maker.desk.draft(&signed.message.beacon_block_root).unwrap();
    let list = |items: Vec<String>| items.join("\",\"");
    format!(
        r#"{{"signed_execution_payload_envelope":{},"kzg_proofs":["{}"],"blobs":["{}"]}}"#,
        String::from_utf8(to_json(&late(maker), signed)).unwrap(),
        list(draft.blobs.proofs.iter().map(|one| to_hex(one)).collect()),
        list(draft.blobs.blobs.iter().map(|one| to_hex(one)).collect())
    )
}

/// A payload that comes before its block can't be checked, so it is an event only once the block
/// is there.
#[test]
fn a_payload_that_waited_is_an_event_once() {
    let (folder, _) = run_on("waited", Mood::Well, true, &stage(), |feed| {
        let heard = Heard::new(feed.port, MESSAGES);
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Payload, &made.payload);
        pause(200);
        assert!(heard.of("execution_payload_gossip").is_empty());
        feed.send(Topic::Block, &made.block);
        heard.wait_for("execution_payload_gossip", 1);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        assert!(
            feed.wait_for("execution_payload", &made.root, 2000)
                .is_some()
        );
        let s = late(feed.maker);
        let signed = SignedExecutionPayloadEnvelope::read(&s, &made.payload).unwrap();
        assert_eq!(heard.of("execution_payload_gossip"), [about(&signed)]);
        assert_eq!(heard.of("block_gossip").len(), 1);
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The slot whose committee has most of the balance in the test below, so that its votes confirm a
/// block.
const HEAVY: u64 = 14;

/// A genesis for that, with a few seconds more until the first block.
fn heavy_stage() -> Stage {
    Stage {
        spec: rules(),
        change: |state: &mut BeaconState| {
            state.genesis_time += 6;
            let s = rules();
            let mut copy = state.clone();
            let mut shared = Shared::new();
            let mut step = Step::new(&s, &mut copy, &mut shared);
            for index in step.slot_committee(HEAVY).unwrap() {
                let validator = state.validators.edit(index as usize).unwrap();
                validator.withdrawal_credentials[0] = 2;
                validator.effective_balance = 2_048_000_000_000;
                *state.balances.edit(index as usize).unwrap() = 2_048_000_000_000;
            }
        },
        ready: know_builders,
    }
}

/// The fast confirmation rule runs once in each slot as long as somebody listens, once the votes of
/// the slot before count, and each time is an event.
#[test]
fn the_fast_confirmation_rule_is_heard_of_in_each_slot() {
    let (folder, _) = run_on("confirmed", Mood::Well, true, &heavy_stage(), |feed| {
        feed.join();
        let heard = Heard::new(feed.port, "fast_confirmation");
        let mut blocks = vec![(0, feed.maker.node.head)];
        for slot in feed.next_slot()..=HEAVY {
            let made = feed.make(slot);
            feed.send(Topic::Block, &made.block);
            feed.send(Topic::Payload, &made.payload);
            feed.send_columns(&made);
            assert!(feed.wait_for("block", &made.root, 2000).is_some());
            for (subnet, vote) in feed.votes(slot) {
                feed.send(Topic::Vote(subnet), &vote);
            }
            blocks.push((slot, made.root));
        }
        let start = feed.maker.node.store.genesis_time_ms + (HEAVY + 1) * SLOT_MS;
        while milliseconds() < start + SLOT_MS / 4 {
            pause(5);
        }
        let events = heard.of("fast_confirmation");
        assert!(events.len() >= 2, "{events:?}");
        for (i, event) in events.iter().enumerate() {
            let now = HEAVY + 2 + i as u64 - events.len() as u64;
            // The last block is confirmed by the votes that came one by one in its slot.
            let (slot, root) = if now > HEAVY {
                *blocks.last().unwrap()
            } else {
                blocks[0]
            };
            let root = to_hex(&root);
            let expected =
                format!(r#"{{"block":"{root}","slot":"{slot}","current_slot":"{now}"}}"#);
            assert_eq!(*event, expected);
        }
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// What becomes of a block, its columns and its payload, from Gloas on: the block names its bid,
/// each column is an event as soon as it is right, and the head has no payload at first.
#[test]
fn a_payload_that_comes_later_changes_the_head() {
    let topics = "block,data_column_sidecar,head,head_v2,execution_payload";
    let (folder, _) = run_on("later", Mood::Well, true, &stage(), |feed| {
        feed.join();
        let heard = Heard::new(feed.port, topics);
        let slot = feed.next_slot();
        let made = feed.make(slot);
        let column = |made: &Made, slot: u64, place: usize| {
            let (index, root) = (made.columns[place].0, to_hex(&made.root));
            format!(r#"{{"block_root":"{root}","index":"{index}","slot":"{slot}"}}"#)
        };
        let send_column = |feed: &mut Feed, made: &Made, place: usize| {
            let (subnet, data) = &made.columns[place];
            feed.send(Topic::Column(*subnet), data);
        };
        feed.send(Topic::Block, &made.block);
        heard.wait_for("block", 1);
        heard.wait_for("head_v2", 1);
        // One column, twice.
        send_column(feed, &made, 0);
        heard.wait_for("data_column_sidecar", 1);
        send_column(feed, &made, 0);
        pause(100);
        assert_eq!(heard.of("data_column_sidecar"), [column(&made, slot, 0)]);
        assert_eq!(heard.of("head_v2").len(), 1);
        feed.send(Topic::Payload, &made.payload);
        send_column(feed, &made, 1);
        heard.wait_for("execution_payload", 1);
        heard.wait_for("head_v2", 2);

        // The columns of the next block come before it.
        let next = feed.next_slot();
        let early = feed.make(next);
        feed.send_columns(&early);
        pause(100);
        assert_eq!(heard.of("data_column_sidecar").len(), 2);
        feed.send(Topic::Block, &early.block);
        heard.wait_for("data_column_sidecar", 4);
        feed.send(Topic::Payload, &early.payload);
        heard.wait_for("execution_payload", 2);
        heard.wait_for("head_v2", 4);
        pause(100);
        let mut columns = heard.of("data_column_sidecar");
        columns[2..].sort();
        let mut wanted = Vec::new();
        for (made, slot) in [(&made, slot), (&early, next)] {
            wanted.push(column(made, slot, 0));
            wanted.push(column(made, slot, 1));
        }
        assert_eq!(columns, wanted);

        let s = late(feed.maker);
        let mut blocks = Vec::new();
        for (made, slot) in [(&made, slot), (&early, next)] {
            let signed = SignedBeaconBlock::read(&s, &made.block).unwrap();
            let bid = &signed.message.body.signed_execution_payload_bid.message;
            blocks.push((
                slot,
                to_hex(&made.root),
                format!(
                    r#""builder_index":"{}","block_hash":"{}"}}"#,
                    bid.builder_index,
                    to_hex(&bid.block_hash)
                ),
            ));
        }
        for (event, (slot, root, bid)) in heard.of("block").iter().zip(&blocks) {
            assert!(event.starts_with(&format!(r#"{{"slot":"{slot}","block":"{root}","#)));
            assert!(event.ends_with(bid), "{event}");
        }
        // The old kind of event is only for another block.
        assert_eq!(heard.of("head").len(), 2);
        let mut heads = Vec::new();
        for event in heard.of("head_v2") {
            let event = json::parse(event.as_bytes()).unwrap();
            let data = event.get("data").unwrap();
            let text = |name: &str| data.get(name).unwrap().text().unwrap().to_string();
            heads.push((text("slot"), text("block"), text("payload_status")));
        }
        let mut wanted = Vec::new();
        for (slot, root, _) in &blocks {
            for status in ["empty", "full"] {
                wanted.push((slot.to_string(), root.clone(), status.to_string()));
            }
        }
        assert_eq!(heads, wanted);

        // Somebody hands in a payload after one of its columns has come.
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        heard.wait_for("block", 3);
        send_column(feed, &made, 0);
        heard.wait_for("data_column_sidecar", 5);
        let signed = SignedExecutionPayloadEnvelope::read(&s, &made.payload).unwrap();
        let body = with_blobs(feed.maker, &signed);
        let path = "/eth/v1/beacon/execution_payload_envelopes";
        assert_eq!(post(feed.port, path, &body), 200);
        heard.wait_for("execution_payload", 3);
        pause(100);
        let columns = heard.of("data_column_sidecar");
        for place in 0..2 {
            let wanted = column(&made, slot, place);
            assert_eq!(columns.iter().filter(|one| **one == wanted).count(), 1);
        }
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The attributes of the payload that the node has its execution client build for a validator
/// here, each time they change.
#[test]
fn the_attributes_of_the_next_payload_are_an_event() {
    let (folder, _) = run_on("attributes", Mood::Well, true, &stage(), |feed| {
        feed.join();
        let heard = Heard::new(feed.port, "payload_attributes");
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        assert!(
            feed.wait_for("execution_payload", &made.root, 2000)
                .is_some()
        );
        // Nobody works through the node, so it has nothing built.
        let next = slot + 1;
        let start = feed.maker.node.store.genesis_time_ms + next * SLOT_MS;
        while milliseconds() < start {
            pause(5);
        }
        assert!(heard.of("payload_attributes").is_empty());

        let everyone: Vec<String> = (0..64)
            .map(|index| {
                let recipient = to_hex(&[7; 20]);
                format!(r#"{{"validator_index":"{index}","fee_recipient":"{recipient}"}}"#)
            })
            .collect();
        let path = "/eth/v1/validator/prepare_beacon_proposer";
        assert_eq!(
            post(feed.port, path, &format!("[{}]", everyone.join(","))),
            200
        );
        heard.wait_for("payload_attributes", 1);
        // The maker prepares the same for the same slot.
        let after = next + 1;
        while milliseconds() + SLOT_MS / 5 < start + SLOT_MS {
            pause(5);
        }
        let s = late(feed.maker);
        let maker = &mut *feed.maker;
        maker.node.tick();
        maker.desk.prepare(&mut maker.node);
        let duties = maker.api(|api| api.block_duties(after / 8, 1));
        let duties = duties.unwrap().list;
        let duty = duties.iter().find(|duty| duty.slot == after).unwrap();
        let ready = maker.desk.ready.as_ref().unwrap();
        assert_eq!((ready.slot, ready.parent), (after, made.root));
        let errand = ready.errand.as_ref().unwrap();
        let attributes = &errand.attributes;
        let withdrawals = Seq::<Withdrawal, ()>::new(attributes.withdrawals.clone());
        let last = |root: &Root| to_hex(&maker.node.payload_of(root));
        let store = &maker.node.store;
        let expected = format!(
            "{{\"version\":\"gloas\",\"data\":{{\"proposer_index\":\"{}\",\
             \"proposal_slot\":\"{after}\",\"parent_block_root\":\"{root}\",\
             \"parent_block_hash\":\"{}\",\"safe_block_hash\":\"{}\",\
             \"finalized_block_hash\":\"{}\",\"payload_attributes\":{{\"timestamp\":\"{}\",\
             \"prev_randao\":\"{}\",\"suggested_fee_recipient\":\"{}\",\"withdrawals\":{},\
             \"parent_beacon_block_root\":\"{root}\",\"slot_number\":\"{after}\",\
             \"target_gas_limit\":\"{}\"}}}}}}",
            duty.validator_index,
            to_hex(&errand.parent_hash),
            last(&store.justified.root),
            last(&store.finalized.root),
            (store.genesis_time_ms + after * SLOT_MS) / 1000,
            to_hex(&attributes.prev_randao),
            to_hex(&[7; 20]),
            String::from_utf8(to_json(&s, &withdrawals)).unwrap(),
            attributes.target_gas_limit,
            root = to_hex(&made.root),
        );
        assert_eq!(heard.of("payload_attributes"), [expected]);
    });
    std::fs::remove_dir_all(&folder).unwrap();
}
