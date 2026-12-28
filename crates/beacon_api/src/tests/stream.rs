// The stream of events: who gets which, and that they look as the specification says.

use super::{BLOCK, STATE, small};
use crate::*;
use json::Json;
use types::network::{
    PayloadAttestationMessage, SignedContributionAndProof, SignedProposerPreferences,
    SingleAttestation,
};
use types::{
    Attestation, AttesterSlashing, Checkpoint, Fork, ProposerSlashing, SignedBlsToExecutionChange,
    SignedExecutionPayloadBid, SignedVoluntaryExit, Spec, Ssz, Withdrawal,
};

/// The examples of the Beacon API's specification, with shorter hashes. Where the values are of
/// one kind only, one is left.
const EXAMPLES: [(&str, &str); 20] = [
    (
        "head",
        r#"{"slot":"10", "block":"0x9a", "state":"0x60", "epoch_transition":false, "previous_duty_dependent_root":"0x5e", "current_duty_dependent_root":"0x5e", "execution_optimistic": false}"#,
    ),
    (
        "head_v2",
        r#"{"version": "gloas", "data":{"slot":"10", "block":"0x9a", "state":"0x60", "payload_status": "empty", "epoch_transition":false, "current_epoch_dependent_root":"0x5e", "next_epoch_dependent_root":"0x5e", "execution_optimistic": false}}"#,
    ),
    (
        "block",
        r#"{"slot":"10", "block":"0x9a", "execution_optimistic": false, "builder_index":"42", "block_hash":"0x12"}"#,
    ),
    ("block_gossip", r#"{"slot":"10", "block":"0x9a"}"#),
    (
        "attestation",
        r#"{"aggregation_bits":"0x01", "data":{"slot":"1", "index":"1", "beacon_block_root":"0xcf", "source":{"epoch":"1", "root":"0xcf"}, "target":{"epoch":"1", "root":"0xcf"}}, "signature":"0x1b", "committee_bits":"0x00"}"#,
    ),
    (
        "single_attestation",
        r#"{"committee_index":"1", "attester_index": "1", "data":{"slot":"1", "index":"1", "beacon_block_root":"0xcf", "source":{"epoch":"1", "root":"0xcf"}, "target":{"epoch":"1", "root":"0xcf"}}, "signature":"0x1b"}"#,
    ),
    (
        "voluntary_exit",
        r#"{"message":{"epoch":"1", "validator_index":"1"}, "signature":"0x1b"}"#,
    ),
    (
        "proposer_slashing",
        r#"{"signed_header_1":{"message":{"slot":"0","proposer_index":"0","parent_root":"0x00","state_root":"0x00","body_root":"0x00"},"signature":"0x00"},"signed_header_2":{"message":{"slot":"0","proposer_index":"0","parent_root":"0x00","state_root":"0x00","body_root":"0x00"},"signature":"0x00"}}"#,
    ),
    (
        "attester_slashing",
        r#"{"attestation_1":{"attesting_indices":["0", "1"],"data":{"slot":"0","index":"0","beacon_block_root":"0x00","source":{"epoch":"0","root":"0x00"},"target":{"epoch":"0","root":"0x00"}},"signature":"0x00"},"attestation_2":{"attesting_indices":["0", "1"],"data":{"slot":"0","index":"0","beacon_block_root":"0x00","source":{"epoch":"0","root":"0x00"},"target":{"epoch":"0","root":"0x00"}},"signature":"0x00"}}"#,
    ),
    (
        "bls_to_execution_change",
        r#"{"message":{"validator_index":"1", "from_bls_pubkey":"0x93", "to_execution_address":"0x9B"}, "signature":"0x1b"}"#,
    ),
    (
        "finalized_checkpoint",
        r#"{"block":"0x9a", "state":"0x60", "epoch":"2", "execution_optimistic": false }"#,
    ),
    (
        "chain_reorg",
        r#"{"slot":"200", "depth":"50", "old_head_block":"0x9a", "new_head_block":"0x76", "old_head_state":"0x9a", "new_head_state":"0x60", "epoch":"2", "execution_optimistic": false}"#,
    ),
    (
        "contribution_and_proof",
        r#"{"message": {"aggregator_index": "997", "contribution": {"slot": "168097", "beacon_block_root": "0x56", "subcommittee_index": "0", "aggregation_bits": "0xff", "signature": "0x85"}, "selection_proof": "0x87"}, "signature": "0xac"}"#,
    ),
    (
        "data_column_sidecar",
        r#"{"block_root": "0xcf", "index": "1", "slot": "1"}"#,
    ),
    (
        "payload_attributes",
        r#"{"version": "gloas", "data": {"proposer_index": "123", "proposal_slot": "10", "parent_block_root": "0xcf", "parent_block_hash": "0x9a", "safe_block_hash": "0x9a", "finalized_block_hash": "0x9a", "payload_attributes": {"timestamp": "123456", "prev_randao": "0xcf", "suggested_fee_recipient": "0x00", "withdrawals": [{"index": "5", "validator_index": "10", "address": "0x00", "amount": "15640"}], "parent_beacon_block_root": "0xcf", "slot_number": "10", "target_gas_limit": "60000000"}}}"#,
    ),
    (
        "execution_payload_gossip",
        r#"{"slot":"10", "builder_index":"42", "block_hash":"0x12", "block_root":"0x9a"}"#,
    ),
    (
        "execution_payload_bid",
        r#"{"version":"gloas", "data":{"message": {"parent_block_hash": "0x9a", "parent_block_root": "0xcf", "block_hash": "0x12", "prev_randao": "0xcf", "fee_recipient": "0x00", "gas_limit": "30000000", "builder_index": "42", "slot": "10", "value": "1000000000", "execution_payment": "0", "blob_kzg_commitments": ["0x1b"], "execution_requests_root": "0xcf"}, "signature": "0x1b"}}"#,
    ),
    (
        "payload_attestation_message",
        r#"{"version":"gloas", "data":{"validator_index": "123", "data": {"beacon_block_root": "0x9a", "slot": "10", "payload_present": true, "blob_data_available": true}, "signature": "0x1b"}}"#,
    ),
    (
        "fast_confirmation",
        r#"{"block": "0xcf", "slot": "1", "current_slot": "2"}"#,
    ),
    (
        "proposer_preferences",
        r#"{"version":"gloas", "data":{"message": {"dependent_root": "0xcf", "proposal_slot": "32", "validator_index": "123", "fee_recipient": "0x00", "target_gas_limit": "60000000"}, "signature": "0x1b"}}"#,
    ),
];

/// What a value is: its members with their names in their order, and the kinds of the others.
fn form(value: &Json) -> String {
    match value {
        Json::Null => "null".to_string(),
        Json::Bool(_) => "bool".to_string(),
        Json::Number(_) => "bare number".to_string(),
        Json::Text(text) if text.starts_with("0x") => "bytes".to_string(),
        Json::Text(text) if text.parse::<u64>().is_ok() => "number".to_string(),
        Json::Text(_) => "name".to_string(),
        Json::List(items) => format!("[{}]", form(&items[0])),
        Json::Object(members) => {
            let members: Vec<String> = members
                .iter()
                .map(|(name, value)| format!("{name}: {}", form(value)))
                .collect();
            format!("{{{}}}", members.join(", "))
        }
    }
}

fn next_payload(withdrawals: &[Withdrawal]) -> NextPayload<'_> {
    NextPayload {
        slot: 10,
        proposer: 123,
        parent_root: BLOCK,
        parent_number: 9,
        parent_hash: [2; 32],
        safe_hash: [3; 32],
        finalized_hash: [4; 32],
        timestamp: 123456,
        prev_randao: [5; 32],
        fee_recipient: [6; 20],
        withdrawals,
        target_gas_limit: 60_000_000,
    }
}

/// One event of each topic in the examples.
fn samples(s: &Spec) -> Vec<Event> {
    let head = HeadChange {
        slot: 10,
        block: BLOCK,
        state: STATE,
        is_epoch_transition: false,
        previous_dependent_root: BLOCK,
        current_dependent_root: BLOCK,
        is_optimistic: false,
        is_full: false,
    };
    let reorg = Reorg {
        slot: 200,
        depth: 50,
        old_block: BLOCK,
        new_block: BLOCK,
        old_state: STATE,
        new_state: STATE,
        epoch: 2,
        is_optimistic: false,
    };
    let checkpoint = Checkpoint {
        epoch: 2,
        root: BLOCK,
    };
    let mut slashing = AttesterSlashing::zero(s);
    slashing.attestation_1.attesting_indices.push(1);
    slashing.attestation_2.attesting_indices.push(1);
    let mut bid = SignedExecutionPayloadBid::zero(s);
    bid.message.blob_kzg_commitments.push([1; 48]);
    vec![
        Event::head(&head),
        Event::head_v2(Fork::Gloas, &head),
        Event::block(10, &BLOCK, Some((42, &BLOCK)), false),
        Event::block_gossip(10, &BLOCK),
        Event::attestation(s, &Attestation::zero(s)),
        Event::single_attestation(s, &SingleAttestation::zero(s)),
        Event::voluntary_exit(s, &SignedVoluntaryExit::zero(s)),
        Event::proposer_slashing(s, &ProposerSlashing::zero(s)),
        Event::attester_slashing(s, &slashing),
        Event::bls_to_execution_change(s, &SignedBlsToExecutionChange::zero(s)),
        Event::finalized_checkpoint(&checkpoint, &STATE, false),
        Event::chain_reorg(&reorg),
        Event::contribution_and_proof(s, &SignedContributionAndProof::zero(s)),
        Event::data_column_sidecar(1, &BLOCK, 1),
        Event::payload_attributes(s, &next_payload(&[Withdrawal::zero(s)])),
        Event::execution_payload(10, 42, &BLOCK, &BLOCK, None),
        Event::execution_payload_bid(s, &bid),
        Event::payload_attestation_message(s, &PayloadAttestationMessage::zero(s)),
        Event::fast_confirmation(1, &BLOCK, 2),
        Event::proposer_preferences(s, &SignedProposerPreferences::zero(s)),
    ]
}

#[test]
fn events_look_as_the_specification_says() {
    let s = Spec::minimal(Fork::Gloas);
    let events = samples(&s);
    assert_eq!(events.len(), EXAMPLES.len());
    for (event, (topic, example)) in events.iter().zip(EXAMPLES) {
        assert_eq!(event.topic().name(), topic);
        let text = std::str::from_utf8(event.as_bytes()).unwrap();
        let data = text
            .strip_prefix(&format!("event: {topic}\ndata: "))
            .and_then(|rest| rest.strip_suffix("\n\n"))
            .unwrap();
        // A line break would end the data.
        assert!(!data.contains('\n'));
        let (ours, theirs) = [data, example]
            .map(|text| json::parse(text.as_bytes()).unwrap())
            .into();
        assert_eq!(form(&ours), form(&theirs), "{topic}");
    }
}

/// The attributes are those that the Engine API has for the fork of the payload's slot.
#[test]
fn payload_attributes_in_each_fork() {
    let withdrawals = [Withdrawal::zero(&Spec::minimal(Fork::Gloas))];
    let next = next_payload(&withdrawals);
    let members = |fork: Fork| -> [String; 2] {
        let event = Event::payload_attributes(&Spec::minimal(fork), &next);
        let text = std::str::from_utf8(event.as_bytes()).unwrap();
        let data = json::parse(text.split_once("data: ").unwrap().1.as_bytes()).unwrap();
        assert_eq!(data.get("version").unwrap().text(), Some(fork.name()));
        let data = data.get("data").unwrap();
        [data, data.get("payload_attributes").unwrap()].map(|value| match value {
            Json::Object(members) => {
                let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
                names.join(" ")
            }
            _ => String::new(),
        })
    };
    let before = "proposer_index proposal_slot parent_block_root parent_block_number \
                  parent_block_hash payload_attributes";
    let first = "timestamp prev_randao suggested_fee_recipient";
    assert_eq!(members(Fork::Bellatrix), [before, first]);
    let second = format!("{first} withdrawals");
    assert_eq!(members(Fork::Capella), [before, &second]);
    let third = format!("{second} parent_beacon_block_root");
    assert_eq!(members(Fork::Deneb), [before, &third]);
    assert_eq!(members(Fork::Fulu), [before, &third]);
    let last = format!("{third} slot_number target_gas_limit");
    let after = "proposer_index proposal_slot parent_block_root parent_block_hash \
                 safe_block_hash finalized_block_hash payload_attributes";
    assert_eq!(members(Fork::Gloas), [after, &last]);
}

/// Nobody gets what they haven't asked for, and the node hears what they have asked for.
#[test]
fn each_client_gets_its_topics() {
    let s = Spec::minimal(Fork::Gloas);
    let events = samples(&s);
    let mut node = small(Fork::Gloas);
    for (topic, _) in EXAMPLES {
        let mut connection = Connection::new();
        let request = format!("GET /eth/v1/events?topics={topic} HTTP/1.1\r\nHost: a\r\n\r\n");
        connection.receive(request.as_bytes());
        assert_eq!(connection.topics(), Topics::default());
        connection.serve(&mut node);
        let topics = connection.topics();
        assert_eq!(node.listeners.pop(), Some(topics));
        while !connection.to_send().is_empty() {
            connection.sent(connection.to_send().len());
        }
        for event in &events {
            connection.publish(event);
            let is_wanted = event.topic().name() == topic;
            assert_eq!(topics.has(event.topic()), is_wanted);
            let wanted: &[u8] = if is_wanted { event.as_bytes() } else { &[] };
            assert_eq!(connection.to_send(), wanted);
            connection.sent(wanted.len());
        }
    }
    assert!(node.listeners.is_empty());
}

/// If events are lost, only the streams of those who wanted them end, and only once they have
/// sent what came before.
#[test]
fn a_stream_with_a_gap_ends() {
    let mut node = small(Fork::Gloas);
    let mut connection = Connection::new();
    connection.receive(b"GET /eth/v1/events?topics=block,head HTTP/1.1\r\nHost: a\r\n\r\n");
    connection.serve(&mut node);
    let event = Event::block(1, &BLOCK, None, false);
    connection.publish(&event);
    let mut lost = Topics::default();
    connection.miss(lost);
    lost.add(Topic::BlockGossip);
    connection.miss(lost);
    assert!(connection.has_events());
    lost.add(Topic::Head);
    connection.miss(lost);
    connection.publish(&event);
    assert!(!connection.has_events() && !connection.is_over());
    let mut sent = Vec::new();
    while !connection.to_send().is_empty() {
        sent.extend_from_slice(connection.to_send());
        connection.sent(connection.to_send().len());
    }
    let sent = String::from_utf8(sent).unwrap();
    assert_eq!(sent.matches("event: block\n").count(), 1);
    assert!(connection.is_over());
}

/// Each topic has a bit of its own.
#[test]
fn sets_of_topics() {
    let names = "head,head_v2,block,block_gossip,attestation,single_attestation,voluntary_exit,\
                 bls_to_execution_change,proposer_slashing,attester_slashing,finalized_checkpoint,\
                 chain_reorg,contribution_and_proof,light_client_finality_update,\
                 light_client_optimistic_update,payload_attributes,data_column_sidecar,\
                 execution_payload,execution_payload_gossip,execution_payload_available,\
                 execution_payload_bid,payload_attestation_message,fast_confirmation,\
                 proposer_preferences";
    let names: Vec<&str> = names.split(',').collect();
    assert_eq!(names.len(), 24);
    let mut all = Topics::default();
    for name in &names {
        let topic = Topic::from_name(name).unwrap();
        assert_eq!(topic.name(), *name);
        let alone = Topics::parse(&[name]).unwrap();
        assert!(!all.has(topic) && !all.meets(alone));
        for other in &names {
            let is_it = alone.has(Topic::from_name(other).unwrap());
            assert_eq!(is_it, name == other);
        }
        all.join(alone);
        assert!(all.has(topic) && all.meets(alone));
    }
    assert_eq!(Topics::parse(&names), Ok(all));
    assert_eq!(Topics::parse(&["head", "heads"]), Err("heads".to_string()));
    assert_eq!(Topics::parse(&[]), Err(String::new()));
}
