// What is new for validators since Gloas, where payloads come apart from their blocks.

use super::serving::*;
use super::{Small, exchange, get, get_as, small, split};
use crate::contents::{EnvelopeContents, LateBlockContents};
use crate::*;
use types::network::*;
use types::{
    Aside, BeaconBlock, ExecutionPayloadEnvelope, Extra, Fork, PayloadAttestation,
    PayloadAttestationData, Seq, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, Spec,
    Ssz, encode,
};

const BUILDERS: &str = r#"{"min_bid":"0","builder_boost_factor":"100","builders":[]}"#;

pub fn data(slot: u64) -> PayloadAttestationData {
    PayloadAttestationData {
        beacon_block_root: [7; 32],
        slot,
        payload_present: true,
        blob_data_available: false,
    }
}

pub fn attestation(s: &Spec) -> PayloadAttestation {
    PayloadAttestation {
        aggregation_bits: bits(s, 0),
        data: data(8),
        signature: [2; 96],
    }
}

pub fn preferences() -> SignedProposerPreferences {
    SignedProposerPreferences {
        message: ProposerPreferences {
            dependent_root: [1; 32],
            proposal_slot: 40,
            validator_index: 3,
            fee_recipient: [4; 20],
            target_gas_limit: 60_000_000,
        },
        signature: [5; 96],
        pq_signature: types::Seq::new(Vec::new()),
    }
}

pub fn envelope(s: &Spec) -> SignedExecutionPayloadEnvelope {
    let mut signed = SignedExecutionPayloadEnvelope::zero(s);
    signed.signature = [6; 96];
    signed.message.payload.slot_number = 9;
    signed.message.payload.transactions.push(Seq::new(vec![1]));
    signed.message.beacon_block_root = [7; 32];
    signed
}

fn message(index: u64) -> PayloadAttestationMessage {
    PayloadAttestationMessage {
        validator_index: index,
        data: data(8),
        signature: [3; 96],
        pq_signature: types::Seq::new(Vec::new()),
    }
}

fn text<T: ToJson>(s: &Spec, value: &T) -> String {
    String::from_utf8(to_json(s, value)).unwrap()
}

/// Asks with a body, for an answer in some form.
fn ask(
    node: &mut Small,
    path: &str,
    wanted: &str,
    form: &str,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let fork = node.spec.fork.name();
    let length = body.len();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: a\r\nAccept: {wanted}\r\nContent-Type: {form}\r\n\
         Eth-Consensus-Version: {fork}\r\nContent-Length: {length}\r\n\r\n"
    );
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    split(&exchange(node, &bytes).0)
}

#[test]
fn there_and_back() {
    for fork in [Fork::Gloas, Fork::Heze] {
        for s in [Spec::minimal(fork), Spec::mainnet(fork)] {
            round_trip(&s, &attestation(&s));
            round_trip(&s, &preferences());
            round_trip(&s, &message(1));
            round_trip(&s, &envelope(&s));
        }
    }
}

#[test]
fn duties() {
    let mut node = small(Fork::Gloas);
    let (root, key) = ("0d".repeat(32), "0a".repeat(48));
    let duty = format!(r#"{{"pubkey":"0x{key}","validator_index":"6","slot":"7"}}"#);
    let wanted =
        format!(r#"{{"dependent_root":"0x{root}","execution_optimistic":true,"data":[{duty}]}}"#);
    let path = "/eth/v1/validator/duties/ptc/3";
    assert_eq!(post(&mut node, path, r#"["6","5"]"#), (200, wanted));
    assert_eq!(node.serving.asked, ["payloads 3 [6, 5]"]);
}

#[test]
fn payload_data() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v1/validator/payload_attestation_data?slot=9";
    // Without a block, there is nothing to say, and no body.
    let (status, head, body) = get_as(&mut node, path, JSON);
    assert_eq!((status, body.len()), (204, 0));
    assert!(head.starts_with("HTTP/1.1 204 No Content") && !head.contains("Content-Length"));
    node.serving.has_block = true;
    let text = text(&s, &data(9));
    let wanted = format!(r#"{{"version":"gloas","data":{text}}}"#);
    assert_eq!(get(&mut node, path), (200, wanted));
    let (status, head, body) = get_as(&mut node, path, SSZ);
    assert!(status == 200 && head.contains("Eth-Consensus-Version: gloas\r\n"));
    assert_eq!(body, encode(&s, &data(9)));
    assert_eq!(body.len(), 42);
    node.serving.refusal = Some(Refusal::Behind);
    assert_eq!(get(&mut node, path).0, 503);
    let path = "/eth/v1/validator/payload_attestation_data";
    assert_eq!(get(&mut node, path), error(400, "slot is missing"));
    let mut node = small(Fork::Fulu);
    let message = "payloads only come apart from their blocks since Gloas";
    let path = "/eth/v1/validator/payload_attestation_data?slot=9";
    assert_eq!(get(&mut node, path), error(400, message));
}

#[test]
fn blocks_and_payloads() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let randao = format!("0x{}", "0f".repeat(96));
    let start = format!("/eth/v4/validator/blocks/9?randao_reveal={randao}");
    let full = format!(
        "{start}&include_payload=true&graffiti=0x{}",
        "0c".repeat(32)
    );
    let block = signed_block(&s).message;
    let wanted = LateBlockContents {
        block: block.clone(),
        execution_payload_envelope: envelope(&s).message,
        kzg_proofs: Seq::new(Vec::new()),
        blobs: Seq::new(Vec::new()),
    };
    let (status, head, body) = ask(&mut node, &full, SSZ, JSON, BUILDERS.as_bytes());
    assert_eq!(status, 200);
    for field in [
        "Eth-Consensus-Version: gloas",
        "Eth-Execution-Payload-Included: true",
        "Eth-Execution-Payload-Value: 256",
        "Eth-Consensus-Block-Value: 0",
    ] {
        assert!(head.lines().any(|line| line == field), "{head}");
    }
    assert!(body == encode(&s, &wanted));
    // Four places, and then the block.
    assert_eq!(body[..4], [16, 0, 0, 0]);
    let mut bytes = [0; 20].to_vec();
    bytes[16] = 20;
    let (status, _, body) = ask(&mut node, &full, JSON, SSZ, &bytes);
    let expected = format!(
        r#"{{"version":"gloas","consensus_block_value":"0","execution_payload_value":"256","execution_payload_included":true,"data":{}}}"#,
        text(&s, &wanted)
    );
    assert!(status == 200 && body == expected.as_bytes());
    // Only the block, whose payload can be asked for on its own.
    let half = format!("{start}&include_payload=false");
    let (status, head, body) = ask(&mut node, &half, SSZ, JSON, BUILDERS.as_bytes());
    assert!(status == 200 && head.contains("Eth-Execution-Payload-Included: false\r\n"));
    assert!(BeaconBlock::read(&s, &body).unwrap() == block);
    let root = "07".repeat(32);
    let path = format!("/eth/v1/validator/execution_payload_envelopes/9/0x{root}");
    let (status, _, body) = get_as(&mut node, &path, SSZ);
    assert!(status == 200);
    assert!(ExecutionPayloadEnvelope::read(&s, &body).unwrap() == envelope(&s).message);
    let expected = text(&s, &envelope(&s).message);
    let expected = format!(r#"{{"version":"gloas","data":{expected}}}"#);
    assert_eq!(get(&mut node, &path), (200, expected));
    assert_eq!(
        node.serving.asked,
        [
            "new block 9 15 12 100 0",
            "new block 9 15 12 0 0",
            "new block 9 15 0 100 0",
            "envelope 9 7",
            "envelope 9 7"
        ]
    );
    for (path, body, message) in [
        (&start, BUILDERS, "include_payload is missing"),
        (
            &format!("{start}&include_payload=1"),
            BUILDERS,
            "Invalid include_payload: 1",
        ),
        (&half, "", "the body doesn't say which builders to ask"),
        (&half, "{}", "the body doesn't say which builders to ask"),
    ] {
        assert_eq!(
            post_versioned(&mut node, path, JSON, body.as_bytes()),
            error(400, message)
        );
    }
    let message = "the header Eth-Consensus-Version is missing";
    assert_eq!(post(&mut node, &half, BUILDERS), error(400, message));
    let mut old = small(Fork::Fulu);
    let message = "payloads only come apart from their blocks since Gloas";
    let found = post_versioned(&mut old, &half, JSON, BUILDERS.as_bytes());
    assert_eq!(found, error(400, message));
}

#[test]
fn payloads_to_publish() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v1/beacon/execution_payload_envelopes?broadcast_validation=gossip";
    let contents = EnvelopeContents {
        signed_execution_payload_envelope: envelope(&s),
        kzg_proofs: Seq::new(vec![[1; 48]; 128]),
        blobs: Seq::new(vec![Seq::new(vec![7; 131_072])]),
    };
    let fields = |form: &str, has_blobs: &str| {
        format!(
            "Content-Type: {form}\r\nEth-Consensus-Version: gloas\r\nEth-Blob-Data-Included: {has_blobs}\r\n"
        )
    };
    let lone = (encode(&s, &envelope(&s)), to_json(&s, &envelope(&s)));
    let whole = (encode(&s, &contents), to_json(&s, &contents));
    for ((ssz, json), has_blobs) in [(&lone, "false"), (&whole, "true")] {
        for (form, body) in [(SSZ, ssz), (JSON, json)] {
            let found = post_as(&mut node, path, &fields(form, has_blobs), body);
            assert_eq!(found, empty(200));
        }
        // The header decides what the body is.
        let other = if has_blobs == "true" { "false" } else { "true" };
        assert_eq!(post_as(&mut node, path, &fields(SSZ, other), ssz).0, 400);
        assert_eq!(post_as(&mut node, path, &fields(JSON, other), json).0, 400);
    }
    assert_eq!(node.serving.envelopes.len(), 4);
    for (at, taken) in node.serving.envelopes.iter().enumerate() {
        assert!(taken.signed == envelope(&s) && taken.fork == Fork::Gloas);
        let blobs = (vec![[1; 48]; 128], vec![vec![7; 131_072]]);
        assert!(taken.blobs == (at >= 2).then_some(blobs));
    }
    node.serving.is_useless = true;
    let found = post_as(&mut node, path, &fields(SSZ, "false"), &lone.0);
    assert_eq!(found, empty(202));

    let message = "the header Eth-Blob-Data-Included is missing";
    let found = post_versioned(&mut node, path, SSZ, &lone.0);
    assert_eq!(found, error(400, message));
    let found = post_as(&mut node, path, &fields(SSZ, "maybe"), &lone.0);
    let message = "Eth-Blob-Data-Included is neither true nor false";
    assert_eq!(found, error(400, message));
    let mut old = small(Fork::Fulu);
    assert_eq!(post_versioned(&mut old, path, SSZ, &lone.0).0, 400);
    // A payload can be longer than other things.
    let long = vec![0; 9 << 20];
    assert_eq!(
        post_as(&mut node, path, &fields(SSZ, "false"), &long).0,
        400
    );
    let path = "/eth/v1/beacon/pool/payload_attestations";
    assert_eq!(post_versioned(&mut node, path, SSZ, &long).0, 413);
}

#[test]
fn what_is_handed_in() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v1/beacon/pool/payload_attestations";
    let mut ssz = encode(&s, &message(1));
    ssz.extend_from_slice(&encode(&s, &message(2)));
    assert_eq!(post_versioned(&mut node, path, SSZ, &ssz), empty(200));
    let json = list(&s, vec![message(3)]);
    assert_eq!(
        post_versioned(&mut node, path, JSON, json.as_bytes()),
        empty(200)
    );
    let wishes = "/eth/v1/validator/proposer_preferences";
    let ssz = encode(&s, &preferences());
    assert_eq!(post_versioned(&mut node, wishes, SSZ, &ssz), empty(200));
    let json = list(&s, vec![preferences()]);
    assert_eq!(
        post_versioned(&mut node, wishes, JSON, json.as_bytes()),
        empty(200)
    );
    let mut expected = Vec::new();
    for index in 1..4 {
        expected.push(Handed::PayloadVote(message(index)));
    }
    expected.push(Handed::Preferences(preferences()));
    expected.push(Handed::Preferences(preferences()));
    assert!(node.serving.handed == expected);
    // One that is refused doesn't keep the others back.
    let at = node.serving.asked.len();
    node.serving.only = vec![at];
    node.serving.refusal = Some(Refusal::Bad("no".to_string()));
    let json = list(&s, vec![message(3), message(4)]);
    let (status, body) = post_versioned(&mut node, path, JSON, json.as_bytes());
    assert!(status == 400 && body.contains(r#""failures":[{"index":0,"message":"no"}]"#));
    assert_eq!(node.serving.handed.len(), 6);

    let mut old = small(Fork::Fulu);
    assert_eq!(post_versioned(&mut old, path, JSON, b"[]").0, 400);
    // Preferences are for a slot ahead, which can be the first in Gloas.
    let json = list(&s, vec![preferences()]);
    assert_eq!(
        post_versioned(&mut old, wishes, JSON, json.as_bytes()),
        empty(200)
    );
}

#[test]
fn what_is_known() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v1/beacon/pool/payload_attestations";
    let one = text(&s, &attestation(&s));
    let expected = format!(r#"{{"version":"gloas","data":[{one},{one}]}}"#);
    assert_eq!(get(&mut node, path), (200, expected));
    let (status, _, body) = get_as(&mut node, &format!("{path}?slot=8"), SSZ);
    assert!(status == 200 && body == encode(&s, &attestation(&s)).repeat(2));
    let path = "/eth/v1/beacon/proposer_preferences";
    let one = text(&s, &preferences());
    let expected = format!(r#"{{"version":"gloas","data":[{one}]}}"#);
    let asked = format!("{path}?slot=40&dependent_root=0x{}", "01".repeat(32));
    assert_eq!(get(&mut node, &asked), (200, expected));
    assert_eq!(get_as(&mut node, path, SSZ).2, encode(&s, &preferences()));
    assert_eq!(
        node.serving.asked,
        [
            "payload votes None",
            "payload votes Some(8)",
            "preferences Some(40) Some(1)",
            "preferences None None"
        ]
    );
}

#[test]
fn bids_of_builders() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v1/beacon/execution_payload_bids";
    let mut bid = SignedExecutionPayloadBid::zero(&s);
    bid.message.value = 7;
    bid.message.blob_kzg_commitments.push([1; 48]);
    let (ssz, json) = (encode(&s, &bid), to_json(&s, &bid));
    assert_eq!(post_versioned(&mut node, path, SSZ, &ssz), empty(200));
    assert_eq!(post_versioned(&mut node, path, JSON, &json), empty(200));
    assert!(node.serving.handed == [Handed::Bid(bid.clone()), Handed::Bid(bid)]);
    assert_eq!(post_versioned(&mut node, path, SSZ, &ssz[1..]).0, 400);
    assert_eq!(post_versioned(&mut node, path, JSON, b"[]").0, 400);
    let field = format!("Content-Type: {SSZ}\r\n");
    let message = "the header Eth-Consensus-Version is missing";
    assert_eq!(post_as(&mut node, path, &field, &ssz), error(400, message));
    // A bid of another fork than the header's could be read wrongly.
    let field = format!("{field}Eth-Consensus-Version: heze\r\n");
    assert_eq!(post_as(&mut node, path, &field, &ssz).0, 400);
    node.serving.refusal = Some(Refusal::Bad("no".to_string()));
    assert_eq!(post_versioned(&mut node, path, SSZ, &ssz), error(400, "no"));
    let mut old = small(Fork::Fulu);
    assert_eq!(post_versioned(&mut old, path, SSZ, &ssz).0, 400);
}

fn builder_entry(slot: u64) -> types::builder::BuilderPreferencesEntry {
    let mut entry = types::builder::BuilderPreferencesEntry::zero(&Spec::minimal(Fork::Gloas));
    entry.proposer_pubkey = [0xa; 48];
    entry.url = Seq::new(b"https://builder.example.com".to_vec());
    entry.auth.message.data = Seq::new(b"builder.example.com".to_vec());
    entry.auth.message.slot = slot;
    entry.auth.signature = [5; 96];
    entry.max_execution_payment = 1_000_000_000;
    entry
}

/// `POST /eth/v1/validator/builder_preferences`, whose answer waits for the builders.
#[test]
fn builders_get_preferences() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v1/validator/builder_preferences";
    for s in [Spec::minimal(Fork::Gloas), Spec::mainnet(Fork::Heze)] {
        round_trip(&s, &builder_entry(9));
    }
    let entry = text(&s, &builder_entry(9));
    assert!(
        entry.contains(r#""url":"https://builder.example.com""#),
        "{entry}"
    );
    assert!(entry.contains(r#""data":"0x6275696c6465722e6578616d706c652e636f6d""#));
    let json = list(&s, vec![builder_entry(9), builder_entry(10)]);
    assert_eq!(
        post_versioned(&mut node, path, JSON, json.as_bytes()),
        empty(200)
    );
    let entries = |items| Seq::<_, types::builder::PreferencesEntries>::new(items);
    let ssz = encode(&s, &entries(vec![builder_entry(11), builder_entry(12)]));
    assert_eq!(post_versioned(&mut node, path, SSZ, &ssz), empty(200));
    let slots: Vec<u64> = node
        .serving
        .builder_preferences
        .iter()
        .map(|entry| entry.auth.message.slot)
        .collect();
    assert_eq!(slots, [9, 10, 11, 12]);
    assert_eq!(
        node.serving.asked,
        [
            "builder preferences gloas 2",
            "builder preferences 77",
            "builder preferences 77",
            "builder preferences 77",
            "builder preferences gloas 2",
            "builder preferences 77",
            "builder preferences 77",
            "builder preferences 77",
        ]
    );
    // One that a builder refuses, or that can't be read, doesn't keep the others back.
    let bad = json.replacen("https://builder.example.com", &"a".repeat(2049), 1);
    let refused = list(&s, vec![builder_entry(13), builder_entry(0)]);
    let (status, body) = post_versioned(&mut node, path, JSON, refused.as_bytes());
    assert_eq!(status, 400);
    assert!(
        body.contains(r#""failures":[{"index":1,"message":"slot 0 is over"}]"#),
        "{body}"
    );
    let (status, _) = post_versioned(&mut node, path, JSON, bad.as_bytes());
    assert_eq!(status, 400);
    // The header is needed, and the fork has to be Gloas or later.
    let fields = format!("Content-Type: {JSON}\r\n");
    assert_eq!(post_as(&mut node, path, &fields, json.as_bytes()).0, 400);
    let mut old = small(Fork::Fulu);
    assert_eq!(post_versioned(&mut old, path, JSON, json.as_bytes()).0, 400);
    // At most 64 for each of the slots of two epochs: 1024 with the minimal preset.
    let many = list(&s, vec![builder_entry(9); 1025]);
    let (status, _) = post_versioned(&mut node, path, JSON, many.as_bytes());
    assert!(status == 400 || status == 413, "{status}");
    let many = encode(&s, &entries(vec![builder_entry(9); 1025]));
    let (status, _) = post_versioned(&mut node, path, SSZ, &many);
    assert!(status == 400 || status == 413, "{status}");
    let enough = list(&s, vec![builder_entry(9); 1024]);
    assert_eq!(
        post_versioned(&mut node, path, JSON, enough.as_bytes()),
        empty(200)
    );
    // A node that has no couriers for builders says so.
    node.serving.refusal = Some(Refusal::Missing);
    assert_eq!(
        post_versioned(&mut node, path, JSON, json.as_bytes()).0,
        501
    );
}

/// A block of Gloas that is published goes to the builder that the validator client names,
/// or that the node asked.
#[test]
fn blocks_go_to_builders() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let path = "/eth/v2/beacon/blocks";
    let ssz = contents_as_ssz(&s, &signed_contents(&s));
    let slot = signed_block(&s).message.slot;
    let form = format!("Content-Type: {SSZ}\r\nEth-Consensus-Version: gloas\r\n");
    let url = "Eth-Builder-Url: https://builder.example.com\r\n";
    assert_eq!(
        post_as(&mut node, path, &format!("{form}{url}"), &ssz),
        empty(200)
    );
    assert_eq!(post_as(&mut node, path, &form, &ssz), empty(200));
    let named = Some("https://builder.example.com".to_string());
    assert_eq!(node.serving.to_builders, [(slot, named), (slot, None)]);
    // Not if the node had it already, and not with two addresses.
    node.serving.is_useless = true;
    assert_eq!(
        post_as(&mut node, path, &format!("{form}{url}"), &ssz),
        empty(202)
    );
    let (status, body) = post_as(&mut node, path, &format!("{form}{url}{url}"), &ssz);
    assert_eq!(status, 400, "{body}");
    assert_eq!(node.serving.to_builders.len(), 2);
    // Before Gloas, builders get blocks otherwise.
    let mut old = small(Fork::Fulu);
    let s = old.spec.clone();
    let ssz = contents_as_ssz(&s, &signed_contents(&s));
    let form = format!("Content-Type: {SSZ}\r\nEth-Consensus-Version: fulu\r\n");
    assert_eq!(
        post_as(&mut old, path, &format!("{form}{url}"), &ssz),
        empty(200)
    );
    assert!(old.serving.to_builders.is_empty());
}

/// Validators have keys and secrets of another kind from Izar on, both of other lengths.
#[test]
fn from_izar_on_keys_and_reveals_are_new() {
    let mut node = small(Fork::Izar);
    let s = node.spec.clone();
    for number in 0..3u8 {
        let mut validator = types::Validator::zero(&s);
        validator.aside = Aside::new(&Extra {
            pq_pubkey: [number + 1; 40],
            vrf_root: [9; 40],
            ..Aside::default().get()
        });
        node.state.validators.push(validator);
        node.state.balances.push(number as u64);
    }
    let key = |number: u8| format!("0x{}", format!("{number:02x}").repeat(40));
    let states = "/eth/v1/beacon/states/head";
    for id in [
        "1".to_string(),
        key(2),
        // As a deposit has it.
        format!("0x{}{}", "00".repeat(8), &key(2)[2..]),
    ] {
        let (status, body) = get(&mut node, &format!("{states}/validators/{id}"));
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(r#""index":"1""#), "{body}");
        assert!(
            body.contains(&format!(r#""pubkey":"{}""#, key(2))),
            "{body}"
        );
        assert!(!body.contains("withdrawal_credentials"), "{body}");
    }
    let (status, _) = get(&mut node, &format!("{states}/validators/{}", key(7)));
    assert_eq!(status, 404);
    let path = format!("{states}/validator_identities");
    let asked = format!(r#"["{}"]"#, key(3));
    let (status, _, body) = ask(&mut node, &path, JSON, JSON, asked.as_bytes());
    let body = String::from_utf8(body).unwrap();
    assert_eq!(status, 200, "{body}");
    let identity = format!(
        r#"{{"index":"2","pubkey":"{}","activation_epoch":"0"}}"#,
        key(3)
    );
    assert!(body.contains(&identity), "{body}");
    let (status, _, body) = ask(&mut node, &path, SSZ, JSON, asked.as_bytes());
    assert_eq!(status, 200);
    assert_eq!(body.len(), 8 + 40 + 8);
    assert_eq!(body[8..48], [3; 40]);
    // Duties name them with the same key.
    let path = "/eth/v1/validator/duties/attester/1";
    let (_, _, body) = ask(&mut node, path, JSON, JSON, br#"["6"]"#);
    let body = String::from_utf8(body).unwrap();
    assert!(
        body.contains(&format!(r#""pubkey":"{}""#, key(10))),
        "{body}"
    );
    // The reveal is a secret of 40 bytes and the way from it to the root of all.
    let proof = "0b".repeat(33 * 40);
    let start = "/eth/v4/validator/blocks/9?randao_reveal=0x";
    let path = format!("{start}{proof}&include_payload=false");
    let (status, _, body) = ask(&mut node, &path, JSON, JSON, BUILDERS.as_bytes());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert!(
        node.serving
            .asked
            .iter()
            .any(|heard| heard.starts_with("new block 9 11 "))
    );
    for (rest, message) in [
        (
            format!("{proof}&skip_randao_verification"),
            "randao_reveal can't be skipped from Izar on",
        ),
        (format!("{proof}0b"), "Invalid randao_reveal"),
        ("0b".repeat(32 * 40), "Invalid randao_reveal"),
    ] {
        let path = format!("{start}{rest}&include_payload=false");
        let (status, _, body) = ask(&mut node, &path, JSON, JSON, BUILDERS.as_bytes());
        let body = String::from_utf8(body).unwrap();
        assert!(status == 400 && body.contains(message), "{status} {body}");
    }
}
