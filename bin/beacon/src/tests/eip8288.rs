// Exercise the production beacon Engine connection with two isolated, real ELs.
// The builder has funded frame transactions, the importer starts with an empty pool.
use super::gloas::{genesis, key};
use crate::clock::milliseconds;
use crate::execution::{Engine, Trouble};
use beacon_api::FromJson;
use engine::Status;
use json::to_hex;
use payload_hash::{block_deps_hash, checked_block_hash};
use produce::{Errand, Next, Wish, make_block, payload_attributes};
use std::env;
use transition::constants::{DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO};
use transition::{Shared, Step};
use types::{
    ExecutionRequests, Fork, Reveal, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Ssz,
    encode,
};

fn required<T>(answer: Result<T, Trouble>) -> T {
    answer.unwrap_or_else(|error| panic!("{}", error.reason()))
}

fn connect(name: &str) -> Engine {
    let url = env::var(format!("{name}_URL")).unwrap();
    let jwt = env::var(format!("{name}_JWT")).unwrap();
    Engine::connect(&url, &jwt, 30_000).unwrap()
}

#[test]
#[ignore = "requires two local EIP-8288 execution engines and funded wallet fixtures"]
fn signed_heze_payload() {
    let mut builder = connect("BUILDER");
    let mut importer = connect("IMPORTER");
    let genesis_hash: Root = json::hex(&env::var("GENESIS_HASH").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let expected: usize = env::var("TX_COUNT").unwrap().parse().unwrap();
    let mut spec = config::read(b"PRESET_BASE: minimal\nEIP8288: true\nSLOT_DURATION_MS: 12000\n")
        .unwrap()
        .at(Fork::Fulu);
    spec.epochs.fill(0);
    spec.epochs[Fork::Izar.index()] = u64::MAX;
    assert!(spec.checks_signatures);
    let mut state = genesis(&spec);
    state.genesis_time = 1_800_000_000;
    state.latest_execution_payload_header.block_hash = genesis_hash;
    state.latest_execution_payload_header.gas_limit = 60_000_000;
    let mut shared = Shared::new();
    let mut step = Step::new(&spec, &mut state, &mut shared);
    step.upgrade(Fork::Gloas).unwrap();
    step.upgrade(Fork::Heze).unwrap();
    let s = step.s.clone();
    let mut requests = ExecutionRequests::zero(&s);
    step.state
        .latest_execution_payload_bid
        .execution_requests_root = requests.root(&s);
    let mut chain = step.state.clone();
    let mut head = genesis_hash;
    let mut previous = None;
    let slots = env::var("TEST_SLOTS").map_or(1, |n| n.parse::<u64>().unwrap());
    assert!(slots > 0);
    let mut hashes = Vec::new();
    for slot in 1..=slots {
        if slot > 1 {
            // Let the driver check canonical receipts and fund the next builder.
            println!("READY {slot}");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "ready");
        }
        let mut before = chain.clone();
        let mut cache = Shared::new();
        let mut step = Step::new(&s, &mut chain, &mut cache);
        step.process_slots(slot).unwrap();
        let proposer = step.proposer().unwrap();
        let epoch = step.current_epoch();
        let signer = key(proposer);
        let reveal = signer
            .sign(&step.message(&epoch, DOMAIN_RANDAO, epoch))
            .to_bytes();
        let mut scratch = step.state.clone();
        let mut local = Shared::new();
        let mut ready = Step::new(&s, &mut scratch, &mut local);
        ready.apply_parent_execution_payload(&requests).unwrap();
        let attrs = payload_attributes(&ready, &[0xfe; 20], 60_000_000).unwrap();
        let parent = attrs.parent_beacon_block_root;
        if let Some(root) = previous {
            assert_eq!(parent, root);
        }
        let zero = [0; 32];
        let now = milliseconds();
        let start = now + Errand::lead_ms(&s);
        let mut errand = Errand::for_slot(&s, head, attrs, start);
        assert_eq!(errand.next(now), Next::Order);
        let choice = required(builder.order_payload(
            &s,
            &[head, zero, zero],
            &errand.attributes,
            errand.gives_up_at(),
        ));
        assert_eq!(choice.status.status, Status::Valid);
        let id = choice.payload_id.unwrap();
        errand.ordered(milliseconds(), id);
        if let Next::Wait(ms) = errand.next(milliseconds()) {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        assert_eq!(errand.next(milliseconds()), Next::Fetch(id));
        let built = required(builder.fetch_payload(&s, &id, errand.gives_up_at()));
        println!("ordered and fetched in {} ms", milliseconds() - now);
        let payload = &built.payload;
        let hash = payload.block_hash;
        assert_eq!(payload.parent_hash, head);
        assert_eq!(payload.slot_number, slot);
        hashes.push(hash);
        println!(
            "V8 block={} tx={} proof={} state={} receipts={} gas={}",
            to_hex(&hash),
            payload.transactions.len(),
            payload.dependency_proof.len(),
            to_hex(&payload.state_root),
            to_hex(&payload.receipts_root),
            payload.gas_used
        );
        assert_eq!(payload.transactions.len(), expected);
        if env::var_os("ALLOW_INLINE").is_none() {
            assert!(!payload.dependency_proof.is_empty());
        }
        let deps = block_deps_hash(payload).unwrap();
        println!(
            "deps={} proofHash={}",
            to_hex(&deps),
            to_hex(&hashes::keccak256(&payload.dependency_proof))
        );
        assert_eq!(
            checked_block_hash(&s, payload, &parent, &built.requests),
            Some(hash)
        );
        let wish = Wish {
            reveal: Reveal::Signature(reveal),
            graffiti: zero,
            eth1_data: None,
            deposits: Vec::new(),
            parent_requests: Some(requests),
        };
        let made = make_block(
            &s,
            step.state,
            &mut local,
            &wish,
            pools::Contents::empty(&s),
            Some(&built),
        )
        .unwrap();
        let mut signed = SignedBeaconBlock::zero(&s);
        signed.message = made.block;
        signed.signature = signer
            .sign(&step.message(&signed.message, DOMAIN_BEACON_PROPOSER, epoch))
            .to_bytes();
        let root = signed.message.root(&s);
        let mut envelope = SignedExecutionPayloadEnvelope::zero(&s);
        envelope.message = made.envelope.unwrap();
        envelope.signature = signer
            .sign(&step.message(&envelope.message, DOMAIN_BEACON_BUILDER, epoch))
            .to_bytes();
        let data = encode(&s, &envelope);
        let received = SignedExecutionPayloadEnvelope::read(&s, &data).unwrap();
        assert!(received == envelope);
        let json = json::parse(&beacon_api::to_json(&s, &received)).unwrap();
        assert!(SignedExecutionPayloadEnvelope::from_json(&s, &json).unwrap() == received);
        let mut other = Shared::new();
        let mut check = Step::new(&s, &mut before, &mut other);
        let block = SignedBeaconBlock::read(&s, &encode(&s, &signed)).unwrap();
        check.apply(&block).unwrap();
        assert_eq!(check.state_root(), block.message.state_root);
        let request =
            fork_choice::verify_envelope(&mut check, &received, &root, &parent, slot).unwrap();
        println!(
            "verified beacon={} beaconState={} signedEnvelope={}",
            to_hex(&root),
            to_hex(&block.message.state_root),
            to_hex(&received.root(&s))
        );
        let mut changed = received.clone();
        changed.message.payload.dependency_proof.push(0);
        assert_ne!(changed.root(&s), received.root(&s));
        let mut copy = check.state.clone();
        let mut fresh = Shared::new();
        let mut verifier = Step::new(&s, &mut copy, &mut fresh);
        assert!(
            fork_choice::verify_envelope(&mut verifier, &changed, &root, &parent, slot).is_err()
        );
        let mut wrong = request.clone();
        let bad = &mut wrong.execution_payload;
        if bad.dependency_proof.is_empty() {
            bad.dependency_proof.push(1);
        } else {
            let index = bad.dependency_proof.len() / 2;
            bad.dependency_proof[index] ^= 1;
        }
        bad.block_hash = checked_block_hash(&s, bad, &parent, &built.requests).unwrap();
        assert_ne!(bad.block_hash, hash);
        let invalid = required(importer.new_payload(&s, &wrong)).unwrap();
        println!("V7 altered proof, recomputed header: {invalid:?}");
        assert_eq!(invalid.status, Status::Invalid);
        assert_eq!(invalid.latest_valid_hash, Some(head));
        for client in [&mut importer, &mut builder] {
            let status = required(client.new_payload(&s, &request)).unwrap();
            assert_eq!(status.status, Status::Valid);
            assert_eq!(status.latest_valid_hash, Some(hash));
            assert_eq!(
                required(client.forkchoice(&s, &hash, &head, &zero)).status,
                Status::Valid
            );
            let by_hash = required(client.bodies(&s, &hashes));
            let by_range = required(client.bodies_by_range(&s, 1, hashes.len()));
            assert!(by_range == by_hash);
            assert_eq!(by_hash.len(), hashes.len());
            assert!(
                by_hash.last().unwrap().as_ref().unwrap() == &engine::Body::of_for(&s, payload)
            );
            println!("V7 VALID, FCU V4 VALID, both V3 bodies match");
        }
        requests = built.requests.clone();
        head = hash;
        previous = Some(root);
        chain = before;
        std::mem::swap(&mut builder, &mut importer);
    }
}
