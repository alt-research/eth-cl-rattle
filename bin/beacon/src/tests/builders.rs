// A node in Electra whose validators can take the payloads of a made-up builder, beside those
// of a made-up execution client. The builder answers late, signs wrongly, builds on another
// payload, bids too little, has no bid, or takes the block and gives nothing back.

use super::gloas::{Chain, key};
use crate::builders::Builders;
use crate::clock::{milliseconds, pause};
use crate::desk::Desk;
use crate::network::Order;
use crate::node::{Origin, Settings, open};
use crate::queue::Queue;
use beacon_api::{
    FromJson, Level, NewBlock, Refusal, SignedBlinded, SignedContents, Validating, Wishes, to_json,
};
use builder::builder_root;
use follow::Genesis;
use gossip::{Seen, Topic};
use json::Json;
use kzg::Setup;
use payload_hash::block_hash;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use transition::constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO, UNSET_DEPOSIT_REQUESTS_START};
use transition::{Shared, Step, signing};
use types::builder::{
    BlobsBundle, BuilderBid, ExecutionPayloadAndBlobsBundle, SignedBlindedBeaconBlock,
    SignedBuilderBid, SignedValidatorRegistration, ValidatorRegistration,
};
use types::{
    Aside, BeaconState, ExecutionPayload, ExecutionRequests, FAR_FUTURE, FORKS, Fork, Memo,
    NewPayloadRequest, Root, Seq, Signature, SignedBeaconBlock, Spec, Ssz, Validator, encode,
};

/// A payload has to come within a sixth of a slot, also when other tests take the processor.
const SLOT_MS: u64 = 12_000;
const HEADER_HASH: Root = [0xee; 32];
/// What the execution client's payloads are worth, in wei.
const LOCAL_VALUE: u64 = 5;
/// The keys of the builder, and of someone else.
const BUILDER: u64 = 100;
const STRANGER: u64 = 101;

/// How the builder answers.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way {
    Good,
    Late,
    WrongSignature,
    WrongParent,
    Low,
    NoBid,
    Withholds,
}

/// What the execution client and the builder know.
struct Made {
    spec: Spec,
    /// The call with the last attributes.
    order: Option<String>,
    way: Way,
    /// The paths that the builder was asked for.
    asked: Vec<String>,
    registered: usize,
    /// The payload of the last bid.
    bid_payload: Option<ExecutionPayload>,
    /// The number of each payload by its hash.
    numbers: Vec<(Root, u64)>,
}

impl Made {
    /// A payload for the last order on a parent, with a transaction if it is a builder's.
    fn payload(&mut self, parent: &Root, is_builders: bool) -> ExecutionPayload {
        let call = json::parse(self.order.as_ref().unwrap().as_bytes()).unwrap();
        let Some(Json::List(params)) = call.get("params") else {
            panic!("no parameters");
        };
        let attributes = &params[1];
        let bytes = |name: &str| json::hex(attributes.get(name).unwrap().text().unwrap()).unwrap();
        let number = |name: &str| {
            let text = attributes.get(name).unwrap().text().unwrap();
            u64::from_str_radix(&text[2..], 16).unwrap()
        };
        let s = &self.spec;
        let mut payload = ExecutionPayload::zero(s);
        payload.parent_hash = *parent;
        payload.fee_recipient = bytes("suggestedFeeRecipient").try_into().unwrap();
        payload.prev_randao = bytes("prevRandao").try_into().unwrap();
        payload.timestamp = number("timestamp");
        payload.gas_limit = 30_000_000;
        payload.base_fee_per_gas[0] = 7;
        let before = self
            .numbers
            .iter()
            .find(|(hash, _)| hash == parent)
            .unwrap()
            .1;
        payload.block_number = before + 1;
        assert!(matches!(attributes.get("withdrawals"), Some(Json::List(list)) if list.is_empty()));
        if is_builders {
            payload.fee_recipient = [0xbb; 20];
            payload.extra_data = Seq::new(b"made up".to_vec());
            payload.transactions = Seq::new(vec![Seq::new(vec![2, 1, 2, 3])]);
        }
        let root: Root = bytes("parentBeaconBlockRoot").try_into().unwrap();
        payload.block_hash = block_hash(s, &payload, &root, &ExecutionRequests::zero(s));
        self.numbers
            .push((payload.block_hash, payload.block_number));
        payload
    }

    /// The execution client's answer to a call.
    fn answer(&mut self, text: &str) -> String {
        let call = json::parse(text.as_bytes()).unwrap();
        let method = call.get("method").unwrap().text().unwrap().to_string();
        let Some(Json::List(params)) = call.get("params") else {
            panic!("no parameters");
        };
        let status = r#"{"status":"VALID","latestValidHash":null,"validationError":null}"#;
        if method == "engine_exchangeCapabilities" {
            return r#"["engine_newPayloadV4","engine_forkchoiceUpdatedV3","engine_getPayloadV4"]"#
                .to_string();
        }
        // As a client that doesn't say which one it is.
        if method == "engine_getClientVersionV1" {
            return "[]".to_string();
        }
        if method.starts_with("engine_forkchoiceUpdated") {
            let mut id = "null";
            if matches!(params[1], Json::Object(_)) {
                self.order = Some(text.to_string());
                id = "\"0x0000000000000001\"";
            }
            return format!(r#"{{"payloadStatus":{status},"payloadId":{id}}}"#);
        }
        if method.starts_with("engine_newPayload") {
            return status.to_string();
        }
        assert!(method.starts_with("engine_getPayload"), "{method}");
        let call = json::parse(self.order.as_ref().unwrap().as_bytes()).unwrap();
        let Some(Json::List(params)) = call.get("params") else {
            panic!("no parameters");
        };
        let parent = params[0].get("headBlockHash").unwrap().text().unwrap();
        let parent: Root = json::hex(parent).unwrap().try_into().unwrap();
        let payload = self.payload(&parent, false);
        format!(
            r#"{{"executionPayload":{},"blockValue":"0x{LOCAL_VALUE:x}","blobsBundle":{{"commitments":[],"proofs":[],"blobs":[]}},"shouldOverrideBuilder":false,"executionRequests":[]}}"#,
            payload_json(&self.spec, payload)
        )
    }

    /// The builder's answer to a request: its status and body.
    fn serve(&mut self, method: &str, path: &str, body: &[u8]) -> (u16, String) {
        let s = self.spec.clone();
        self.asked.push(path.to_string());
        if path == "/eth/v1/builder/status" {
            return (200, String::new());
        }
        if path == "/eth/v1/builder/validators" {
            let Ok(Json::List(list)) = json::parse(body) else {
                return (400, String::new());
            };
            self.registered += list.len();
            return (200, String::new());
        }
        if let Some(rest) = path.strip_prefix("/eth/v1/builder/header/") {
            assert_eq!(method, "GET");
            let parts: Vec<&str> = rest.split('/').collect();
            let mut parent: Root = json::hex(parts[1]).unwrap().try_into().unwrap();
            let way = self.way;
            if way == Way::NoBid {
                return (204, String::new());
            }
            if way == Way::WrongParent {
                parent = *self
                    .numbers
                    .iter()
                    .find(|(hash, _)| *hash != parent)
                    .map(|(hash, _)| hash)
                    .unwrap();
            }
            let payload = self.payload(&parent, true);
            let mut bid = BuilderBid::zero(&s);
            bid.header = types::builder::header_of(&s, &payload);
            let value = if way == Way::Low {
                LOCAL_VALUE - 2
            } else {
                1000
            };
            bid.value[..8].copy_from_slice(&value.to_le_bytes());
            bid.pubkey = key(BUILDER).public_key().to_bytes();
            let signer = if way == Way::WrongSignature {
                STRANGER
            } else {
                BUILDER
            };
            let signature = key(signer).sign(&builder_root(&s, &bid)).to_bytes();
            self.bid_payload = Some(payload);
            let signed = SignedBuilderBid {
                message: bid,
                signature,
            };
            let text = String::from_utf8(to_json(&s, &signed)).unwrap();
            return (200, format!(r#"{{"version":"electra","data":{text}}}"#));
        }
        if path == "/eth/v1/builder/blinded_blocks" {
            let signed = SignedBlindedBeaconBlock::from_json(&s, &json::parse(body).unwrap());
            assert!(signed.is_ok());
            if self.way == Way::Withholds {
                return (502, r#"{"code":502,"message":"no payload"}"#.to_string());
            }
            let revealed = ExecutionPayloadAndBlobsBundle {
                execution_payload: self.bid_payload.clone().unwrap(),
                blobs_bundle: BlobsBundle::zero(&s),
            };
            let text = String::from_utf8(to_json(&s, &revealed)).unwrap();
            return (200, format!(r#"{{"version":"electra","data":{text}}}"#));
        }
        (404, String::new())
    }
}

/// A payload in JSON, as the Engine API has it.
fn payload_json(s: &Spec, payload: ExecutionPayload) -> String {
    let mut request = NewPayloadRequest::zero(s);
    request.execution_payload = payload;
    let call = engine::new_payload(s, &request, 1).unwrap();
    let start = call.find("\"params\":[").unwrap() + 10;
    let mut depth = 0;
    for (at, letter) in call[start..].char_indices() {
        match letter {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return call[start..start + at + 1].to_string();
        }
    }
    panic!("the call has no payload");
}

/// Reads one request after the other: calls of the Engine API, or of the builder API.
fn serve(mut stream: TcpStream, made: Arc<Mutex<Made>>, is_builder: bool) {
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let head = text[..end].to_lowercase();
            let length = match head.split("content-length:").nth(1) {
                Some(length) => length.lines().next().unwrap().trim().parse().unwrap(),
                None => 0,
            };
            if bytes.len() >= end + 4 + length {
                let body = &bytes[end + 4..end + 4 + length];
                let line = text.lines().next().unwrap().to_string();
                let mut words = line.split(' ');
                let (method, path) = (words.next().unwrap(), words.next().unwrap());
                let (status, body) = if is_builder {
                    let way = made.lock().unwrap().way;
                    if way == Way::Late && path.contains("/header/") {
                        pause(1300);
                    }
                    made.lock().unwrap().serve(method, path, body)
                } else {
                    let result = made
                        .lock()
                        .unwrap()
                        .answer(std::str::from_utf8(body).unwrap());
                    (
                        200,
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#),
                    )
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(format!("{head}{body}").as_bytes())
                    .unwrap();
                bytes.drain(..end + 4 + length);
                continue;
            }
        }
        match stream.read(&mut buffer) {
            Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
            _ => return,
        }
    }
}

/// Serves on a port of its own, and gives the address.
fn listen(made: &Arc<Mutex<Made>>, is_builder: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let shared = Arc::clone(made);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let made = Arc::clone(&shared);
            std::thread::spawn(move || serve(stream.unwrap(), made, is_builder));
        }
    });
    url
}

/// A genesis in Electra, whose first slot starts in two seconds.
fn genesis(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.genesis_time = milliseconds() / 1000 + 2 - SLOT_MS / 1000;
    state.fork.current_version = s.version_of(Fork::Electra);
    state.fork.previous_version = state.fork.current_version;
    state.latest_execution_payload_header.block_hash = HEADER_HASH;
    state.latest_execution_payload_header.gas_limit = 30_000_000;
    state.latest_block_header.body_root = types::BeaconBlockBody::zero(s).root(s);
    state.deposit_requests_start_index = UNSET_DEPOSIT_REQUESTS_START;
    for index in 0..64 {
        state.validators.push(Validator {
            pubkey: key(index).public_key().to_bytes(),
            withdrawal_credentials: [1; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    state.genesis_validators_root = state.validators.root(s);
    let mut shared = Shared::new();
    let step = &mut Step::new(s, &mut state, &mut shared);
    let committee = step.next_sync_committee().unwrap();
    step.state.current_sync_committee = Memo::new(committee.clone());
    step.state.next_sync_committee = Memo::new(committee);
    state
}

/// What a validator signs in Electra.
fn sign<T: Ssz>(chain: &Chain, index: u64, object: &T, domain: [u8; 4]) -> Signature {
    let s = &chain.node.settings.spec;
    let version = s.version_of(Fork::Electra);
    let root = chain.node.store.genesis_validators_root;
    let domain = signing::domain(s, domain, version, root);
    key(index)
        .sign(&signing::signing_root(s, object, &domain))
        .to_bytes()
}

fn proposer(chain: &mut Chain, slot: u64) -> u64 {
    let duties = chain.api(|api| api.block_duties(0, 2)).unwrap();
    let duty = duties.list.iter().find(|duty| duty.slot == slot).unwrap();
    duty.validator_index
}

/// Asks for a block, as the builder answers in a way.
fn ask(chain: &mut Chain, made: &Arc<Mutex<Made>>, slot: u64, way: Way, boost: u64) -> NewBlock {
    made.lock().unwrap().way = way;
    // A builder is only asked in a slot's first seconds, which a busy machine may need for the
    // blocks before this one. So for the node, the slot has just begun.
    chain.node.store.genesis_time_ms = milliseconds() - slot * SLOT_MS;
    let index = proposer(chain, slot);
    let randao = sign(chain, index, &0u64, DOMAIN_RANDAO);
    let wishes = Wishes {
        boost_factor: boost,
        ..Wishes::none()
    };
    let new =
        chain.api(|api| api.new_block(slot, types::Reveal::Signature(randao), &[9; 32], &wishes));
    new.unwrap()
}

/// How many bids were asked for.
fn bids_asked(made: &Arc<Mutex<Made>>) -> usize {
    let made = made.lock().unwrap();
    made.asked
        .iter()
        .filter(|path| path.contains("/header/"))
        .count()
}

#[test]
fn builders_bid_for_payloads() {
    let mut spec = Spec::minimal(Fork::Electra);
    spec.slot_duration_ms = SLOT_MS;
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork > Fork::Electra { FAR_FUTURE } else { 0 };
    }
    let s = spec.at(Fork::Electra);
    let made = Arc::new(Mutex::new(Made {
        spec: s.clone(),
        order: None,
        way: Way::Good,
        asked: Vec::new(),
        registered: 0,
        bid_payload: None,
        numbers: vec![(HEADER_HASH, 0)],
    }));
    let engine_url = listen(&made, false);
    let builder_url = listen(&made, true);

    let folder = std::env::temp_dir().join(format!("beacon-builders-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    std::fs::write(path("jwt.hex"), "11".repeat(32)).unwrap();
    let state = genesis(&s);
    std::fs::write(path("genesis.ssz"), encode(&s, &state)).unwrap();
    let (data, jwt, file) = (path("data"), path("jwt.hex"), path("genesis.ssz"));
    let settings = Settings {
        spec: &spec,
        folder: &data,
        start: "",
        engine: Some((&engine_url, &jwt)),
        threads: 1,
        light: true,
        ignores_age: true,
        trusted: None,
    };
    let genesis = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let node = open(&settings, genesis, Origin::File(&file)).unwrap();
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    let orders = Queue::new();
    let mut chain = Chain {
        node,
        seen: Seen::new(),
        desk: Desk::new(),
        setup: Setup::from_json_text(text, true).unwrap(),
        published: orders.other_end(),
        orders,
        held: peers::Pool::new(0),
    };
    let (builders, fast, slow) = Builders::new(&builder_url, None).unwrap();
    std::thread::spawn(move || fast.run());
    std::thread::spawn(move || slow.run());
    chain.desk.builders = Some(builders);
    let everyone: Vec<(u64, [u8; 20])> = (0..64).map(|index| (index, [7; 20])).collect();
    assert_eq!(chain.api(|api| api.prepare(&everyone)), Ok(()));
    // Signing takes a while, and a builder is asked only at the start of a slot.
    let mut registrations = Vec::new();
    for index in 0..64 {
        let message = ValidatorRegistration {
            fee_recipient: [7; 20],
            gas_limit: 30_000_000,
            timestamp: 1,
            pubkey: key(index).public_key().to_bytes(),
        };
        let signature = key(index).sign(&builder_root(&s, &message)).to_bytes();
        registrations.push(SignedValidatorRegistration { message, signature });
    }
    chain.wait_for(1);
    // The builder has said that it can bid.
    pause(300);

    // The block of the next slot isn't made a slot early, since the node would wait for its
    // payload until then.
    chain.node.store.genesis_time_ms = milliseconds() - SLOT_MS;
    let index = proposer(&mut chain, 2);
    let randao = sign(&chain, index, &0u64, DOMAIN_RANDAO);
    let asked = milliseconds();
    let reveal = types::Reveal::Signature(randao);
    let early = chain.api(|api| api.new_block(2, reveal, &[9; 32], &Wishes::none()));
    assert!(matches!(early, Err(Refusal::Bad(_))));
    assert!(
        milliseconds() - asked < 1000,
        "{} ms",
        milliseconds() - asked
    );

    // Nobody is asked for a bid for a validator that hasn't registered.
    let new = ask(&mut chain, &made, 1, Way::Good, 100);
    assert!(new.blinded.is_none() && bids_asked(&made) == 0);
    let mut wrong = registrations[0];
    wrong.message.gas_limit = 1;
    let refused = chain.api(|api| api.register(&[wrong]));
    assert!(matches!(refused, Err(Refusal::Bad(_))));
    assert_eq!(chain.api(|api| api.register(&registrations)), Ok(()));
    // The same again in the epoch isn't sent again.
    assert_eq!(chain.api(|api| api.register(&registrations)), Ok(()));

    // Without a boost, the builder isn't asked.
    let new = ask(&mut chain, &made, 1, Way::Good, 0);
    assert!(new.blinded.is_none() && bids_asked(&made) == 0);
    // Whatever is wrong with the bid, the node's own payload goes into the block.
    for way in [Way::WrongSignature, Way::WrongParent, Way::Low, Way::NoBid] {
        let asked = bids_asked(&made);
        let new = ask(&mut chain, &made, 1, way, 100);
        assert!(new.blinded.is_none(), "{way:?}");
        assert_eq!(bids_asked(&made), asked + 1, "{way:?}");
        assert_eq!(new.block.body.execution_payload.fee_recipient, [7; 20]);
    }
    assert_eq!(made.lock().unwrap().registered, 64);
    // A low bid still wins if the boost says so.
    let new = ask(&mut chain, &made, 1, Way::Low, u64::MAX);
    assert!(new.blinded.is_some());

    // A good bid wins.
    let new = ask(&mut chain, &made, 1, Way::Good, 100);
    let blinded = new.blinded.unwrap();
    let root = blinded.root(&s);
    assert_eq!(new.payload_value[30..], [3, 232]);
    // The full block only stands in for the builder's: it has no transactions.
    assert!(new.block.root(&s) != root && new.block.state_root == blinded.state_root);
    let header = &blinded.body.execution_payload_header;
    let payload = made.lock().unwrap().bid_payload.clone().unwrap();
    assert!(header.block_hash == payload.block_hash && header.fee_recipient == [0xbb; 20]);
    let index = proposer(&mut chain, 1);
    let signature = sign(&chain, index, &blinded, DOMAIN_BEACON_PROPOSER);
    let signed = SignedBlindedBeaconBlock {
        message: blinded,
        signature,
    };
    let taken = SignedBlinded {
        fork: Fork::Electra,
        signed: signed.clone(),
    };
    assert_eq!(
        chain.api(|api| api.take_blinded(taken, Level::Gossip)),
        Ok(true)
    );
    let published = chain.published.take();
    assert!(matches!(
        &published[..],
        [Order::Publish {
            topic: Topic::Block,
            ..
        }]
    ));
    chain.add_own();
    assert_eq!(chain.node.head, root);
    let head = chain.node.store.find(&root).unwrap();
    let entry = chain.node.store.entries.get(head).unwrap();
    assert!(
        entry
            .state()
            .unwrap()
            .latest_execution_payload_header
            .block_hash
            == payload.block_hash
    );
    // Asking again does no harm.
    let again = SignedBlinded {
        fork: Fork::Electra,
        signed,
    };
    assert_eq!(
        chain.api(|api| api.take_blinded(again, Level::Gossip)),
        Ok(true)
    );

    // A builder that keeps the payload costs the slot: no other block may be signed for it.
    chain.wait_for(2);
    let local = ask(&mut chain, &made, 2, Way::Good, 0);
    assert!(local.blinded.is_none());
    // A bid that comes too late isn't waited for.
    let start = milliseconds();
    let late = ask(&mut chain, &made, 2, Way::Late, 100);
    assert!(late.blinded.is_none() && milliseconds() - start < 1200);
    let new = ask(&mut chain, &made, 2, Way::Withholds, 100);
    let blinded = new.blinded.unwrap();
    let index = proposer(&mut chain, 2);
    let signature = sign(&chain, index, &blinded, DOMAIN_BEACON_PROPOSER);
    let taken = SignedBlinded {
        fork: Fork::Electra,
        signed: SignedBlindedBeaconBlock {
            message: blinded,
            signature,
        },
    };
    let lost = chain.api(|api| api.take_blinded(taken, Level::Gossip));
    assert!(matches!(lost, Err(Refusal::Failed(_))), "{lost:?}");
    made.lock().unwrap().way = Way::Good;
    let randao = sign(&chain, index, &0u64, DOMAIN_RANDAO);
    let refused = chain.api(|api| {
        api.new_block(
            2,
            types::Reveal::Signature(randao),
            &[9; 32],
            &Wishes::none(),
        )
    });
    assert!(matches!(refused, Err(Refusal::Bad(_))));
    let signature = sign(&chain, index, &local.block, DOMAIN_BEACON_PROPOSER);
    let contents = SignedContents {
        fork: Fork::Electra,
        signed: SignedBeaconBlock {
            message: local.block,
            signature,
            pq_signature: types::Seq::new(Vec::new()),
        },
        proofs: Vec::new(),
        blobs: Vec::new(),
    };
    let refused = chain.api(|api| api.take_block(contents, Level::Gossip));
    assert!(matches!(refused, Err(Refusal::Bad(_))));
    assert!(chain.published.take().is_empty());
    let _ = std::fs::remove_dir_all(&folder);
}

/// A builder that drags out its answer to one question, with a byte now and then, holds up
/// the next questions no longer than that one may take.
#[test]
fn a_slow_answer_holds_up_no_other() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let submitted = Arc::new(Mutex::new(false));
    let seen = Arc::clone(&submitted);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || drip(stream.unwrap(), seen));
        }
    });
    let (mut builders, fast, slow) = Builders::new(&url, None).unwrap();
    std::thread::spawn(move || fast.run());
    std::thread::spawn(move || slow.run());
    let s = Spec::minimal(Fork::Electra);
    let (until, number) = builders
        .ask_header(1, &[1; 32], &[2; 48], milliseconds())
        .unwrap();
    assert!(builders.bid(&s, number, until).is_err());
    let signed = SignedBlindedBeaconBlock::zero(&s);
    let answer = builders.submit(&s, &signed, false);
    assert!(*submitted.lock().unwrap(), "{:?}", answer.err());
    assert_eq!(answer.unwrap().status, 200);
}

/// Answers a question for a bid with a byte every 100 ms, and others at once.
fn drip(mut stream: TcpStream, submitted: Arc<Mutex<bool>>) {
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            if text.starts_with("GET") && text.contains("/header/") {
                let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n";
                let _ = stream.write_all(head);
                for _ in 0..1000 {
                    pause(100);
                    if stream.write_all(b" ").is_err() {
                        return;
                    }
                }
                return;
            }
            let head = text[..end].to_lowercase();
            let length: usize = match head.split("content-length:").nth(1) {
                Some(length) => length.lines().next().unwrap().trim().parse().unwrap(),
                None => 0,
            };
            if bytes.len() >= end + 4 + length {
                if text.starts_with("POST") && text.contains("/blinded_blocks") {
                    *submitted.lock().unwrap() = true;
                }
                let answer = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
                if stream.write_all(answer).is_err() {
                    return;
                }
                bytes.drain(..end + 4 + length);
                continue;
            }
        }
        match stream.read(&mut buffer) {
            Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
            _ => return,
        }
    }
}
