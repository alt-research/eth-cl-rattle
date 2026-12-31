// A node whose validators go through the first slots of Gloas, with a made-up execution
// client. What the chain does with the desk's lists is done here by hand.

use super::direct;
use crate::api::Api;
use crate::clock::{milliseconds, pause};
use crate::desk::Desk;
use crate::network::Order;
use crate::node::{Node, Origin, Settings, open};
use crate::queue::Queue;
use crate::telling::Teller;
use crate::votes::Waiting;
use beacon_api::{
    Connection, Handed, Identity, Level, MetaData, Refusal, SignedContents, SignedEnvelope,
    Validating,
};
use bls::SecretKey;
use follow::Genesis;
use follow::{Block, Place};
use gossip::{Gate, Seen, Topic};
use json::Json;
use kzg::{CellProver, Setup};
use payload_hash::block_hash;
use peers::Pool;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use transition::constants::{
    DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, DOMAIN_PROPOSER_PREFERENCES,
    DOMAIN_PTC_ATTESTER, DOMAIN_RANDAO, PAYLOAD_BUILDER_VERSION, SELF_BUILD,
    UNSET_DEPOSIT_REQUESTS_START,
};
use transition::{Shared, Step, signing};
use types::network::{PayloadAttestationMessage, ProposerPreferences, SignedProposerPreferences};
use types::{
    Aside, BeaconState, Builder, ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests,
    FAR_FUTURE, FORKS, Fork, Memo, NewPayloadRequest, Root, Signature, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, Spec, Ssz, Validator,
    WithdrawalRequest, encode,
};
use validator_core::answers::{BlockDuty, read_payload_duties, read_payload_vote};
use validator_core::bodies;
use validator_core::checks::{Contents, check_block};
use validator_core::signing::{Harmless, Seal};

pub(super) const SLOT_MS: u64 = 2000;
const HEADER_HASH: Root = [0xee; 32];

/// The first slot of Gloas.
pub(super) const FIRST: u64 = 8;

pub(super) fn key(index: u64) -> SecretKey {
    let mut secret = [0; 32];
    secret[24..].copy_from_slice(&(index + 1).to_be_bytes());
    SecretKey::from_bytes(&secret).unwrap()
}

/// What the client has been asked to build, and with what blob.
pub(super) struct Building {
    pub(super) spec: Spec,
    /// The call with the last attributes.
    pub(super) order: Option<String>,
    pub(super) asked: Vec<String>,
    pub(super) reject_payload: bool,
    pub(super) blob: (String, String, Vec<String>),
    /// A slot whose payload has another gas limit than the target.
    pub(super) gas_limit_at: Option<(u64, u64)>,
}

impl Building {
    fn answer(&mut self, text: &str) -> String {
        let call = json::parse(text.as_bytes()).unwrap();
        let method = call.get("method").unwrap().text().unwrap().to_string();
        let Some(Json::List(params)) = call.get("params") else {
            panic!("no parameters");
        };
        let status = r#"{"status":"VALID","latestValidHash":null,"validationError":null}"#;
        let result = match method.as_str() {
            "engine_exchangeCapabilities" => {
                r#"["engine_newPayloadV5","engine_forkchoiceUpdatedV4","engine_getPayloadV6"]"#
                    .to_string()
            }
            "engine_forkchoiceUpdatedV4" => {
                let mut id = "null";
                if matches!(params[1], Json::Object(_)) {
                    self.order = Some(text.to_string());
                    id = "\"0x0000000000000001\"";
                }
                format!(r#"{{"payloadStatus":{status},"payloadId":{id}}}"#)
            }
            "engine_forkchoiceUpdatedV3" => {
                format!(r#"{{"payloadStatus":{status},"payloadId":null}}"#)
            }
            "engine_getPayloadV6" => self.build(),
            "engine_newPayloadV5" => {
                assert!(matches!(&params[1], Json::List(hashes) if hashes.len() == 1));
                assert!(matches!(&params[3], Json::List(requests) if requests.len() == 1));
                if self.reject_payload {
                    status.replace("VALID", "INVALID")
                } else {
                    status.to_string()
                }
            }
            "engine_getClientVersionV1" => {
                r#"[{"code":"XX","name":"building","version":"1","commit":"01020304"}]"#.to_string()
            }
            other => panic!("{other} isn't expected"),
        };
        self.asked.push(method);
        result
    }

    /// The payload for the last order, with one blob and a request.
    fn build(&self) -> String {
        let call = json::parse(self.order.as_ref().unwrap().as_bytes()).unwrap();
        let Some(Json::List(params)) = call.get("params") else {
            panic!("no parameters");
        };
        let parent = params[0].get("headBlockHash").unwrap().text().unwrap();
        let attributes = &params[1];
        let bytes = |name: &str| json::hex(attributes.get(name).unwrap().text().unwrap()).unwrap();
        let number = |name: &str| {
            let text = attributes.get(name).unwrap().text().unwrap();
            u64::from_str_radix(&text[2..], 16).unwrap()
        };
        let s = self.spec.at(Fork::Gloas);
        let mut payload = ExecutionPayload::zero(&s);
        payload.parent_hash = json::hex(parent).unwrap().try_into().unwrap();
        payload.fee_recipient = bytes("suggestedFeeRecipient").try_into().unwrap();
        payload.prev_randao = bytes("prevRandao").try_into().unwrap();
        payload.timestamp = number("timestamp");
        payload.slot_number = number("slotNumber");
        payload.gas_limit = number("targetGasLimit");
        if let Some((slot, limit)) = self.gas_limit_at
            && slot == payload.slot_number
        {
            payload.gas_limit = limit;
        }
        payload.base_fee_per_gas[0] = 7;
        assert!(matches!(attributes.get("withdrawals"), Some(Json::List(list)) if list.is_empty()));
        let mut requests = ExecutionRequests::zero(&s);
        requests.withdrawals.push(WithdrawalRequest::zero(&s));
        let parent_root: Root = bytes("parentBeaconBlockRoot").try_into().unwrap();
        payload.block_hash = block_hash(&s, &payload, &parent_root, &requests);
        let mut request = NewPayloadRequest::zero(&s);
        request.execution_payload = payload;
        // The part of the call that has the payload.
        let call = engine::new_payload(&s, &request, 1).unwrap();
        let start = call.find("\"params\":[").unwrap() + 10;
        let mut depth = 0;
        let mut end = start;
        for (at, letter) in call[start..].char_indices() {
            match letter {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = start + at + 1;
                break;
            }
        }
        let payload = &call[start..end];
        let request = json::to_hex(&encode(&s, &WithdrawalRequest::zero(&s)));
        let (blob, commitment, proofs) = &self.blob;
        let proofs = proofs.join("\",\"");
        format!(
            r#"{{"executionPayload":{payload},"blockValue":"0x5","blobsBundle":{{"commitments":["{commitment}"],"proofs":["{proofs}"],"blobs":["{blob}"]}},"shouldOverrideBuilder":false,"executionRequests":["0x01{}"]}}"#,
            &request[2..]
        )
    }
}

/// Reads one call after the other.
pub(super) fn serve(mut stream: TcpStream, building: Arc<Mutex<Building>>) {
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let head = text[..end].to_lowercase();
            let length = head.split("content-length:").nth(1).unwrap();
            let length: usize = length.lines().next().unwrap().trim().parse().unwrap();
            if bytes.len() >= end + 4 + length {
                let result = building
                    .lock()
                    .unwrap()
                    .answer(&text[end + 4..end + 4 + length]);
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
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

/// A genesis in Fulu, whose first epoch had no blocks. Gloas begins now.
pub(super) fn genesis(s: &Spec) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.fork.current_version = s.version_of(Fork::Fulu);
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
    // The next full second is the start of the first slot of Gloas. All of the above takes a while
    // on a busy machine, so the time comes last.
    state.genesis_time = milliseconds() / 1000 + 1 - FIRST * SLOT_MS / 1000;
    state
}

/// A block of Gloas, as it is handed in.
fn alone(signed: &SignedBeaconBlock) -> SignedContents {
    SignedContents {
        fork: Fork::Gloas,
        signed: signed.clone(),
        proofs: Vec::new(),
        blobs: Vec::new(),
    }
}

/// What the chain's thread has, and does.
pub(super) struct Chain<'a> {
    pub(super) node: Node<'a>,
    pub(super) seen: Seen,
    pub(super) desk: Desk,
    pub(super) setup: Setup,
    pub(super) orders: Queue<Order>,
    pub(super) published: Queue<Order>,
    pub(super) held: Pool,
}

impl Chain<'_> {
    pub(super) fn api<T>(&mut self, act: impl FnOnce(&mut Api) -> T) -> T {
        let identity = Identity {
            peer_id: String::new(),
            enr: String::new(),
            p2p_addresses: Vec::new(),
            discovery_addresses: Vec::new(),
            metadata: MetaData {
                sequence_number: 0,
                attestation_subnets: [0; 8],
                sync_subnets: 0,
                custody_group_count: 4,
            },
        };
        act(&mut Api {
            node: &mut self.node,
            seen: &mut self.seen,
            desk: &mut self.desk,
            votes: &mut Waiting::new(),
            orders: &self.orders,
            teller: &Teller::alone(),
            held: &self.held,
            setup: &self.setup,
            columns: &[3, 7],
            config: &Json::Null,
            identity: &identity,
            peers: &[],
            subnet_peers: &[],
            blobs: None,
            slasher: None,
            waiting_for_chain: false,
            archive: None,
            blinding: None,
            beside: None,
        })
    }

    pub(super) fn wait_for(&mut self, slot: u64) {
        let start =
            self.node.store.genesis_time_ms + slot * self.node.settings.spec.slot_duration_ms;
        while milliseconds() < start {
            self.node.tick();
            self.desk.prepare(&mut self.node);
            pause(5);
        }
        self.node.tick();
        self.desk.on_slot(&self.node.spec_at(slot), slot);
        self.node.settle().unwrap();
    }

    /// What a validator signs in Gloas.
    pub(super) fn sign<T: Ssz>(
        &self,
        index: u64,
        object: &T,
        domain: [u8; 4],
        slot: u64,
    ) -> Signature {
        let s = self.node.settings.spec.at(Fork::Gloas);
        let version = s.version_of(Fork::Gloas);
        assert!(slot >= FIRST);
        let root = self.node.store.genesis_validators_root;
        let domain = signing::domain(&s, domain, version, root);
        let message = signing::signing_root(&s, object, &domain);
        key(index).sign(&message).to_bytes()
    }

    /// Asks over the Beacon API, as a program with the keys would.
    pub(super) fn ask(&mut self, request: &[u8]) -> http::Response {
        let mut connection = Connection::new();
        connection.receive(request);
        self.api(|api| connection.serve(api));
        // The node may wait for builders, as the server asks again in each round.
        while connection.is_parked() {
            pause(5);
            self.api(|api| connection.serve(api));
        }
        let mut response = http::Response::new(1 << 24);
        let mut is_done = false;
        while !is_done {
            let bytes = connection.to_send().to_vec();
            assert!(!bytes.is_empty());
            is_done = response.take(&bytes).unwrap();
            connection.sent(bytes.len());
        }
        if response.status != 200 {
            println!("{}", String::from_utf8_lossy(&response.body));
        }
        response
    }

    pub(super) fn post(
        &mut self,
        path: &str,
        format: &str,
        blobs: &str,
        body: &[u8],
    ) -> http::Response {
        let address = http::Address::parse("http://127.0.0.1", 5052).unwrap();
        let fields = [
            ("Content-Type", format),
            ("Accept", "application/octet-stream, application/json;q=0.5"),
            ("Eth-Consensus-Version", "gloas"),
            ("Eth-Blob-Data-Included", blobs),
        ];
        self.ask(&http::post_to(&address, path, &fields, body))
    }

    /// Adds the block that was just published.
    pub(super) fn add_own(&mut self) {
        for own in std::mem::take(&mut self.desk.blocks) {
            assert!(own.columns.is_empty());
            assert_eq!(self.node.try_to_add(&own.block.signed), Ok(true));
            self.node.save(own.block, own.columns).unwrap();
        }
        self.node.settle().unwrap();
    }

    /// Whose turn a slot is. That is validator 0 as long as the genesis says so, for two epochs. On
    /// a slow machine, the clock may be past them.
    fn proposer(&mut self, slot: u64) -> u64 {
        let duties = self.api(|api| api.block_duties(slot / 8, 1)).unwrap();
        let duty = duties.list.iter().find(|duty| duty.slot == slot).unwrap();
        duty.validator_index
    }

    /// Has a block made, signed and published, and adds it. Gives the payload to sign.
    pub(super) fn propose(
        &mut self,
        slot: u64,
    ) -> (Root, SignedBeaconBlock, ExecutionPayloadEnvelope) {
        self.propose_with(slot, &beacon_api::Wishes::none())
    }

    /// The same, where the validator would take a builder's bid as it wishes.
    fn propose_with(
        &mut self,
        slot: u64,
        wishes: &beacon_api::Wishes,
    ) -> (Root, SignedBeaconBlock, ExecutionPayloadEnvelope) {
        let epoch = slot / 8;
        let proposer = self.proposer(slot);
        let randao = self.sign(proposer, &epoch, DOMAIN_RANDAO, slot);
        let new = self
            .api(|api| api.new_block(slot, types::Reveal::Signature(randao), &[9; 32], wishes))
            .unwrap();
        assert!(new.fork == Fork::Gloas && new.blobs.len() == 1);
        assert_eq!(new.payload_value[31], 5);
        let s = self.node.spec_at(slot);
        let root = new.block.root(&s);
        let signature = self.sign(proposer, &new.block, DOMAIN_BEACON_PROPOSER, slot);
        let signed = SignedBeaconBlock {
            message: new.block,
            signature,
            pq_signature: types::Seq::new(Vec::new()),
        };
        self.wait_for(slot);
        // A block with a wrong state passes gossip, but not a stricter check.
        let mut wrong = signed.clone();
        wrong.message.state_root = [1; 32];
        wrong.signature = self.sign(proposer, &wrong.message, DOMAIN_BEACON_PROPOSER, slot);
        let refused = self.api(|api| api.take_block(alone(&wrong), Level::Consensus));
        assert!(matches!(refused, Err(Refusal::Bad(_))));
        assert!(self.published.take().is_empty());
        let strict = Level::ConsensusAndEquivocation;
        assert_eq!(
            self.api(|api| api.take_block(alone(&signed), strict)),
            Ok(true)
        );
        let published = self.published.take();
        assert_eq!(published.len(), 1);
        assert!(matches!(
            &published[0],
            Order::Publish {
                topic: Topic::Block,
                ..
            }
        ));
        self.add_own();
        assert_eq!(self.node.head, root);
        // The same as without asking for it apart.
        let envelope = self.api(|api| api.new_envelope(slot, &root)).unwrap();
        assert!(new.envelope.as_ref() == Some(&envelope));
        (root, signed, envelope)
    }

    pub(super) fn envelope(&self, slot: u64, message: ExecutionPayloadEnvelope) -> SignedEnvelope {
        let store = &self.node.store;
        let block = store.find(&message.beacon_block_root).unwrap();
        let proposer = store.entries[block].proposer_index;
        let signature = self.sign(proposer, &message, DOMAIN_BEACON_BUILDER, slot);
        SignedEnvelope {
            fork: Fork::Gloas,
            signed: SignedExecutionPayloadEnvelope {
                message,
                signature,
                pq_signature: types::Seq::new(Vec::new()),
            },
            blobs: None,
        }
    }

    /// The payload committee of a slot says what the node tells it.
    fn judge(&mut self, slot: u64) -> usize {
        let everyone: Vec<u64> = (0..64).collect();
        let duties = self
            .api(|api| api.payload_duties(slot / 8, &everyone))
            .unwrap();
        let data = self.api(|api| api.payload_data(slot)).unwrap().unwrap();
        let mut count = 0;
        for duty in duties.list {
            if duty.slot == slot {
                let index = duty.validator_index;
                let message = PayloadAttestationMessage {
                    validator_index: index,
                    data,
                    signature: self.sign(index, &data, DOMAIN_PTC_ATTESTER, slot),
                    pq_signature: types::Seq::new(Vec::new()),
                };
                for _ in 0..2 {
                    // The second time changes nothing.
                    let handed = Handed::PayloadVote(message.clone());
                    assert_eq!(self.api(|api| api.take(handed)), Ok(()));
                }
                count += 1;
            }
        }
        count
    }

    /// Takes out what was published for a topic.
    pub(super) fn letters(&mut self, wanted: Topic) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        for order in self.published.take() {
            match order {
                Order::Publish { topic, epoch, data } if topic == wanted => {
                    // Nothing here is from before Gloas, or from later than now.
                    assert!((1..=self.node.store.current_epoch()).contains(&epoch));
                    found.push(data);
                }
                order => self.published.put(order),
            }
        }
        found
    }
}

/// The proposer of the next slot tells a made-up builder what it wants, through the node,
/// which checks the entries first. Gives the builder.
fn builders_get_preferences(chain: &mut Chain) -> Arc<Mutex<direct::Made>> {
    let made = direct::Made::new(direct::Way::Takes);
    let url = direct::listen(&made);
    let (couriers, path) = {
        let (found, couriers) = crate::direct::Direct::new(crate::connection::Reach::Any, None);
        chain.desk.direct = Some(found);
        (couriers, "/eth/v1/validator/builder_preferences")
    };
    direct::start(couriers);
    let duties = chain.api(|api| api.block_duties(1, 1)).unwrap();
    let duty = duties
        .list
        .iter()
        .find(|duty| duty.slot == FIRST + 1)
        .unwrap();
    let proposer = duty.pubkey;
    let s = chain.node.spec_at(FIRST + 1);
    let entry = |pubkey: types::Pubkey, url: &str, slot: u64| {
        let mut entry = types::builder::BuilderPreferencesEntry::zero(&s);
        entry.proposer_pubkey = pubkey;
        entry.url = types::Seq::new(url.as_bytes().to_vec());
        entry.auth.message.data = types::Seq::new(b"127.0.0.1".to_vec());
        entry.auth.message.slot = slot;
        entry.auth.signature = [5; 96];
        entry.max_execution_payment = 9;
        entry
    };
    let mut other = key(63).public_key().to_bytes();
    if other == proposer {
        other = key(62).public_key().to_bytes();
    }
    let entries = vec![
        entry(proposer, &url, FIRST + 1),
        entry(other, &url, FIRST + 1),
        entry(proposer, &url, FIRST - 1),
        entry(proposer, "ftp://127.0.0.1", FIRST + 1),
        entry(proposer, &url, FIRST + 100),
    ];
    let ssz = encode(
        &s,
        &types::Seq::<_, types::builder::PreferencesEntries>::new(entries),
    );
    let answer = chain.post(path, "application/octet-stream", "false", &ssz);
    assert_eq!(answer.status, 400);
    let body = String::from_utf8(answer.body).unwrap();
    let failures = [
        format!(
            r#"{{"index":1,"message":"the key isn't the proposer's of slot {}"}}"#,
            FIRST + 1
        ),
        format!(r#"{{"index":2,"message":"slot {} is over"}}"#, FIRST - 1),
        r#"{"index":3,"message":"the address doesn't begin with http:// or https://"}"#.to_string(),
        format!(
            r#"{{"index":4,"message":"the proposer of slot {} isn't known yet"}}"#,
            FIRST + 100
        ),
    ];
    assert!(
        body.contains(&format!(r#""failures":[{}]"#, failures.join(","))),
        "{body}"
    );
    let asked = made.lock().unwrap().asked.clone();
    assert_eq!(asked.len(), 1);
    let line = format!(
        "POST /eth/v1/builder/builder_preferences/{} HTTP/1.1",
        json::to_hex(&proposer)
    );
    assert_eq!(asked[0].0, line);
    let sent = String::from_utf8(asked[0].2.clone()).unwrap();
    assert!(sent.starts_with(r#"{"preferences":{"max_execution_payment":"9"},"auth":{"message":{"data":"0x3132372e302e302e31","slot":"9"}"#), "{sent}");
    // All taken: 200.
    let ssz = encode(
        &s,
        &types::Seq::<_, types::builder::PreferencesEntries>::new(vec![entry(
            proposer,
            &url,
            FIRST + 1,
        )]),
    );
    assert_eq!(
        chain
            .post(path, "application/octet-stream", "false", &ssz)
            .status,
        200
    );
    made
}

/// A builder bids for the slot after the last block, over the Beacon API.
fn builder_hands_in_a_bid(chain: &mut Chain, slot: u64, decider: &Root) {
    for payload in std::mem::take(&mut chain.desk.payloads) {
        chain.node.add_payload(&payload.root, payload.ssz).unwrap();
    }
    chain.node.settle().unwrap();
    let preferences = ProposerPreferences {
        dependent_root: *decider,
        proposal_slot: slot + 1,
        validator_index: 0,
        fee_recipient: [8; 20],
        target_gas_limit: 36_000_000,
    };
    let wish = SignedProposerPreferences {
        message: preferences.clone(),
        signature: chain.sign(0, &preferences, DOMAIN_PROPOSER_PREFERENCES, slot + 1),
        pq_signature: types::Seq::new(Vec::new()),
    };
    let handed = Handed::Preferences(wish);
    assert_eq!(chain.api(|api| api.take(handed)), Ok(()));
    let head = chain.node.head;
    let place = chain.node.store.find(&head).unwrap();
    let mut signed = SignedExecutionPayloadBid::zero(&chain.node.spec_at(slot));
    let bid = &mut signed.message;
    chain
        .node
        .store
        .at_block(place, |step| {
            step.state.builders.push(Builder {
                pubkey: key(100).public_key().to_bytes(),
                version: PAYLOAD_BUILDER_VERSION,
                execution_address: [0xbb; 20],
                balance: 100_000_000_000,
                deposit_epoch: 0,
                withdrawable_epoch: FAR_FUTURE,
                pq_pubkey: [0; 40],
            });
            step.state.finalized_checkpoint.epoch = 1;
            let last = &step.state.latest_execution_payload_bid;
            bid.parent_block_hash = last.block_hash;
            // As near the proposer's target as the payload before allows.
            bid.gas_limit = builder::gas_limit_towards(last.gas_limit, 36_000_000);
            bid.prev_randao = step.randao_mix(1).unwrap();
        })
        .unwrap();
    bid.parent_block_root = head;
    bid.block_hash = [0xcc; 32];
    bid.fee_recipient = [8; 20];
    bid.slot = slot + 1;
    bid.value = 5;
    chain.wait_for(slot + 1);
    let kept = chain.desk.pools.bids.len();
    for (signer, status) in [(101, 400), (100, 200)] {
        signed.signature = chain.sign(signer, &signed.message, DOMAIN_BEACON_BUILDER, slot + 1);
        let ssz = encode(&chain.node.spec_at(slot), &signed);
        let path = "/eth/v1/beacon/execution_payload_bids";
        let answer = chain.post(path, "application/octet-stream", "false", &ssz);
        assert_eq!(answer.status, status);
        let is_taken = status == 200;
        assert_eq!(chain.letters(Topic::Bid).len(), is_taken as usize);
        assert_eq!(chain.desk.pools.bids.len(), kept + is_taken as usize);
    }
}

#[test]
fn validators_go_into_gloas() {
    let mut spec = Spec::minimal(Fork::Fulu);
    spec.slot_duration_ms = SLOT_MS;
    for fork in FORKS {
        spec.epochs[fork.index()] = match fork {
            Fork::Gloas => 1,
            fork if fork > Fork::Gloas => FAR_FUTURE,
            _ => 0,
        };
    }
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    let setup = Setup::from_json_text(text, true).unwrap();
    let blob = vec![0; 131_072];
    let commitment = setup.blob_to_kzg_commitment(&blob).unwrap();
    let mut ones = blob.clone();
    ones[31] = 1;
    let wrong_proof = setup.blob_to_kzg_commitment(&ones).unwrap();
    let prover = CellProver::new(&setup);
    let (_, proofs) = prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap();
    let proofs: Vec<String> = proofs.iter().map(|proof| json::to_hex(proof)).collect();
    let building = Arc::new(Mutex::new(Building {
        spec: spec.clone(),
        order: None,
        asked: Vec::new(),
        reject_payload: false,
        blob: (json::to_hex(&blob), json::to_hex(&commitment), proofs),
        gas_limit_at: Some((FIRST + 2, 33_000_000)),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let shared = Arc::clone(&building);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let building = Arc::clone(&shared);
            std::thread::spawn(move || serve(stream.unwrap(), building));
        }
    });

    let folder = std::env::temp_dir().join(format!("beacon-gloas-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    std::fs::write(path("jwt.hex"), "11".repeat(32)).unwrap();
    let state = genesis(&spec);
    std::fs::write(path("genesis.ssz"), encode(&spec, &state)).unwrap();
    let (data, jwt, file) = (path("data"), path("jwt.hex"), path("genesis.ssz"));
    let settings = Settings {
        spec: &spec,
        folder: &data,
        start: "",
        engine: Some((&url, &jwt)),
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
    let orders = Queue::new();
    let mut chain = Chain {
        node,
        seen: Seen::new(),
        desk: Desk::new(),
        setup,
        published: orders.other_end(),
        orders,
        held: Pool::new(0),
    };
    // Blocks are asked for in the slot before theirs, and the node waits for their payloads.
    chain.desk.early_ms = Some(SLOT_MS);
    chain.wait_for(FIRST);
    let genesis_root = chain.node.head;
    assert_eq!(chain.api(|api| api.prepare(&[(0, [7; 20])])), Ok(()));
    let _builder = builders_get_preferences(&mut chain);

    // There is no block yet to say something of. A vote for one from before Gloas says that
    // its payload is there.
    assert!(chain.api(|api| api.payload_data(FIRST)) == Ok(None));
    let vote = chain.api(|api| api.vote_data(FIRST, 0)).unwrap();
    assert_eq!((vote.index, vote.beacon_block_root), (1, genesis_root));
    let too_early = chain.api(|api| api.payload_data(FIRST + 1));
    assert!(matches!(too_early, Err(Refusal::Bad(_))));

    // The committees are known before the first block of the fork, for the next epoch too.
    let committees = |chain: &mut Chain, epoch: u64| {
        let everyone: Vec<u64> = (0..64).collect();
        let duties = chain.api(|api| api.payload_duties(epoch, &everyone));
        let duties = duties.unwrap().list;
        duties
            .iter()
            .map(|duty| (duty.slot, duty.validator_index))
            .collect::<Vec<_>>()
    };
    let known = [committees(&mut chain, 1), committees(&mut chain, 2)];
    assert!(known[0].len() > 8 && known[1].iter().all(|duty| duty.0 / 8 == 2));
    let before = chain.api(|api| api.payload_duties(0, &[1]));
    assert!(matches!(before, Err(Refusal::Bad(_))));

    // The first block builds on the payload in the last block of Fulu.
    let (first, signed, envelope) = chain.propose(FIRST + 1);
    let bid = &signed.message.body.signed_execution_payload_bid.message;
    assert_eq!(bid.parent_block_hash, HEADER_HASH);
    assert_eq!((bid.builder_index, bid.value), (SELF_BUILD, 0));
    assert_eq!((bid.gas_limit, bid.fee_recipient), (30_000_000, [7; 20]));
    assert_eq!(bid.blob_kzg_commitments.to_vec(), [commitment]);
    assert!(signed.message.body.payload_attestations.is_empty());
    let first_hash = bid.block_hash;
    assert!(known == [committees(&mut chain, 1), committees(&mut chain, 2)]);
    let vote = chain.api(|api| api.vote_data(FIRST + 1, 0)).unwrap();
    assert_eq!((vote.index, vote.beacon_block_root), (0, first));
    let data = chain
        .api(|api| api.payload_data(FIRST + 1))
        .unwrap()
        .unwrap();
    assert_eq!(data.beacon_block_root, first);
    assert!(!data.payload_present && !data.blob_data_available);

    // The payload, with a wrong signature at first.
    let mut forged = chain.envelope(FIRST + 1, envelope.clone());
    forged.signed.signature = chain.sign(1, &envelope, DOMAIN_BEACON_BUILDER, FIRST + 1);
    let refused = chain.api(|api| api.take_envelope(forged, Level::Gossip));
    assert!(matches!(refused, Err(Refusal::Bad(_))));
    let mut other = chain.envelope(FIRST + 1, envelope.clone());
    other.blobs = Some((Vec::new(), Vec::new()));
    let refused = chain.api(|api| api.take_envelope(other, Level::Gossip));
    assert_eq!(
        refused,
        Err(Refusal::Bad("the blobs aren't the block's".to_string()))
    );
    // Blobs that aren't quite those that the node gave out with the block.
    let given = chain.desk.draft(&first).unwrap().blobs.clone();
    let mut proofs = given.proofs.clone();
    proofs[127] = wrong_proof;
    for changed in [
        (proofs, given.blobs.clone()),
        (given.proofs.clone(), vec![ones]),
    ] {
        let mut other = chain.envelope(FIRST + 1, envelope.clone());
        other.blobs = Some(changed);
        let refused = chain.api(|api| api.take_envelope(other, Level::Gossip));
        let reason = "the proofs of the blobs are wrong".to_string();
        assert_eq!(refused, Err(Refusal::Bad(reason)));
    }
    // Gossip doesn't look at everything. What a stricter check refuses doesn't count as seen.
    let mut late = envelope.clone();
    late.payload.timestamp += 1;
    let late = chain.envelope(FIRST + 1, late);
    let refused = chain.api(|api| api.take_envelope(late, Level::Consensus));
    let reason = "a payload has the wrong time".to_string();
    assert_eq!(refused, Err(Refusal::Bad(reason)));
    // Validator clients send the blobs back.
    let mut own = chain.envelope(FIRST + 1, envelope);
    own.blobs = Some((given.proofs, given.blobs));

    // The proposer signs a second block. That counts only if the signature is right, and
    // however many come that aren't signed or are copies of the first, they don't keep it out.
    let mut double = signed.clone();
    double.message.body.graffiti = [8; 32];
    let refused = chain.api(|api| api.take_block(alone(&double), Level::Consensus));
    assert!(matches!(refused, Err(Refusal::Bad(_))));
    let mut verdicts = Vec::new();
    for _ in 0..4 {
        let mut gate = Gate::new(&mut chain.node.store, &mut chain.seen, milliseconds());
        verdicts.push(gate.block(&signed));
    }
    for (signer, is_noted) in [(1, false), (1, false), (1, false), (1, false), (0, true)] {
        double.signature = chain.sign(signer, &double.message, DOMAIN_BEACON_PROPOSER, FIRST + 1);
        let mut gate = Gate::new(&mut chain.node.store, &mut chain.seen, milliseconds());
        let verdict = gate.block(&double);
        assert_eq!(gate.has_other_block(FIRST + 1, 0, &first), is_noted);
        assert!(!gate.has_other_block(FIRST + 1, 1, &first));
        verdicts.push(verdict);
    }
    let kinds: Vec<_> = verdicts
        .iter()
        .map(|verdict| matches!(verdict, Err(gossip::Refusal::Reject(_))))
        .collect();
    let rejected = [false, false, false, false, true, true, true, true, false];
    assert_eq!(kinds, rejected, "{verdicts:?}");
    let strict = Level::ConsensusAndEquivocation;
    let refused = chain.api(|api| api.take_envelope(own.clone(), strict));
    let reason = "the proposer has signed another block of the slot".to_string();
    assert_eq!(refused, Err(Refusal::Bad(reason)));
    assert!(chain.published.take().is_empty());
    for level in [Level::Consensus, Level::Gossip] {
        assert_eq!(
            chain.api(|api| api.take_envelope(own.clone(), level)),
            Ok(true)
        );
    }
    let s = chain.node.spec_at(FIRST + 1);
    let ssz = encode(&s, &own.signed);
    std::fs::write(path("first.ssz"), encode(&s, &signed)).unwrap();
    std::fs::write(path("9.ssz"), &ssz).unwrap();
    assert!(chain.letters(Topic::Payload) == [ssz.clone()]);
    let mut subnets = Vec::new();
    for order in chain.published.take() {
        match order {
            Order::Publish {
                topic: Topic::Column(subnet),
                epoch: 1,
                ..
            } => subnets.push(subnet),
            _ => panic!("another message"),
        }
    }
    assert_eq!(subnets, (0..128).collect::<Vec<u64>>());
    let payloads = std::mem::take(&mut chain.desk.payloads);
    assert_eq!(payloads.len(), 1);
    for payload in payloads {
        assert!(payload.ssz == ssz && payload.root == first && payload.slot == FIRST + 1);
        let columns: Vec<u64> = payload.columns.iter().map(|column| column.0).collect();
        assert_eq!(columns, [3, 7]);
        chain.node.add_payload(&payload.root, payload.ssz).unwrap();
    }
    chain.node.settle().unwrap();
    let data = chain
        .api(|api| api.payload_data(FIRST + 1))
        .unwrap()
        .unwrap();
    // It counts only if it came in the first half of the slot, by the real clock.
    let start = chain.node.store.genesis_time_ms + (FIRST + 1) * SLOT_MS;
    let late = milliseconds() - start;
    assert!(
        data.payload_present && data.blob_data_available,
        "{late} of {SLOT_MS} ms"
    );
    let count = chain.judge(FIRST + 1);
    assert!(count > 1);
    assert_eq!(chain.letters(Topic::PayloadVote).len(), count);
    let known = chain.api(|api| api.payload_votes(Some(FIRST + 1))).unwrap();
    assert!(known.len() == 1 && known[0].data == data);

    // The proposer wants another gas limit in the slot after the next one.
    let preferences = ProposerPreferences {
        dependent_root: genesis_root,
        proposal_slot: FIRST + 3,
        validator_index: 0,
        fee_recipient: [8; 20],
        target_gas_limit: 36_000_000,
    };
    let signature = chain.sign(0, &preferences, DOMAIN_PROPOSER_PREFERENCES, FIRST + 3);
    let wish = SignedProposerPreferences {
        message: preferences,
        signature,
        pq_signature: types::Seq::new(Vec::new()),
    };
    let handed = Handed::Preferences(wish.clone());
    assert_eq!(chain.api(|api| api.take(handed)), Ok(()));
    assert_eq!(chain.letters(Topic::Preferences).len(), 1);
    // Its proposer works here then, also if the message has come by gossip before.
    let desk = std::mem::replace(&mut chain.desk, Desk::new());
    let handed = Handed::Preferences(wish.clone());
    assert_eq!(chain.api(|api| api.take(handed)), Ok(()));
    assert!(chain.desk.is_own(0) && !chain.desk.is_own(1));
    assert_eq!(chain.letters(Topic::Preferences).len(), 0);
    chain.desk = desk;
    let known = chain.api(|api| api.preferences(None, Some(&genesis_root)));
    assert!(known.unwrap() == [wish]);
    let known = chain.api(|api| api.preferences(Some(FIRST), None));
    assert!(known.unwrap().is_empty());

    // The next block builds on that payload, and has its requests and what the committee
    // said. A builder bids more than the node's own payload is worth, but the state has no
    // such builder, so the node builds the payload itself.
    let mut offer = types::SignedExecutionPayloadBid::zero(&s);
    offer.message.slot = FIRST + 2;
    offer.message.parent_block_root = first;
    offer.message.parent_block_hash = first_hash;
    offer.message.block_hash = [0xcc; 32];
    offer.message.fee_recipient = [7; 20];
    offer.message.value = 5;
    chain.desk.keep_bid(&offer);
    assert_eq!(chain.desk.pools.bids.len(), 1);
    let wishes = beacon_api::Wishes {
        boost_factor: u64::MAX,
        ..beacon_api::Wishes::none()
    };
    let (second, signed, envelope) = chain.propose_with(FIRST + 2, &wishes);
    let body = &signed.message.body;
    let bid = &body.signed_execution_payload_bid.message;
    assert_eq!(bid.parent_block_hash, first_hash);
    assert_eq!(body.parent_execution_requests.withdrawals.len(), 1);
    assert_eq!(body.payload_attestations.len(), 1);
    // Its payload never comes, so the third builds on the first one's.
    std::fs::write(path("second.ssz"), encode(&s, &signed)).unwrap();
    drop(envelope);
    let data = chain
        .api(|api| api.payload_data(FIRST + 2))
        .unwrap()
        .unwrap();
    assert!(!data.payload_present && data.beacon_block_root == second);
    chain.wait_for(FIRST + 3);
    // A builder's payload has to move the gas limit from that of the payload it builds on, not
    // from that of the second block, which never came.
    chain.desk.make_ready(&mut chain.node, FIRST + 3).unwrap();
    let step = 30_000_000 / 1024 - 1;
    assert_eq!(chain.desk.wanted_gas_limit(), Some(30_000_000 + step));
    let vote = chain.api(|api| api.vote_data(FIRST + 3, 0)).unwrap();
    assert_eq!((vote.index, vote.beacon_block_root), (0, second));
    let vote = chain.api(|api| api.vote_data(FIRST + 1, 0)).unwrap();
    assert_eq!((vote.index, vote.beacon_block_root), (0, first));
    let (third, signed, envelope) = chain.propose(FIRST + 3);
    let last = chain.envelope(FIRST + 3, envelope).signed;
    std::fs::write(path("third.ssz"), encode(&s, &signed)).unwrap();
    let body = &signed.message.body;
    let bid = &body.signed_execution_payload_bid.message;
    assert!(signed.message.parent_root == second && third != second);
    assert_eq!(bid.parent_block_hash, first_hash);
    assert_eq!((bid.gas_limit, bid.fee_recipient), (36_000_000, [8; 20]));
    assert!(body.parent_execution_requests.withdrawals.is_empty());

    // The last slot, all in the bytes that our own validator client sends and reads.
    let slot = FIRST + 4;
    chain.wait_for(slot);
    let (json, ssz) = ("application/json", "application/octet-stream");
    let keys = validator_core::signing::Chain {
        spec: spec.clone(),
        genesis_validators_root: chain.node.store.genesis_validators_root,
    };
    let sign = |index: u64, message: &Harmless| key(index).sign(message.signing_root()).to_bytes();
    let randao = sign(0, &keys.randao(slot));
    let reveal = types::Reveal::Signature(randao);
    let route = bodies::new_late_block(slot, &reveal, &[3; 32]);
    let answer = chain.post(&route, json, "false", bodies::NO_BUILDERS);
    assert_eq!(answer.status, 200);
    assert_eq!(answer.field("Eth-Execution-Payload-Included"), Some("true"));
    let s = keys.spec_at(slot);
    let contents = Contents::read(&s, &answer.body).unwrap();
    // Requests that only look at what the block would be, without a reveal, leave its payload
    // as the one to sign.
    let signed_root = contents.block.root(&s);
    for graffiti in 0..4u8 {
        let sample = types::Reveal::Signature(transition::constants::INFINITY_SIGNATURE);
        let wishes = beacon_api::Wishes::none();
        let seen = chain.api(|api| api.new_block(slot, sample, &[graffiti; 32], &wishes));
        assert!(seen.is_ok());
    }
    let draft = chain.desk.draft(&signed_root);
    assert!(draft.is_some() && chain.desk.made == Some(signed_root));
    let duty = BlockDuty {
        pubkey: key(0).public_key().to_bytes(),
        validator_index: 0,
        slot,
    };
    let checked = check_block(&s, &contents, &duty, &reveal, &[7; 20]);
    assert_eq!(checked, Ok(()));
    let promise = keys.block(&duty.pubkey, &contents.block);
    let signature = key(0).sign(&promise.signing_root).to_bytes();
    let envelope = contents.envelope.as_ref().unwrap();
    let signed_payload = contents.signed_payload(&Seal::new(sign(0, &keys.payload(envelope))));
    // The node can't use a payload before its block, so the client has to send it again.
    let answer = chain.post(bodies::PAYLOADS, ssz, "true", &signed_payload);
    assert_eq!(answer.status, 500);
    // The operators of a distributed validator each hand in the same block, through nodes of
    // their own, so it may come by gossip first and wait for its columns. Then it is known.
    let gossiped = SignedBeaconBlock {
        message: contents.block.clone(),
        signature,
        pq_signature: types::Seq::new(Vec::new()),
    };
    let place = Place {
        slot,
        root: gossiped.message.root(&s),
    };
    let mut gate = Gate::new(&mut chain.node.store, &mut chain.seen, milliseconds());
    assert_eq!(gate.block(&gossiped), Ok(()));
    let ssz_of = encode(&s, &gossiped);
    let held = Block {
        place,
        signed: gossiped,
        ssz: ssz_of,
    };
    assert!(chain.held.take_block(None, 1, held, Vec::new(), 0));
    let answer = chain.post(
        bodies::BLOCKS,
        ssz,
        "false",
        &contents.signed(&Seal::new(signature)),
    );
    assert_eq!(answer.status, 200);
    assert!(chain.letters(Topic::Block).is_empty());
    // As it is without the gossip, so that the block is published now.
    chain.held = Pool::new(0);
    chain.seen = Seen::new();
    let answer = chain.post(
        bodies::BLOCKS,
        ssz,
        "false",
        &contents.signed(&Seal::new(signature)),
    );
    assert_eq!(answer.status, 200);
    chain.add_own();
    let answer = chain.post(bodies::PAYLOADS, ssz, "true", &signed_payload);
    assert_eq!(answer.status, 200);
    assert_eq!(chain.letters(Topic::Payload).len(), 1);

    let everyone: Vec<u64> = (0..64).collect();
    let body = bodies::indices(&everyone);
    let answer = chain.post(&bodies::payload_duties(1), json, "false", &body);
    let (_, duties) = read_payload_duties(&answer.body).unwrap();
    let address = http::Address::parse("http://127.0.0.1", 5052).unwrap();
    let answer = chain.ask(&http::get(&address, &bodies::payload_vote_data(slot), json));
    let data = read_payload_vote(&answer.body).unwrap();
    assert!(data.payload_present && data.blob_data_available && data.slot == slot);
    let mut messages = Vec::new();
    for duty in duties.iter().filter(|duty| duty.slot == slot) {
        messages.push(PayloadAttestationMessage {
            validator_index: duty.validator_index,
            data,
            signature: sign(duty.validator_index, &keys.payload_vote(&data)),
            pq_signature: types::Seq::new(Vec::new()),
        });
    }
    let count = messages.len();
    assert!(count > 1);
    let body = bodies::payload_votes(&s, messages);
    let answer = chain.post(bodies::PAYLOAD_VOTES, json, "false", &body);
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert_eq!(chain.letters(Topic::PayloadVote).len(), count);

    // It gave the execution client the orders that the Engine API has for this fork.
    let asked = std::mem::take(&mut building.lock().unwrap().asked);
    let count = |name: &str| asked.iter().filter(|asked| *asked == name).count();
    assert_eq!(count("engine_getPayloadV6"), 4);
    assert_eq!(count("engine_newPayloadV5"), 1);
    builder_hands_in_a_bid(&mut chain, slot, &genesis_root);

    // Replay the same chain from Fulu. Only slots 9 and 11 have payloads.
    let mut config = format!("PRESET_BASE: minimal\nSLOT_DURATION_MS: {SLOT_MS}\n");
    for fork in FORKS {
        let name = fork.name().to_uppercase();
        config += &format!("{name}_FORK_EPOCH: {}\n", spec.start_of(fork));
    }
    std::fs::write(path("config.yaml"), config).unwrap();
    let replay = |payloads: bool, engine: bool| {
        let mut args = vec![
            "blocks".to_string(),
            "--config".to_string(),
            path("config.yaml"),
        ];
        if payloads {
            args.push(format!("--payload-dir={}", folder.display()));
        }
        if engine {
            args.extend([
                "--execution-endpoint".to_string(),
                url.clone(),
                "--execution-jwt-secret".to_string(),
                jwt.clone(),
            ]);
        }
        args.extend([
            file.clone(),
            path("first.ssz"),
            path("second.ssz"),
            path("third.ssz"),
        ]);
        crate::commands::run(args)
    };
    assert_eq!(replay(false, false), Ok(true));
    assert!(replay(false, true).unwrap_err().contains("--payload-dir"));
    assert!(replay(true, false).unwrap_err().contains("11.ssz"));
    std::fs::write(path("11.ssz"), encode(&s, &own.signed)).unwrap();
    assert!(replay(true, false).unwrap_err().contains("another block"));
    let mut wrong = last.clone();
    wrong.signature = [0; 96];
    std::fs::write(path("11.ssz"), encode(&s, &wrong)).unwrap();
    assert!(replay(true, false).unwrap_err().contains("signature"));
    let mut changed = last.message.clone();
    changed.payload.gas_used = 1;
    let changed = chain.envelope(FIRST + 3, changed).signed;
    std::fs::write(path("11.ssz"), encode(&s, &changed)).unwrap();
    assert!(replay(true, false).unwrap_err().contains("another hash"));
    std::fs::write(path("11.ssz"), encode(&s, &last)).unwrap();
    assert_eq!(replay(true, false), Ok(true));
    building.lock().unwrap().asked.clear();
    assert_eq!(replay(true, true), Ok(true));
    assert_eq!(
        building.lock().unwrap().asked,
        [
            "engine_exchangeCapabilities",
            "engine_newPayloadV5",
            "engine_forkchoiceUpdatedV4",
            "engine_newPayloadV5",
            "engine_forkchoiceUpdatedV4",
        ]
    );
    // A refusal stops replay before the head changes or another payload is sent.
    building.lock().unwrap().reject_payload = true;
    building.lock().unwrap().asked.clear();
    assert_eq!(replay(true, true), Ok(false));
    assert_eq!(
        building.lock().unwrap().asked,
        ["engine_exchangeCapabilities", "engine_newPayloadV5"]
    );
    std::fs::remove_dir_all(&folder).unwrap();
}
