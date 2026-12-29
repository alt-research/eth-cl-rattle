// A proposer of Gloas names the builders that the node asks for bids itself: an honest one,
// and many that lie, are slow, say nothing or send garbage. The honest bid goes into the
// block, and no builder holds it up for longer than a bid may take. Without it, the node's
// own payload goes into the block.

use super::direct::{self, Made, Way, listen};
use super::gloas::{Building, Chain, FIRST, SLOT_MS, genesis, key, serve};
use crate::clock::{milliseconds, pause};
use crate::connection::Reach;
use crate::desk::Desk;
use crate::direct::Direct;
use crate::network::Order;
use crate::node::{Node, Origin, Settings, open};
use crate::queue::Queue;
use beacon_api::{NewBlock, Refusal, Validating, Wishes, to_json};
use builder::{BID_MS, gas_limit_towards};
use follow::Genesis;
use gossip::{Seen, Topic};
use kzg::{CellProver, Setup};
use peers::Pool;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use transition::constants::{
    DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO, PAYLOAD_BUILDER_VERSION,
    SELF_BUILD,
};
use types::builder::{BuilderConfig, BuilderEntry, BuilderPreferencesEntry, PreferencesEntries};
use types::{
    BeaconBlock, Builder, Checkpoint, ExecutionPayloadBid, FAR_FUTURE, FORKS, Fork, Pubkey, Root,
    Seq, Signature, SignedBeaconBlock, SignedExecutionPayloadBid, Spec, Ssz, encode,
};

/// What a node of these tests starts from: a made-up execution client, and its files.
struct Start {
    spec: Spec,
    url: String,
    folder: std::path::PathBuf,
    data: String,
    jwt: String,
    file: String,
    genesis: Genesis,
    /// Until the chain takes it.
    setup: std::cell::Cell<Option<Setup>>,
}

impl Start {
    fn new(name: &str) -> Start {
        let mut spec = Spec::minimal(Fork::Fulu);
        spec.slot_duration_ms = SLOT_MS;
        for fork in FORKS {
            spec.epochs[fork.index()] = match fork {
                Fork::Gloas => 1,
                fork if fork > Fork::Gloas => FAR_FUTURE,
                _ => 0,
            };
        }
        let setup = trusted_setup();
        let blob = vec![0; 131_072];
        let commitment = setup.blob_to_kzg_commitment(&blob).unwrap();
        let prover = CellProver::new(&setup);
        let (_, proofs) = prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap();
        let proofs: Vec<String> = proofs.iter().map(|proof| json::to_hex(proof)).collect();
        let building = Arc::new(Mutex::new(Building {
            spec: spec.clone(),
            order: None,
            asked: Vec::new(),
            reject_payload: false,
            blob: (json::to_hex(&blob), json::to_hex(&commitment), proofs),
            gas_limit_at: None,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let building = Arc::clone(&building);
                std::thread::spawn(move || serve(stream.unwrap(), building));
            }
        });
        let name = format!("beacon-{name}-{}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
        std::fs::write(path("jwt.hex"), "11".repeat(32)).unwrap();
        // Last, since slot 8 begins a second after.
        let state = genesis(&spec);
        std::fs::write(path("genesis.ssz"), encode(&spec, &state)).unwrap();
        Start {
            setup: std::cell::Cell::new(Some(setup)),
            url,
            data: path("data"),
            jwt: path("jwt.hex"),
            file: path("genesis.ssz"),
            folder,
            genesis: Genesis {
                time: state.genesis_time,
                validators_root: state.genesis_validators_root,
            },
            spec,
        }
    }

    fn settings(&self) -> Settings<'_> {
        Settings {
            spec: &self.spec,
            folder: &self.data,
            start: "",
            engine: Some((&self.url, &self.jwt)),
            threads: 1,
            light: true,
            ignores_age: true,
            trusted: None,
        }
    }

    fn chain<'a>(&'a self, settings: &'a Settings<'a>) -> Chain<'a> {
        let node = open(settings, self.genesis, Origin::File(&self.file)).unwrap();
        let orders = Queue::new();
        let mut desk = Desk::new();
        // Blocks are asked for in the slot before theirs, and the node waits for their payloads.
        desk.early_ms = Some(SLOT_MS);
        Chain {
            node,
            seen: Seen::new(),
            desk,
            setup: self.setup.take().unwrap(),
            published: orders.other_end(),
            orders,
            held: Pool::new(0),
        }
    }
}

impl Drop for Start {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn trusted_setup() -> Setup {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    Setup::from_json_text(text, true).unwrap()
}

/// Gives the genesis two builders whose deposits are final, as if the chain had finalized
/// the first epoch, whose checkpoint is the genesis since no block follows it there. The
/// state's header keeps its root, so that blocks still build on the genesis.
fn add_builders(chain: &mut Chain) {
    know_builders(&mut chain.node);
    chain.desk.ready = None;
    chain.desk.looked = None;
}

/// The same for a node that hasn't begun yet.
pub(super) fn know_builders(node: &mut Node) {
    let genesis = node.head;
    let place = node.store.find(&genesis).unwrap();
    node.store
        .at_block(place, |step| {
            let s = step.s.clone();
            let root = step.state.root(&s);
            let header = &mut step.state.latest_block_header;
            if header.state_root == [0; 32] {
                header.state_root = root;
            }
            for signer in [100, 101] {
                step.state.builders.push(Builder {
                    pubkey: key(signer).public_key().to_bytes(),
                    version: PAYLOAD_BUILDER_VERSION,
                    execution_address: [0xbb; 20],
                    balance: 100_000_000_000,
                    deposit_epoch: 0,
                    withdrawable_epoch: FAR_FUTURE,
                    pq_pubkey: [0; 40],
                });
            }
            let checkpoint = Checkpoint {
                epoch: 1,
                root: genesis,
            };
            step.state.current_justified_checkpoint = checkpoint;
            step.state.finalized_checkpoint = checkpoint;
        })
        .unwrap();
}

/// What a bid has to say for the block that is ready.
struct Wanted {
    slot: u64,
    parent_hash: Root,
    parent_root: Root,
    prev_randao: Root,
    fee_recipient: types::Address,
    gas_limit: u64,
}

impl Wanted {
    fn of(chain: &mut Chain, slot: u64) -> Wanted {
        chain.desk.make_ready(&mut chain.node, slot).unwrap();
        let ready = chain.desk.ready.as_ref().unwrap();
        let errand = ready.errand.as_ref().unwrap();
        let attributes = &errand.attributes;
        let place = chain.node.store.find(&ready.parent).unwrap();
        let parent_gas_limit = chain.node.store.gas_limit(place).unwrap();
        Wanted {
            slot,
            parent_hash: errand.parent_hash,
            parent_root: ready.parent,
            prev_randao: attributes.prev_randao,
            fee_recipient: attributes.suggested_fee_recipient,
            gas_limit: gas_limit_towards(parent_gas_limit, attributes.target_gas_limit),
        }
    }

    /// The body of an answer with a bid of a builder, signed by the key of `signer`.
    fn answer(
        &self,
        chain: &Chain,
        index: u64,
        signer: u64,
        value: u64,
        change: &dyn Fn(&mut ExecutionPayloadBid),
    ) -> Vec<u8> {
        let s = chain.node.spec_at(self.slot);
        let mut signed = SignedExecutionPayloadBid::zero(&s);
        let bid = &mut signed.message;
        bid.parent_block_hash = self.parent_hash;
        bid.parent_block_root = self.parent_root;
        bid.block_hash = [0xcc; 32];
        bid.prev_randao = self.prev_randao;
        bid.fee_recipient = self.fee_recipient;
        bid.gas_limit = self.gas_limit;
        bid.builder_index = index;
        bid.slot = self.slot;
        bid.value = value;
        change(bid);
        signed.signature = chain.sign(signer, &signed.message, DOMAIN_BEACON_BUILDER, self.slot);
        let mut body = br#"{"version":"gloas","data":"#.to_vec();
        body.extend(to_json(&s, &signed));
        body.push(b'}');
        body
    }
}

/// A builder that the proposer names, and how it answers.
struct Named {
    made: Arc<Mutex<Made>>,
    entry: BuilderEntry,
}

fn named(s: &Spec, slot: u64, way: Way, bid: Option<Vec<u8>>) -> Named {
    let made = Made::new(way);
    made.lock().unwrap().bid = bid;
    let url = listen(&made);
    let mut entry = BuilderEntry::zero(s);
    entry.url = Seq::new(url.into_bytes());
    entry.auth.message.data = Seq::new(b"127.0.0.1".to_vec());
    entry.auth.message.slot = slot;
    entry.auth.signature = [5; 96];
    entry.builder_boost_factor = 100;
    Named { made, entry }
}

/// The builders that a proposer names for a slot.
struct Builders {
    /// Each would pay more than the honest one, but none may go into the block.
    hostile: Vec<Named>,
    /// Entries that the node can't use at all.
    bad: Vec<BuilderEntry>,
    /// Pays more outside the chain than the honest one, but the proposer counts only a part.
    capped: Named,
    honest: Named,
}

fn no_change(bid: &mut ExecutionPayloadBid) {
    let _ = bid;
}

impl Builders {
    fn new(chain: &mut Chain, slot: u64) -> Builders {
        let wanted = Wanted::of(chain, slot);
        let s = chain.node.spec_at(slot);
        let answer = |index, signer, value, change: &dyn Fn(&mut ExecutionPayloadBid)| {
            wanted.answer(chain, index, signer, value, change)
        };
        let lying = [
            answer(0, 101, 9, &no_change),
            answer(0, 100, 9, &|bid| bid.slot += 1),
            answer(0, 100, 9, &|bid| bid.parent_block_hash = [0x11; 32]),
            answer(0, 100, 9, &|bid| bid.parent_block_root = [0x12; 32]),
            answer(0, 100, 9, &|bid| bid.block_hash = bid.parent_block_hash),
            answer(0, 100, 9, &|bid| bid.prev_randao = [0x13; 32]),
            answer(0, 100, 9, &|bid| bid.fee_recipient = [0x14; 20]),
            answer(0, 100, 9, &|bid| bid.gas_limit += 1),
            // Of a builder that isn't known, and for more than the builder has.
            answer(7, 100, 9, &no_change),
            answer(0, 100, 200_000_000_000, &no_change),
        ];
        let mut hostile = Vec::new();
        for bid in lying {
            hostile.push(named(&s, slot, Way::Takes, Some(bid)));
        }
        // A builder that the proposer didn't name, one that bids too little, one of another
        // fork, and one whose bid the proposer never takes.
        let mut other = named(&s, slot, Way::Takes, Some(answer(1, 101, 9, &no_change)));
        other.entry.builder_pubkeys = Seq::new(vec![key(100).public_key().to_bytes()]);
        hostile.push(other);
        let fair = answer(0, 100, 9, &no_change);
        let mut stingy = named(&s, slot, Way::Takes, Some(fair.clone()));
        stingy.entry.min_bid = 10;
        hostile.push(stingy);
        let fulu = String::from_utf8(fair.clone())
            .unwrap()
            .replace("gloas", "fulu");
        hostile.push(named(&s, slot, Way::Takes, Some(fulu.into_bytes())));
        let mut never = named(&s, slot, Way::Takes, Some(fair.clone()));
        never.entry.builder_boost_factor = 0;
        hostile.push(never);
        // Those without a bid in time. The first has none at all.
        for way in [
            Way::Takes,
            Way::Refuses,
            Way::Silent,
            Way::Trickles,
            Way::Garbage,
            Way::Huge,
            Way::Closes,
            Way::Cuts,
            Way::Late(BID_MS + 500),
        ] {
            let bid = (way != Way::Takes).then(|| fair.clone());
            hostile.push(named(&s, slot, way, bid));
        }
        let mut bad = Vec::new();
        for (url, auth_slot) in [("ftp://127.0.0.1", slot), ("http://127.0.0.1:1", slot + 1)] {
            let mut entry = named(&s, slot, Way::Takes, None).entry;
            entry.url = Seq::new(url.as_bytes().to_vec());
            entry.auth.message.slot = auth_slot;
            bad.push(entry);
        }
        let paid = answer(0, 100, 1, &|bid| bid.execution_payment = 50);
        let mut capped = named(&s, slot, Way::Takes, Some(paid));
        capped.entry.max_execution_payment = 1;
        let honest = named(&s, slot, Way::Takes, Some(answer(0, 100, 3, &no_change)));
        Builders {
            hostile,
            bad,
            capped,
            honest,
        }
    }

    /// The entries of the hostile builders and of the bad ones.
    fn hostile_entries(&self) -> Vec<BuilderEntry> {
        let mut entries: Vec<BuilderEntry> = self.hostile.iter().map(|b| b.entry.clone()).collect();
        entries.extend(self.bad.iter().cloned());
        entries
    }
}

/// Asks for a block as the Beacon API does, again while the node waits for builders.
fn ask_block(chain: &mut Chain, slot: u64, randao: &Signature, wishes: Wishes) -> NewBlock {
    let mut wishes = wishes;
    let began = milliseconds();
    loop {
        match chain
            .api(|api| api.new_block(slot, types::Reveal::Signature(*randao), &[9; 32], &wishes))
        {
            Err(Refusal::Later(ticket)) => {
                wishes.ticket = Some(ticket);
                assert!(
                    milliseconds() - began < 10_000,
                    "the builders are waited for"
                );
                pause(5);
            }
            other => return other.unwrap(),
        }
    }
}

fn bid_of(block: &BeaconBlock) -> &ExecutionPayloadBid {
    &block.body.signed_execution_payload_bid.message
}

/// Waits until a builder has got so many blocks, besides its request for a bid.
fn wait_for_blocks(made: &Arc<Mutex<Made>>, count: usize) {
    let began = milliseconds();
    while made.lock().unwrap().asked.len() < count + 1 {
        assert!(milliseconds() - began < 5_000, "the builder got no block");
        pause(5);
    }
}

/// The proposer of a slot, which is told who gets the fees.
fn proposer(chain: &mut Chain, slot: u64) -> (u64, Pubkey) {
    let duties = chain.api(|api| api.block_duties(1, 1)).unwrap();
    let duty = duties.list.iter().find(|duty| duty.slot == slot).unwrap();
    let found = (duty.validator_index, duty.pubkey);
    assert_eq!(chain.api(|api| api.prepare(&[(found.0, [7; 20])])), Ok(()));
    found
}

#[test]
fn builders_are_asked_for_bids() {
    let world = Start::new("bids");
    let settings = world.settings();
    let mut chain = world.chain(&settings);
    chain.wait_for(FIRST);
    assert_eq!(chain.api(|api| api.prepare(&[(0, [7; 20])])), Ok(()));
    add_builders(&mut chain);
    let (found, couriers) = Direct::new(Reach::Any, None);
    chain.desk.direct = Some(found);
    direct::start(couriers);
    // The circuit breaker would let no builder into the first block of Gloas, since the
    // slots before it are empty.
    chain.propose(FIRST + 1);

    // A block with the honest builder's bid, and with the one that counts as paying less.
    let slot = FIRST + 2;
    let s = chain.node.spec_at(slot);
    let (index, pubkey) = proposer(&mut chain, slot);
    let builders = Builders::new(&mut chain, slot);
    let wanted = Wanted::of(&mut chain, slot);
    let randao = chain.sign(index, &1u64, DOMAIN_RANDAO, slot);
    let mut entries = builders.hostile_entries();
    entries.insert(0, builders.capped.entry.clone());
    // Named twice, but asked once.
    entries.push(builders.honest.entry.clone());
    entries.push(builders.honest.entry.clone());
    let config = BuilderConfig {
        min_bid: 0,
        builder_boost_factor: 100,
        builders: Seq::new(entries),
    };
    let path = format!(
        "/eth/v4/validator/blocks/{slot}?randao_reveal={}&include_payload=true",
        json::to_hex(&randao)
    );
    chain.wait_for(slot);
    let began = milliseconds();
    let answer = chain.post(&path, "application/json", "false", &to_json(&s, &config));
    let took = milliseconds() - began;
    assert_eq!(answer.status, 200);
    // No builder holds the block up for longer than a bid may take.
    assert!(took < BID_MS + 400, "the builders took {took} ms");
    let url = String::from_utf8(builders.honest.entry.url.to_vec()).unwrap();
    assert_eq!(answer.field("Eth-Builder-Url"), Some(url.as_str()));
    assert_eq!(
        answer.field("Eth-Execution-Payload-Included"),
        Some("false")
    );
    let value = answer.field("Eth-Execution-Payload-Value");
    assert_eq!(value, Some("3000000000"));
    let block = BeaconBlock::read(&s, &answer.body).unwrap();
    let bid = bid_of(&block);
    assert_eq!((bid.builder_index, bid.value, bid.slot), (0, 3, slot));
    for builder in builders
        .hostile
        .iter()
        .chain([&builders.capped, &builders.honest])
    {
        let asked = &builder.made.lock().unwrap().asked;
        assert_eq!(asked.len(), 1);
        let (line, head, body) = &asked[0];
        let path = format!(
            "POST /eth/v1/builder/execution_payload_bid/{slot}/{}/{}/{} HTTP/1.1",
            json::to_hex(&wanted.parent_hash),
            json::to_hex(&wanted.parent_root),
            json::to_hex(&pubkey)
        );
        assert_eq!(line, &path);
        let lower = head.to_lowercase();
        assert!(lower.contains(&format!("x-timeout-ms: {BID_MS}")), "{head}");
        assert!(lower.contains("date-milliseconds: ") && lower.contains("version: gloas"));
        let auth = String::from_utf8(body.clone()).unwrap();
        assert!(auth.contains(r#""data":"0x3132372e302e302e31""#), "{auth}");
    }

    // The block is as the chain wants it. Once it is published, the builder gets it too.
    let root = block.root(&s);
    let signature = chain.sign(index, &block, DOMAIN_BEACON_PROPOSER, slot);
    let signed = SignedBeaconBlock {
        message: block,
        signature,
        pq_signature: types::Seq::new(Vec::new()),
    };
    let address = http::Address::parse("http://127.0.0.1", 5052).unwrap();
    let path = "/eth/v2/beacon/blocks?broadcast_validation=consensus_and_equivocation";
    let fields = [
        ("Content-Type", "application/octet-stream"),
        ("Accept", "application/json"),
        ("Eth-Consensus-Version", "gloas"),
        ("Eth-Builder-Url", url.as_str()),
    ];
    let ssz = encode(&s, &signed);
    let answer = chain.ask(&http::post_to(&address, path, &fields, &ssz));
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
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
    let won = chain.desk.won.as_ref();
    let won = won.map(|(root, url)| (*root, url.text.clone()));
    assert_eq!(won, Some((root, url.clone())));
    let honest = &builders.honest.made;
    wait_for_blocks(honest, 1);
    {
        let asked = &honest.lock().unwrap().asked;
        let (line, head, body) = &asked[1];
        assert_eq!(line, "POST /eth/v1/builder/beacon_blocks HTTP/1.1");
        let lower = head.to_lowercase();
        assert!(
            lower.contains("content-type: application/octet-stream"),
            "{head}"
        );
        assert!(lower.contains("version: gloas") && *body == ssz);
    }
    // A block that doesn't name the builder goes to the one that the node asked. One that
    // names a bad address, and one with the node's own payload, go nowhere.
    chain.api(|api| api.hand_to_builder(&signed, Some("ftp://127.0.0.1")));
    let mut own = signed.clone();
    own.message
        .body
        .signed_execution_payload_bid
        .message
        .builder_index = SELF_BUILD;
    chain.api(|api| api.hand_to_builder(&own, Some(url.as_str())));
    chain.api(|api| api.hand_to_builder(&signed, None));
    wait_for_blocks(honest, 2);
    pause(300);
    assert_eq!(honest.lock().unwrap().asked.len(), 3);

    // Without the honest builder, the next block has the node's own payload, though the
    // others pay more than it is worth.
    let slot = FIRST + 3;
    let (index, _) = proposer(&mut chain, slot);
    let builders = Builders::new(&mut chain, slot);
    let randao = chain.sign(index, &1u64, DOMAIN_RANDAO, slot);
    let wishes = Wishes {
        builders: builders.hostile_entries(),
        ..Wishes::none()
    };
    let new = ask_block(&mut chain, slot, &randao, wishes);
    assert!(new.builder_url.is_none() && new.envelope.is_some());
    assert_eq!(bid_of(&new.block).builder_index, SELF_BUILD);
    assert_eq!(new.payload_value[31], 5);
    for builder in &builders.hostile {
        assert_eq!(builder.made.lock().unwrap().asked.len(), 1);
    }
    // A request that the node doesn't know as one that waits for builders asks none.
    let wishes = Wishes {
        builders: builders.hostile_entries(),
        ticket: Some(12_345),
        ..Wishes::none()
    };
    let new =
        chain.api(|api| api.new_block(slot, types::Reveal::Signature(randao), &[9; 32], &wishes));
    assert!(new.unwrap().builder_url.is_none());
    for builder in &builders.hostile {
        assert_eq!(builder.made.lock().unwrap().asked.len(), 1);
    }

    // While the proposer's request waits for its builders, no other takes its place, be it one
    // without a reveal or one with somebody else's. They ask no builder either.
    chain.propose(slot);
    let slot = FIRST + 4;
    let s = chain.node.spec_at(slot);
    let (index, _) = proposer(&mut chain, slot);
    let builders = Builders::new(&mut chain, slot);
    let silent = named(&s, slot, Way::Silent, None);
    let stranger = named(&s, slot, Way::Takes, None);
    let randao = chain.sign(index, &1u64, DOMAIN_RANDAO, slot);
    let wrong = chain.sign(index ^ 1, &1u64, DOMAIN_RANDAO, slot);
    let mut wishes = Wishes {
        builders: vec![builders.honest.entry.clone(), silent.entry.clone()],
        ..Wishes::none()
    };
    chain.wait_for(slot);
    let new =
        chain.api(|api| api.new_block(slot, types::Reveal::Signature(randao), &[9; 32], &wishes));
    let ticket = match new {
        Err(Refusal::Later(ticket)) => ticket,
        other => panic!("it waits for no builder: {:?}", other.err()),
    };
    for reveal in [transition::constants::INFINITY_SIGNATURE, wrong] {
        let others = Wishes {
            builders: vec![stranger.entry.clone()],
            ..Wishes::none()
        };
        let new = chain
            .api(|api| api.new_block(slot, types::Reveal::Signature(reveal), &[9; 32], &others));
        assert_eq!(new.is_ok(), reveal != wrong);
    }
    wishes.ticket = Some(ticket);
    let new = ask_block(&mut chain, slot, &randao, wishes);
    assert!(new.builder_url.is_some());
    assert_eq!(bid_of(&new.block).value, 3);
    pause(300);
    assert!(stranger.made.lock().unwrap().asked.is_empty());

    // Before the first block of an epoch, the head's state doesn't know the proposers of the
    // next one yet. Their preferences go to the builder all the same.
    let per_epoch = chain.node.settings.spec.slots_per_epoch;
    chain.wait_for(2 * per_epoch);
    assert_eq!(chain.node.store.epoch_of(head_slot(&chain)), 1);
    let later = 3 * per_epoch;
    let duties = chain.api(|api| api.block_duties(3, 1)).unwrap();
    let duty = duties.list.iter().find(|duty| duty.slot == later).unwrap();
    let taker = Made::new(Way::Takes);
    let url = listen(&taker);
    let s = chain.node.spec_at(later);
    let mut entry = BuilderPreferencesEntry::zero(&s);
    entry.proposer_pubkey = duty.pubkey;
    entry.url = Seq::new(url.as_bytes().to_vec());
    entry.auth.message.data = Seq::new(b"127.0.0.1".to_vec());
    entry.auth.message.slot = later;
    let entries = Seq::<_, PreferencesEntries>::new(vec![entry]);
    let path = "/eth/v1/validator/builder_preferences";
    let answer = chain.post(
        path,
        "application/octet-stream",
        "false",
        &encode(&s, &entries),
    );
    let body = String::from_utf8_lossy(&answer.body).to_string();
    assert_eq!(answer.status, 200, "{body}");
    assert_eq!(taker.lock().unwrap().asked.len(), 1);
}

fn head_slot(chain: &Chain) -> u64 {
    let place = chain.node.store.find(&chain.node.head).unwrap();
    chain.node.store.entry(place).unwrap().slot
}
