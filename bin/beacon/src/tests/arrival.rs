// The orders in which a block, its payload and the payload's columns come to a node by gossip,
// and what the node says and does meanwhile. Another node makes them, as its validators would,
// and each has a made-up execution client.

use super::execution::{Client, Mood};
use super::free_port;
use super::gloas::{Building, Chain as Maker, FIRST, SLOT_MS, genesis, key, serve};
use crate::chain::{Chain, may_be_whole};
use crate::clock::{milliseconds, pause};
use crate::desk::Desk;
use crate::network::{Event, Order, Share};
use crate::node::{Node, Origin, Settings, Start, open};
use crate::proving::cells_of;
use crate::queue::{Bell, Queue};
use crate::reception::Reception;
use crate::saver::{After, Job, Saver};
use crate::server::Server;
use crate::splitter::{Split, Splitter, Splitting};
use beacon_api::{Identity, Level, MetaData, Validating};
use database::Database;
use follow::{Genesis, Place};
use gossip::{Seen, Topic};
use json::Json;
use kzg::{CellProver, Setup};
use peers::Pool;
use reqresp::StatusV2;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use store::Record;
use transition::constants::DOMAIN_BEACON_ATTESTER;
use transition::{Shared, Step, signing};
use types::network::{DataColumnSidecar, SingleAttestation};
use types::{BeaconState, FAR_FUTURE, FORKS, Fork, Root, Seq, Spec, Ssz, encode};

/// The columns that the node checks, and the one of them that it keeps.
const CHECKED: [u64; 2] = [3, 7];
const KEPT: u64 = 7;

/// What the node's clients listen to.
const TOPICS: &str = "block,execution_payload_available,execution_payload";

/// A block as the gossip brings it, with its payload and the columns of that which the node
/// keeps.
pub(super) struct Made {
    pub(super) root: Root,
    pub(super) block: Vec<u8>,
    pub(super) payload: Vec<u8>,
    pub(super) columns: Vec<(u64, Vec<u8>)>,
}

/// An event that the node told the clients of its Beacon API, with when it came.
#[derive(Clone, Debug)]
struct Heard {
    topic: String,
    root: Root,
    at: u64,
}

/// What the node under test does, as the maker hands it messages.
pub(super) struct Feed<'a, 'b> {
    pub(super) maker: &'a mut Maker<'b>,
    events: &'a Queue<Event>,
    heard: &'a Mutex<Vec<Heard>>,
    client: &'a Client,
    /// Of the node's Beacon API.
    pub(super) port: u16,
    /// Where the node's data is.
    folder: &'a Path,
    /// Whether the disk takes what the node saves.
    disk: &'a AtomicBool,
    /// The node's thread that makes the columns of its validators' payloads.
    splitting: Splitting,
    setup: Arc<Setup>,
    count: u8,
}

impl Feed<'_, '_> {
    /// The next slot for which there is time to make a block.
    pub(super) fn next_slot(&mut self) -> u64 {
        self.maker.node.tick();
        let now = self.maker.node.store.current_slot();
        let start = self.maker.node.store.genesis_time_ms + (now + 1) * SLOT_MS;
        // The execution client needs some time before the slot.
        let next = now + 1 + u64::from(milliseconds() + SLOT_MS / 4 > start);
        next.max(FIRST + 1)
    }

    /// Waits until the maker's execution client has a payload for a slot.
    fn wait_until(&mut self, slot: u64) {
        // Its execution client begins on the payload shortly before the slot.
        let start = self.maker.node.store.genesis_time_ms + slot * SLOT_MS;
        while milliseconds() + SLOT_MS / 5 < start {
            self.maker.node.tick();
            self.maker.desk.prepare(&mut self.maker.node);
            pause(5);
        }
        self.maker.node.tick();
        self.maker.desk.prepare(&mut self.maker.node);
    }

    /// Has the maker's validators make a block in a slot, with its payload.
    pub(super) fn make(&mut self, slot: u64) -> Made {
        self.wait_until(slot);
        let (root, signed, envelope) = self.maker.propose(slot);
        let s = self.maker.node.spec_at(slot);
        let own = self.maker.envelope(slot, envelope);
        let taken = self.maker.api(|api| api.take_envelope(own, Level::Gossip));
        assert_eq!(taken, Ok(true));
        let payload = self.maker.letters(Topic::Payload).pop().unwrap();
        let mut columns = Vec::new();
        for order in self.maker.published.take() {
            if let Order::Publish {
                topic: Topic::Column(subnet),
                data,
                ..
            } = order
                && CHECKED.contains(&subnet)
            {
                columns.push((subnet, data));
            }
        }
        assert_eq!(columns.len(), CHECKED.len());
        for own in std::mem::take(&mut self.maker.desk.payloads) {
            self.maker.node.add_payload(&own.root, own.ssz).unwrap();
        }
        self.maker.node.settle().unwrap();
        Made {
            root,
            block: encode(&s, &signed),
            payload,
            columns,
        }
    }

    /// Hands the node a message, as the gossip would. Gives when.
    pub(super) fn send(&mut self, topic: Topic, data: &[u8]) -> u64 {
        self.count += 1;
        self.events.put(Event::Message {
            id: [self.count; 20],
            topic,
            fork: Fork::Gloas,
            from: 1,
            data: data.to_vec(),
        });
        milliseconds()
    }

    pub(super) fn send_columns(&mut self, made: &Made) -> u64 {
        let mut last = 0;
        for (subnet, data) in &made.columns {
            last = self.send(Topic::Column(*subnet), data);
        }
        last
    }

    /// When the node said something of a block, waiting up to so long for it.
    pub(super) fn wait_for(&self, topic: &str, root: &Root, most: u64) -> Option<u64> {
        let end = milliseconds() + most;
        loop {
            let found = self.when(topic, root);
            if found.is_some() || milliseconds() >= end {
                return found;
            }
            pause(5);
        }
    }

    fn when(&self, topic: &str, root: &Root) -> Option<u64> {
        let heard = self.heard.lock().unwrap();
        let found = heard
            .iter()
            .find(|heard| heard.topic == topic && heard.root == *root);
        found.map(|heard| heard.at)
    }

    /// Another node comes that is where this one is, so this one joins the gossip.
    pub(super) fn join(&self) {
        let status = StatusV2 {
            fork_digest: [0; 4],
            finalized_root: [0; 32],
            finalized_epoch: 0,
            head_root: [0; 32],
            head_slot: 0,
            earliest_available_slot: 0,
        };
        self.events.put(Event::Status(1, status, Vec::new()));
        pause(100);
    }

    /// When the execution client was handed each payload, and when it answered.
    fn handed(&self) -> Vec<(u64, u64)> {
        self.client.payloads.lock().unwrap().clone()
    }

    /// The same, waiting up to so long for the first one.
    fn wait_for_handed(&self, most: u64) -> Vec<(u64, u64)> {
        let end = milliseconds() + most;
        while self.handed().is_empty() && milliseconds() < end {
            pause(5);
        }
        self.handed()
    }

    /// Copies the node's data as it is now on the disk, which is what a kill would leave.
    fn copy_data(&self, to: &Path) {
        copy_all(&self.folder.join("data"), &to.join("data"));
    }

    /// Asks the node's Beacon API something small. Gives when the answer came.
    fn ask(&self) -> u64 {
        assert!(self.has("/eth/v1/node/version"));
        milliseconds()
    }

    /// Whether the node's Beacon API has something.
    fn has(&self, path: &str) -> bool {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = Vec::new();
        let mut buffer = vec![0; 4096];
        while !answer.windows(4).any(|end| end == b"\r\n\r\n") {
            let count = stream.read(&mut buffer).unwrap();
            assert!(count > 0);
            answer.extend_from_slice(&buffer[..count]);
        }
        answer.starts_with(b"HTTP/1.1 200")
    }

    /// The weight of a block in the node's fork choice, as its Beacon API gives it.
    fn weight(&self, root: &Root) -> u64 {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let request = "GET /eth/v1/debug/fork_choice HTTP/1.1\r\nHost: localhost\r\n\
                       Connection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        let start = answer.windows(4).position(|end| end == b"\r\n\r\n");
        let answer = json::parse(&answer[start.unwrap() + 4..]).unwrap();
        let Some(Json::List(nodes)) = answer.get("fork_choice_nodes") else {
            panic!("no nodes");
        };
        let hash = json::to_hex(root);
        let node = nodes
            .iter()
            .find(|node| node.get("block_root").unwrap().text() == Some(&hash));
        let weight = node.expect("the block isn't there").get("weight").unwrap();
        weight.text().unwrap().parse().unwrap()
    }

    /// The votes of all validators of a slot for the maker's head, each by itself, with their
    /// subnets.
    pub(super) fn votes(&mut self, slot: u64) -> Vec<(u64, Vec<u8>)> {
        let data = self.maker.api(|api| api.vote_data(slot, 0)).unwrap();
        let store = &mut self.maker.node.store;
        let place = store.find(&data.beacon_block_root).unwrap();
        let s = store.s.at(Fork::Gloas);
        let mut state = store.state(place).unwrap().clone();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        let version = s.version_of(Fork::Gloas);
        let validators_root = step.state.genesis_validators_root;
        let domain = signing::domain(&s, DOMAIN_BEACON_ATTESTER, version, validators_root);
        let signed = signing::signing_root(&s, &data, &domain);
        let committees = step.committees(data.target.epoch).unwrap();
        let mut votes = Vec::new();
        for index in 0..committees.per_slot {
            let subnet = committees.per_slot * (slot % s.slots_per_epoch) + index;
            for member in committees.get(&s, slot, index) {
                let mut vote = SingleAttestation::zero(&s);
                vote.committee_index = index;
                vote.attester_index = u64::from(*member);
                vote.data = data;
                vote.signature = key(vote.attester_index).sign(&signed).to_bytes();
                votes.push((subnet, encode(&s, &vote)));
            }
        }
        votes
    }
}

/// Votes that came one by one, without an aggregate and without a block that has them, count
/// from the next slot on, and later ones at once. From Izar on, a node hears of the newest votes
/// in no other way.
#[test]
fn single_votes_count_in_the_next_slot() {
    let (folder, _) = run("votes", Mood::Well, |feed| {
        feed.join();
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        assert!(feed.wait_for("block", &made.root, 2000).is_some());
        let votes = feed.votes(slot);
        let (late, early) = votes.split_first().unwrap();
        assert!(!early.is_empty());
        for (subnet, vote) in early {
            feed.send(Topic::Vote(*subnet), vote);
        }
        let start = feed.maker.node.store.genesis_time_ms + (slot + 1) * SLOT_MS;
        while milliseconds() < start + SLOT_MS / 8 {
            pause(5);
        }
        // The block has no boost any more, so this is just what the votes weigh.
        let each = 32_000_000_000;
        assert_eq!(feed.weight(&made.root), early.len() as u64 * each);
        feed.send(Topic::Vote(late.0), &late.1);
        pause(SLOT_MS / 4);
        assert_eq!(feed.weight(&made.root), votes.len() as u64 * each);
        assert!(milliseconds() < start + SLOT_MS, "too slow to tell");
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Listens to the node's events until it stops.
fn listen(port: u16, heard: &Mutex<Vec<Heard>>) {
    let mut stream = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(_) => pause(5),
        }
    };
    let request = format!(
        "GET /eth/v1/events?topics={TOPICS} HTTP/1.1\r\nHost: localhost\r\n\
         Accept: text/event-stream\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    while let Ok(count) = stream.read(&mut buffer) {
        if count == 0 {
            return;
        }
        let at = milliseconds();
        bytes.extend_from_slice(&buffer[..count]);
        while let Some(end) = bytes.windows(2).position(|pair| pair == b"\n\n") {
            let text = String::from_utf8_lossy(&bytes[..end]).into_owned();
            bytes.drain(..end + 2);
            let (mut topic, mut data) = (None, None);
            for line in text.lines() {
                topic = line.strip_prefix("event: ").map(str::to_string).or(topic);
                data = line.strip_prefix("data: ").map(str::to_string).or(data);
            }
            let (Some(topic), Some(data)) = (topic, data) else {
                continue;
            };
            let data = json::parse(data.as_bytes()).unwrap();
            let root = data.get("block_root").or(data.get("block")).unwrap();
            let root = json::hex(root.text().unwrap()).unwrap().try_into().unwrap();
            heard.lock().unwrap().push(Heard { topic, root, at });
        }
    }
}

/// The rules of both nodes: Gloas begins in the second epoch.
pub(super) fn rules() -> Spec {
    let mut spec = Spec::minimal(Fork::Fulu);
    spec.slot_duration_ms = SLOT_MS;
    for fork in FORKS {
        spec.epochs[fork.index()] = match fork {
            Fork::Gloas => 1,
            fork if fork > Fork::Gloas => FAR_FUTURE,
            _ => 0,
        };
    }
    spec
}

/// What both nodes start from.
pub(super) struct Stage {
    pub(super) spec: Spec,
    /// Changes the genesis before they read it.
    pub(super) change: fn(&mut BeaconState),
    /// Changes each before it begins.
    pub(super) ready: fn(&mut Node),
}

impl Stage {
    fn plain() -> Stage {
        Stage {
            spec: rules(),
            change: |_| {},
            ready: |_| {},
        }
    }
}

/// The maker's KZG setup, and its blob with the commitment and the proofs, as JSON has them. This
/// takes a while on a busy machine, so it is made before the chain's time begins.
struct Baked {
    setup: Setup,
    blob: (String, String, Vec<String>),
}

fn bake() -> Baked {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    let setup = Setup::from_json_text(text, true).unwrap();
    let blob = vec![0; 131_072];
    let commitment = setup.blob_to_kzg_commitment(&blob).unwrap();
    let prover = CellProver::new(&setup);
    let (_, proofs) = prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap();
    let proofs: Vec<String> = proofs.iter().map(|proof| json::to_hex(proof)).collect();
    let blob = (json::to_hex(&blob), json::to_hex(&commitment), proofs);
    Baked { setup, blob }
}

/// The maker, a node with validators and an execution client that builds payloads with a
/// blob each. It is ready once Gloas has begun.
fn with_maker(
    spec: &Spec,
    folder: &Path,
    times: Genesis,
    ready: fn(&mut Node),
    baked: Baked,
    act: impl FnOnce(&mut Maker),
) {
    let building = Arc::new(Mutex::new(Building {
        spec: spec.clone(),
        order: None,
        asked: Vec::new(),
        reject_payload: false,
        blob: baked.blob,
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
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    std::fs::write(path("jwt.hex"), "11".repeat(32)).unwrap();
    let (data, jwt, file) = (path("maker"), path("jwt.hex"), path("genesis.ssz"));
    let settings = Settings {
        spec,
        folder: &data,
        start: "",
        engine: Some((&url, &jwt)),
        threads: 1,
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let mut node = open(&settings, times, Origin::File(&file)).unwrap();
    ready(&mut node);
    let orders = Queue::new();
    let mut maker = Maker {
        node,
        seen: Seen::new(),
        desk: Desk::new(),
        setup: baked.setup,
        published: orders.other_end(),
        orders,
        held: Pool::new(0),
    };
    maker.wait_for(FIRST);
    // On a slow machine, a test may get to a slot of any of the validators.
    let everyone: Vec<(u64, [u8; 20])> = (0..64).map(|index| (index, [7; 20])).collect();
    assert_eq!(maker.api(|api| api.prepare(&everyone)), Ok(()));
    act(&mut maker);
}

/// Runs the node under test, whose execution client is in a mood, as `feed` hands it
/// messages. It stops once `feed` is over. Gives the folder with its data, and the network's
/// genesis.
fn run(name: &str, mood: Mood, feed: impl FnOnce(&mut Feed) + Send) -> (PathBuf, Genesis) {
    run_on(name, mood, true, &Stage::plain(), feed)
}

/// Lets the disk take what the node saves once this goes.
struct Freed<'a>(&'a AtomicBool);

impl Drop for Freed<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The same. If the disk isn't there, the node can't save anything until `feed` says that it is.
fn run_with(
    name: &str,
    mood: Mood,
    has_disk: bool,
    feed: impl FnOnce(&mut Feed) + Send,
) -> (PathBuf, Genesis) {
    run_on(name, mood, has_disk, &Stage::plain(), feed)
}

/// The same, from another start.
pub(super) fn run_on(
    name: &str,
    mood: Mood,
    has_disk: bool,
    stage: &Stage,
    feed: impl FnOnce(&mut Feed) + Send,
) -> (PathBuf, Genesis) {
    let spec = &stage.spec;
    let folder = std::env::temp_dir().join(format!("arrival-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    // Time runs from the genesis on, so what takes long comes before.
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    let setup = Arc::new(Setup::from_json_text(text, true).unwrap());
    let baked = bake();
    let mut state = genesis(spec);
    (stage.change)(&mut state);
    std::fs::write(folder.join("genesis.ssz"), encode(spec, &state)).unwrap();
    let times = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let client = Client::new(&format!("arrival-{name}"));
    client.be(mood);
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    let (data, file) = (path("data"), path("genesis.ssz"));
    let settings = Settings {
        spec,
        folder: &data,
        start: "",
        engine: Some((&client.url, &client.secret)),
        threads: 2,
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let mut node = open(&settings, times, Origin::File(&file)).unwrap();
    (stage.ready)(&mut node);
    let port = free_port();
    let bell = Bell::new();
    let server = Server::new("127.0.0.1", Some(port), None, None, &bell).unwrap();
    let identity = Identity {
        peer_id: String::new(),
        enr: "enr:-made-up".to_string(),
        p2p_addresses: Vec::new(),
        discovery_addresses: Vec::new(),
        metadata: MetaData {
            sequence_number: 0,
            attestation_subnets: [0; 8],
            sync_subnets: 0,
            custody_group_count: 4,
        },
    };
    let (reception, front) = Reception::new(server, &bell, spec, Json::Null, identity);
    let watcher = node.watcher();
    let fetcher = node.fetcher(&setup);
    let executor = node.executor();
    let (saver, saving) = Saver::new(node.database.files());
    let (events, orders) = (Queue::new(), Queue::new());
    let (splitter, splitting) = Splitter::new(Arc::clone(&setup), 2, orders.other_end());
    let (end, made_with) = (splitting.other_end(), Arc::clone(&setup));
    let mut chain = Chain::new(
        node,
        Some(front),
        setup,
        Share {
            checked: CHECKED.to_vec(),
            kept: vec![KEPT],
        },
        0,
        events.other_end(),
        orders.other_end(),
    );
    let heard = Mutex::new(Vec::new());
    let disk = AtomicBool::new(has_disk);
    std::thread::scope(|scope| {
        if let Some((fetcher, fetching)) = fetcher {
            chain.set_fetching(Some(fetching));
            scope.spawn(move || fetcher.run());
        }
        if let Some(watcher) = watcher {
            scope.spawn(move || watcher.run());
        }
        if let Some((executor, executing)) = executor {
            chain.set_executing(Some(executing));
            scope.spawn(move || executor.run());
        }
        chain.set_saving(Some(saving));
        chain.set_splitting(Some(splitting));
        scope.spawn(move || splitter.run());
        scope.spawn(move || reception.run());
        let disk = &disk;
        scope.spawn(move || {
            while !disk.load(Ordering::SeqCst) {
                pause(5);
            }
            saver.run();
        });
        scope.spawn(|| listen(port, &heard));
        let (heard, client, folder) = (&heard, &client, &folder);
        scope.spawn(move || {
            // Also if `feed` fails, so that the test ends.
            let _end = Freed(disk);
            with_maker(spec, folder, times, stage.ready, baked, |maker| {
                let mut fed = Feed {
                    maker,
                    events: &events,
                    heard,
                    client,
                    port,
                    folder,
                    disk,
                    splitting: end,
                    setup: made_with,
                    count: 0,
                };
                feed(&mut fed);
            });
            drop(events);
        });
        assert_eq!(chain.run(), Err("the network has stopped".to_string()));
        drop(orders);
    });
    (folder, times)
}

/// Copies a folder with all in it, as far as it is there. Files can go meanwhile.
fn copy_all(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let target = to.join(entry.file_name());
        if path.is_dir() {
            copy_all(&path, &target);
        } else {
            let _ = std::fs::copy(&path, &target);
        }
    }
}

/// The node's data, as it would find it after a restart without its execution client.
fn reopen(folder: &Path, times: Genesis, act: impl FnOnce(&mut Node)) {
    let spec = rules();
    let data = folder.join("data");
    let settings = Settings {
        spec: &spec,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads: 1,
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let mut node = open(&settings, times, Origin::Folder).unwrap();
    node.tick();
    act(&mut node);
}

/// The disk takes nothing for a while. The node says that a block and its payload are here all
/// the same, and has them for whoever asks. It adds the payload once it is saved.
#[test]
fn a_slow_disk_holds_up_no_news() {
    let mut root = None;
    let (folder, times) = run_with("disk", Mood::Well, false, |feed| {
        feed.join();
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        let available = feed.wait_for("execution_payload_available", &made.root, 2000);
        assert!(feed.when("block", &made.root).unwrap() <= available.unwrap());
        let hash = json::to_hex(&made.root);
        for path in [
            format!("/eth/v2/beacon/blocks/{hash}"),
            format!("/eth/v2/beacon/blocks/{slot}"),
            format!("/eth/v1/beacon/execution_payload_envelopes/{hash}"),
        ] {
            assert!(feed.has(&path), "{path}");
        }
        pause(300);
        assert!(feed.when("execution_payload", &made.root).is_none());
        let kept = feed.folder.join("data/blocks");
        assert_eq!(std::fs::read_dir(&kept).unwrap().count(), 0);
        feed.disk.store(true, Ordering::SeqCst);
        let added = feed.wait_for("execution_payload", &made.root, 2000);
        assert!(added.is_some());
        root = Some(made.root);
    });
    reopen(&folder, times, |node| {
        assert_eq!(Some(node.head), root);
        assert!(node.database.envelope(&node.head).unwrap().is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A node that catches up isn't in the gossip yet. It adds block after block with their
/// payloads, though the disk has taken nothing, and later all of them are there.
#[test]
fn a_node_that_catches_up_does_not_wait_for_the_disk() {
    let mut roots = Vec::new();
    let (folder, times) = run_with("behind", Mood::Well, false, |feed| {
        let first = feed.next_slot();
        for slot in first..first + 3 {
            let made = feed.make(slot);
            feed.send(Topic::Block, &made.block);
            feed.send(Topic::Payload, &made.payload);
            feed.send_columns(&made);
            let added = feed.wait_for("execution_payload", &made.root, 2000);
            assert!(added.is_some());
            roots.push(made.root);
        }
        let kept = feed.folder.join("data/blocks");
        assert_eq!(std::fs::read_dir(&kept).unwrap().count(), 0);
        feed.disk.store(true, Ordering::SeqCst);
        pause(500);
    });
    reopen(&folder, times, |node| {
        assert_eq!(Some(&node.head), roots.last());
        for root in &roots {
            assert!(node.database.envelope(root).unwrap().is_some());
            let place = node.store.find(root).unwrap();
            assert!(node.store.has_payload(place));
        }
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The execution client looks at the payload while its columns are still on their way, and
/// the node goes on meanwhile. It says that the payload is there once its columns are, and
/// adds it once the execution client has answered, too.
/// A column whose block isn't here waits for it, but not one that no block could have. Anyone
/// can make one up with thousands of cells, of megabytes, and hundreds of them would wait.
#[test]
fn columns_that_cannot_be_whole_do_not_wait() {
    let s = rules().at(Fork::Gloas);
    let slot = s.slots_per_epoch * s.epochs[Fork::Gloas.index()];
    let most = s.max_blobs(slot / s.slots_per_epoch) as usize;
    let column = |cells: usize, proofs: usize| {
        let mut sidecar = DataColumnSidecar::zero(&s);
        sidecar.column = Seq::new(vec![Seq::new(vec![0; 2048]); cells]);
        sidecar.kzg_proofs = Seq::new(vec![[0; 48]; proofs]);
        sidecar
    };
    let huge = column(4096, 4096);
    assert!(encode(&s, &huge).len() > 8 << 20);
    assert!(!may_be_whole(&s, slot, &huge));
    assert!(may_be_whole(&s, slot, &column(most, most)));
    assert!(!may_be_whole(&s, slot, &column(most + 1, most + 1)));
    assert!(!may_be_whole(&s, slot, &column(1, 2)) && !may_be_whole(&s, slot, &column(0, 0)));
}

#[test]
fn columns_come_last() {
    let mut root = None;
    let (folder, times) = run("last", Mood::Slow(800), |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        pause(300);
        assert!(
            feed.when("execution_payload_available", &made.root)
                .is_none()
        );
        let last = feed.send_columns(&made);
        let available = feed.wait_for("execution_payload_available", &made.root, 2000);
        let answer = feed.ask();
        let added = feed.wait_for("execution_payload", &made.root, 3000);
        let (available, added) = (available.unwrap(), added.unwrap());
        assert!(feed.when("block", &made.root).unwrap() <= available);
        let handed = feed.handed();
        assert_eq!(handed.len(), 1);
        let (began, answered) = handed[0];
        assert!(began < last, "{began} {last}");
        assert!(last <= available && available < answered && answered <= added);
        assert!(answer < answered);
        root = Some(made.root);
    });
    reopen(&folder, times, |node| {
        assert_eq!(Some(node.head), root);
        assert!(node.database.envelope(&node.head).unwrap().is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A payload that comes before its block waits for it, and is checked as the gossip would
/// once it is there. Then the execution client looks at it, while the columns are still to
/// come.
#[test]
fn a_payload_comes_before_its_block() {
    let (folder, times) = run("before", Mood::Well, |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Payload, &made.payload);
        pause(200);
        feed.send(Topic::Block, &made.block);
        // A machine with much else to do can take a while.
        let handed = feed.wait_for_handed(2000);
        assert_eq!(handed.len(), 1);
        assert!(feed.when("block", &made.root).is_some());
        assert!(
            feed.when("execution_payload_available", &made.root)
                .is_none()
        );
        let last = feed.send_columns(&made);
        // Both can be in the same millisecond.
        assert!(handed[0].1 <= last);
        let available = feed.wait_for("execution_payload_available", &made.root, 2000);
        let added = feed.wait_for("execution_payload", &made.root, 2000);
        assert!(last <= available.unwrap() && available <= added);
        assert_eq!(feed.handed().len(), 1);
    });
    reopen(&folder, times, |node| {
        assert!(node.database.envelope(&node.head).unwrap().is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Columns that came before their block find a place, however many a few nodes have made up.
#[test]
fn columns_come_after_many_made_up_ones() {
    let (folder, _) = run("strange", Mood::Well, |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        let s = feed.maker.node.spec_at(slot);
        for from in 2..=6 {
            for number in 0..200 {
                let (subnet, data) = &made.columns[number % 2];
                let mut sidecar = DataColumnSidecar::read(&s, data).unwrap();
                sidecar.beacon_block_root = [from as u8; 32];
                sidecar.beacon_block_root[0] = number as u8;
                feed.events.put(Event::Message {
                    id: [255; 20],
                    topic: Topic::Column(*subnet),
                    fork: Fork::Gloas,
                    from,
                    data: encode(&s, &sidecar),
                });
            }
        }
        pause(200);
        feed.send_columns(&made);
        pause(200);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        let available = feed.wait_for("execution_payload_available", &made.root, 2000);
        assert!(available.is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The validators hear of a payload that the execution client then finds invalid. It isn't
/// added, its envelope is removed, and a block that builds on it isn't added either.
#[test]
fn an_invalid_payload_that_was_announced() {
    let mut roots = Vec::new();
    let (folder, times) = run("invalid", Mood::Refusing(400), |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        assert!(
            feed.wait_for("execution_payload_available", &made.root, 2000)
                .is_some()
        );
        assert!(feed.handed().is_empty());
        pause(700);
        assert_eq!(feed.handed().len(), 1);
        assert!(feed.when("execution_payload", &made.root).is_none());
        // The maker's execution client found it valid, so the next block builds on it.
        let slot = feed.next_slot();
        let next = feed.make(slot);
        feed.send(Topic::Block, &next.block);
        pause(500);
        assert!(feed.when("block", &next.root).is_none());
        roots = vec![made.root, next.root];
    });
    reopen(&folder, times, |node| {
        assert_eq!(node.head, roots[0]);
        assert!(node.database.envelope(&roots[0]).unwrap().is_none());
        assert!(node.store.find(&roots[1]).is_none());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The execution client goes away after the block came. The payload is said to be there
/// all the same, and added once the client is back.
#[test]
fn the_execution_client_goes_away_meanwhile() {
    let (folder, times) = run("away", Mood::Well, |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        assert!(feed.wait_for("block", &made.root, 1000).is_some());
        feed.client.be(Mood::Gone);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        assert!(
            feed.wait_for("execution_payload_available", &made.root, 2000)
                .is_some()
        );
        pause(1000);
        assert!(feed.when("execution_payload", &made.root).is_none());
        let back = milliseconds();
        feed.client.be(Mood::Well);
        let added = feed.wait_for("execution_payload", &made.root, 8000);
        assert!(added.unwrap() > back);
        assert_eq!(feed.handed().len(), 1);
    });
    reopen(&folder, times, |node| {
        assert!(node.database.envelope(&node.head).unwrap().is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The next block builds on a payload that the execution client is still looking at. It waits
/// for that, and the payloads are handed over in their order.
#[test]
fn a_block_waits_for_the_payload_before_it() {
    let (folder, times) = run("order", Mood::Slow(2500), |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        assert!(
            feed.wait_for("execution_payload_available", &made.root, 2000)
                .is_some()
        );
        let next = feed.make(slot + 1);
        feed.send(Topic::Block, &next.block);
        feed.send(Topic::Payload, &next.payload);
        feed.send_columns(&next);
        let added = feed
            .wait_for("execution_payload", &made.root, 4000)
            .unwrap();
        let block = feed.wait_for("block", &next.root, 2000).unwrap();
        let handed = feed.handed();
        assert!(handed[0].1 <= added && added <= block);
        assert!(
            feed.wait_for("execution_payload", &next.root, 4000)
                .is_some()
        );
        let handed = feed.handed();
        assert_eq!(handed.len(), 2);
        assert!(handed[0].1 <= handed[1].0);
    });
    reopen(&folder, times, |node| {
        let place = node.store.find(&node.head).unwrap();
        assert!(node.database.envelope(&node.head).unwrap().is_some());
        let parent = node.store.entries[place].parent_root;
        assert!(node.database.envelope(&parent).unwrap().is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A kill right after the news of a block and its payload can lose them, since the disk is slower
/// than the news. The node then starts from what it had before. What it has added outlasts a kill:
/// it saves a payload with its columns before it adds it. A copy of the folder at those times is
/// what a kill would leave.
#[test]
fn a_kill_before_and_after_a_payload_is_saved() {
    let killed = |name: &str| {
        let folder = std::env::temp_dir().join(format!("arrival-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder
    };
    let (after_news, after_adding) = (killed("after-news"), killed("after-adding"));
    let mut root = None;
    let (folder, times) = run_with("kill", Mood::Slow(300), false, |feed| {
        feed.join();
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        let available = feed.wait_for("execution_payload_available", &made.root, 2000);
        assert!(available.is_some());
        feed.copy_data(&after_news);
        pause(600);
        assert_eq!(feed.handed().len(), 1);
        assert!(feed.when("execution_payload", &made.root).is_none());
        feed.disk.store(true, Ordering::SeqCst);
        let added = feed.wait_for("execution_payload", &made.root, 3000);
        assert!(added.is_some());
        feed.copy_data(&after_adding);
        root = Some(made.root);
    });
    let root = root.unwrap();
    reopen(&after_news, times, |node| {
        assert_eq!(node.head, node.anchor.root);
        assert!(node.store.find(&root).is_none());
        assert!(node.database.block(&root).unwrap().is_none());
        assert!(node.database.envelope(&root).unwrap().is_none());
    });
    reopen(&after_adding, times, |node| {
        assert!(node.database.block(&root).unwrap().is_some());
        assert!(node.database.envelope(&root).unwrap().is_some());
        // Of the columns that it has checked, only the one that it keeps is saved.
        assert_eq!(node.database.index().columns(&root, &CHECKED), [KEPT]);
        assert!(node.database.column(&root, KEPT).unwrap().is_some());
        let place = node.store.find(&root).unwrap();
        assert!(node.store.has_payload(place));
    });
    for folder in [folder, after_news, after_adding] {
        std::fs::remove_dir_all(&folder).unwrap();
    }
}

/// A payload that the execution client finds invalid before its columns are here is never
/// said to be there.
#[test]
fn an_invalid_payload_before_its_columns() {
    let (folder, _) = run("refused", Mood::Refusing(0), |feed| {
        let slot = feed.next_slot();
        let made = feed.make(slot);
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        pause(300);
        assert_eq!(feed.handed().len(), 1);
        feed.send_columns(&made);
        pause(500);
        assert!(
            feed.when("execution_payload_available", &made.root)
                .is_none()
        );
        assert!(feed.when("execution_payload", &made.root).is_none());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// While the disk has too much left to do, a node that catches up adds no more blocks.
#[test]
fn unsaved_blocks_are_limited() {
    let folder = std::env::temp_dir().join(format!("arrival-limit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let database = Database::open(folder.to_str().unwrap(), [1; 32])
        .unwrap()
        .database;
    let (saver, mut saving) = Saver::new(database.files());
    let mut given = 0u8;
    while !saving.is_behind() {
        given += 1;
        assert!(given < 100);
        let record = Record::envelope(given as u64, [given; 32], vec![given; 70]);
        saving.give(Job {
            records: Arc::new(vec![record]),
            removals: Vec::new(),
            after: After::Block,
            start: None,
        });
    }
    std::thread::scope(|scope| {
        scope.spawn(|| saver.run());
        let mut done = 0;
        for _ in 0..500 {
            done += saving.take().len();
            if done == given as usize {
                break;
            }
            pause(10);
        }
        assert_eq!(done, given as usize);
        assert!(!saving.is_behind());
        drop(saving);
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The thread that writes to the disk also turns a final state into bytes, in its turn.
#[test]
fn another_thread_writes_the_state_to_start_from() {
    let folder = std::env::temp_dir().join(format!("arrival-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let s = rules().at(Fork::Phase0);
    let mut state = BeaconState::zero(&s);
    state.slot = 9;
    let bytes = encode(&s, &state);
    let place = store::Place {
        slot: 9,
        root: [7; 32],
    };
    let mut database = Database::open(folder.to_str().unwrap(), [1; 32])
        .unwrap()
        .database;
    let (saver, mut saving) = Saver::new(database.files());
    let mut give = |number: u8, start| {
        let record = Record::envelope(number as u64, [number; 32], vec![number; 70]);
        saving.give(Job {
            records: Arc::new(vec![record]),
            removals: Vec::new(),
            after: After::Block,
            start,
        });
    };
    give(1, None);
    give(2, Some(Box::new(Start::new(place, s, state))));
    give(3, None);
    std::thread::scope(|scope| {
        scope.spawn(|| saver.run());
        let mut done = Vec::new();
        for _ in 0..500 {
            done.append(&mut saving.take());
            if done.len() == 3 {
                break;
            }
            pause(10);
        }
        assert_eq!(done.len(), 3);
        assert!(done.iter().all(|saved| saved.trouble.is_none()));
        assert!(matches!(done[1].after, After::Start(saved) if saved == place));
        for saved in &done {
            database.learn_records(&saved.records);
        }
        drop(saving);
    });
    assert!(database.index().has_state(&place));
    let name = Record::state(place.root, bytes.clone()).unwrap().name;
    let saved = std::fs::read(folder.join(name.path())).unwrap();
    assert_eq!(Record::read(&name, saved).unwrap().content, bytes);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// What a node's thread has to do for a payload of its own.
fn split(maker: &Maker, slot: u64, root: Root) -> Split {
    Split {
        s: maker.node.spec_at(slot),
        epoch: maker.node.store.epoch_of(slot),
        place: Place { slot, root },
        signed: None,
        bundle: maker.desk.draft(&root).unwrap().blobs.clone(),
        cells: None,
        kept: CHECKED.to_vec(),
    }
}

/// A node with validators publishes a payload at once, and its columns come from another thread.
/// Meanwhile it goes on. Other nodes take these columns.
#[test]
fn own_columns_hold_up_no_answers() {
    let (folder, _) = run("own", Mood::Well, |feed| {
        let orders = feed.maker.published.other_end();
        let (mut splitter, splitting) = Splitter::new(Arc::clone(&feed.setup), 2, orders);
        feed.maker.desk.splitting = Some(splitting);
        let slot = feed.next_slot();
        feed.wait_until(slot);
        let (root, signed, envelope) = feed.maker.propose(slot);
        let block = encode(&feed.maker.node.spec_at(slot), &signed);
        let own = feed.maker.envelope(slot, envelope);
        let taken = feed.maker.api(|api| api.take_envelope(own, Level::Gossip));
        assert_eq!(taken, Ok(true));
        let mut payload = None;
        for order in feed.maker.published.take() {
            match order {
                Order::Publish {
                    topic: Topic::Payload,
                    data,
                    ..
                } => payload = Some(data),
                Order::Publish { topic, .. } => assert!(!matches!(topic, Topic::Column(_))),
                _ => {}
            }
        }
        let own = feed.maker.desk.payloads.pop().unwrap();
        assert!(own.root == root && own.columns.is_empty());
        let vote = |feed: &mut Feed| feed.maker.api(|api| api.payload_data(slot));
        let data = vote(feed).unwrap().unwrap();
        assert!(data.payload_present && !data.blob_data_available);

        splitter.work();
        let mut columns = Vec::new();
        for order in feed.maker.published.take() {
            if let Order::Publish {
                topic: Topic::Column(subnet),
                data,
                ..
            } = order
            {
                assert_eq!(subnet, columns.len() as u64);
                columns.push((subnet, data));
            }
        }
        assert_eq!(columns.len(), 128);
        columns.retain(|column| CHECKED.contains(&column.0));
        let done = feed.maker.desk.splitting.as_ref().unwrap().take();
        assert_eq!(done.len(), 1);
        assert!(done[0].root == root && done[0].kept == columns);

        let payload = payload.unwrap();
        let made = Made {
            root,
            block,
            payload,
            columns,
        };
        feed.send(Topic::Block, &made.block);
        feed.send(Topic::Payload, &made.payload);
        feed.send_columns(&made);
        let available = feed.wait_for("execution_payload_available", &made.root, 2000);
        assert!(available.is_some());
    });
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The node says that its own payload is there once its thread has made the columns.
#[test]
fn own_columns_come_last() {
    let (folder, _) = run("own-last", Mood::Well, |feed| {
        for is_early in [true, false] {
            let slot = feed.next_slot();
            let made = feed.make(slot);
            feed.send(Topic::Block, &made.block);
            feed.send(Topic::Payload, &made.payload);
            pause(200);
            let topic = "execution_payload_available";
            assert!(feed.when(topic, &made.root).is_none());
            // Cells aren't computed again if they were before the block was signed, or when the
            // blobs were proved.
            let mut split = split(feed.maker, slot, made.root);
            if is_early {
                feed.splitting.begin(made.root, &split.bundle.blobs);
            } else {
                split.cells = cells_of(&feed.setup, &split.bundle.blobs, 1);
            }
            split.bundle.blobs.clear();
            feed.splitting.publish(split);
            assert!(feed.wait_for(topic, &made.root, 2000).is_some());
            assert!(
                feed.wait_for("execution_payload", &made.root, 2000)
                    .is_some()
            );
        }
    });
    std::fs::remove_dir_all(&folder).unwrap();
}
