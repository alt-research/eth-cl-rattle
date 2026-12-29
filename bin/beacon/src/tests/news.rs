// What the chain's thread does first, and how it judges many columns at once.

use super::execution::Client;
use super::gloas::{genesis, key};
use crate::chain::Chain;
use crate::clock::{milliseconds, pause};
use crate::network::{Event, Order, Share};
use crate::news::{GATHER, MOST_SIGNATURES, News};
use crate::node::{Origin, Settings, open};
use crate::prover::Prover;
use crate::queue::{Bell, Queue};
use crate::telling::Teller;
use beacon_api::{Topic as Subject, Topics};
use follow::Genesis;
use gossip::Topic;
use gossipsub::Verdict;
use json::to_hex;
use kzg::{CellProver, Setup};
use produce::column_sidecars;
use reqresp::{Request, StatusV2};
use std::sync::{Arc, Mutex};
use transition::constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_SYNC_COMMITTEE};
use transition::signing;
use types::network::{DataColumnSidecar, SyncCommitteeMessage};
use types::{
    BeaconState, FAR_FUTURE, FORKS, Fork, Pubkey, Root, SignedBeaconBlock, Spec, Ssz, encode,
};

pub fn message(id: u8, topic: Topic, data: Vec<u8>) -> Event {
    Event::Message {
        id: [id; 20],
        topic,
        fork: Fork::Fulu,
        from: 1,
        data,
    }
}

fn id_of(event: &Event) -> u8 {
    match event {
        Event::Message { id, .. } => id[0],
        Event::Gone(number) => *number as u8,
        _ => panic!("another event"),
    }
}

#[test]
fn blocks_and_payloads_go_first() {
    let mut news = News::new();
    assert!(news.is_empty());
    let topics = [
        Topic::Vote(3),
        Topic::Column(5),
        Topic::Block,
        Topic::SyncMessage(1),
        Topic::Column(6),
        Topic::Payload,
        Topic::Column(7),
        Topic::PayloadVote,
    ];
    let mut events = Vec::new();
    for (id, topic) in topics.into_iter().enumerate() {
        events.push(message(id as u8, topic, Vec::new()));
    }
    events.push(Event::Gone(8));
    news.add(events, 100);
    let ids = |events: &[Event]| events.iter().map(id_of).collect::<Vec<u8>>();
    assert_eq!(news.next_urgent().as_ref().map(id_of), Some(2));
    // What comes later goes behind all that is like it.
    let more = vec![
        message(9, Topic::Block, Vec::new()),
        message(10, Topic::Column(8), Vec::new()),
        message(11, Topic::Aggregate, Vec::new()),
    ];
    news.add(more, 105);
    assert_eq!(news.next_urgent().as_ref().map(id_of), Some(5));
    assert_eq!(news.next_urgent().as_ref().map(id_of), Some(9));
    assert!(news.next_urgent().is_none());
    assert_eq!(ids(&news.next_columns(2)), [1, 4]);
    assert_eq!(ids(&news.next_columns(9)), [6, 10]);
    assert!(news.next_columns(9).is_empty() && !news.is_empty());
    assert_eq!(ids(&news.next_votes(100 + GATHER)), [0, 3, 7, 11]);
    assert!(news.next_votes(1000).is_empty() && !news.has_only_urgent(1000));
    assert_eq!(news.next_other().as_ref().map(id_of), Some(8));
    assert!(news.next_other().is_none() && news.is_empty());
}

/// Votes that come soon after one another are checked together.
#[test]
fn votes_wait_for_others_for_a_moment() {
    let mut news = News::new();
    let vote = |id| message(id, Topic::Vote(0), Vec::new());
    assert!(news.votes_due().is_none() && news.can_wait(100));
    news.add(vec![vote(0)], 100);
    news.add(vec![vote(1)], 100 + GATHER - 1);
    assert_eq!(news.votes_due(), Some(100 + GATHER));
    let early = 100 + GATHER - 1;
    assert!(news.can_wait(early) && news.next_votes(early).is_empty() && !news.is_empty());
    assert!(!news.can_wait(100 + GATHER));
    assert_eq!(news.next_votes(100 + GATHER).len(), 2);
    assert!(news.is_empty() && news.votes_due().is_none());

    // Anything else goes on meanwhile.
    news.add(vec![vote(2), Event::Gone(3)], 200);
    assert!(!news.can_wait(200) && !news.has_only_urgent(200));
    assert_eq!(news.next_other().as_ref().map(id_of), Some(3));
    assert!(news.can_wait(200));
    // They don't wait if nothing more can come, or if the clock was set back.
    assert_eq!(news.next_votes(199 + GATHER).len(), 0);
    assert_eq!(news.next_votes(50).len(), 1);
    news.add(vec![vote(4)], 300);
    news.hurry();
    assert_eq!(news.next_votes(300).len(), 1);

    // As soon as there are enough, they are due. An aggregate has three signatures.
    let aggregates = MOST_SIGNATURES / 3 + 1;
    let all: Vec<Event> = (0..aggregates + 1)
        .map(|id| message(id as u8, Topic::Aggregate, Vec::new()))
        .collect();
    news.add(all, 400);
    assert_eq!(news.next_votes(400).len(), aggregates);
    // The last one is as old as those.
    assert!(news.next_votes(401).is_empty());
    assert_eq!(news.next_votes(400 + GATHER).len(), 1);
}

/// The verdicts among the orders to the network.
fn verdicts_in(orders: &[Order]) -> Vec<(u8, Verdict)> {
    let mut verdicts = Vec::new();
    for order in orders {
        if let Order::Verdict(id, verdict) = order {
            verdicts.push((id[0], *verdict));
        }
    }
    verdicts
}

/// What a chain of Fulu that has only its genesis says of messages, in the order in which it
/// decides. They are made from its rules, its state and the root of its block.
fn verdicts(
    name: &str,
    messages: impl FnOnce(&Spec, &BeaconState, Root, &Setup) -> Vec<Event>,
) -> Vec<(u8, Verdict)> {
    verdicts_in(&orders_of(name, None, messages, |_, _| {}))
}

/// The orders that a chain has given so far.
pub struct Seen {
    all: Arc<Mutex<Vec<Order>>>,
    more: Queue<Order>,
}

impl Seen {
    /// Calls `act` with each.
    pub fn each(&mut self, mut act: impl FnMut(&Order)) {
        let mut all = self.all.lock().unwrap();
        all.extend(self.more.take());
        for order in all.iter() {
            act(order);
        }
    }

    fn published(&mut self) -> usize {
        let mut count = 0;
        self.each(|order| count += usize::from(matches!(order, Order::Publish { .. })));
        count
    }
}

/// The same, but gives all orders. With an execution client, `watch` runs beside the chain, which
/// ends once that has ended. It can bring more messages, and look at the orders until then.
pub fn orders_of(
    name: &str,
    client: Option<&Client>,
    messages: impl FnOnce(&Spec, &BeaconState, Root, &Setup) -> Vec<Event>,
    watch: impl FnOnce(&Queue<Event>, &mut Seen) + Send + 'static,
) -> Vec<Order> {
    told_and_ordered(name, client, messages, watch).0
}

/// The same, with what a client of the Beacon API hears that wants to know of columns.
fn told_and_ordered(
    name: &str,
    client: Option<&Client>,
    messages: impl FnOnce(&Spec, &BeaconState, Root, &Setup) -> Vec<Event>,
    watch: impl FnOnce(&Queue<Event>, &mut Seen) + Send + 'static,
) -> (Vec<Order>, Vec<String>) {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    let state = genesis(&spec);
    let folder = std::env::temp_dir().join(format!("beacon-news-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    std::fs::write(path("genesis.ssz"), encode(&spec, &state)).unwrap();
    let (data, file) = (path("data"), path("genesis.ssz"));
    let settings = Settings {
        spec: &spec,
        folder: &data,
        start: "",
        engine: client.map(|client| (client.url.as_str(), client.secret.as_str())),
        threads: if client.is_some() { 4 } else { 1 },
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let times = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let node = open(&settings, times, Origin::File(&file)).unwrap();

    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    let setup = Arc::new(Setup::from_json_text(text, true).unwrap());
    let events = Queue::new();
    let orders = Queue::new();
    for event in messages(&spec, &state, node.anchor.root, &setup) {
        events.put(event);
    }
    let fetcher = node.fetcher(&setup);
    let (prover, proving) = Prover::new(Arc::clone(&setup), 4);
    let mut chain = Chain::new(
        node,
        None,
        setup,
        Share {
            checked: (0..64).collect(),
            kept: (0..32).collect(),
        },
        0,
        events.other_end(),
        orders.other_end(),
    );
    let (teller, audience) = Teller::new(&Bell::new());
    let mut wanted = Topics::default();
    wanted.add(Subject::DataColumnSidecar);
    audience.want(wanted);
    chain.set_teller(teller);
    let mut threads = Vec::new();
    if let Some((fetcher, fetching)) = fetcher {
        chain.set_fetching(Some(fetching));
        threads.push(std::thread::spawn(move || fetcher.run()));
        chain.set_proving(Some(proving));
        threads.push(std::thread::spawn(move || prover.run()));
    }
    let kept = Arc::new(Mutex::new(Vec::new()));
    let mut seen = Seen {
        all: Arc::clone(&kept),
        more: orders.other_end(),
    };
    threads.push(std::thread::spawn(move || watch(&events, &mut seen)));
    assert_eq!(chain.run(), Err("the network has stopped".to_string()));
    // The threads end with the chain.
    for thread in threads {
        thread.join().unwrap();
    }
    std::fs::remove_dir_all(&folder).unwrap();
    let mut all = std::mem::take(&mut *kept.lock().unwrap());
    all.extend(orders.take());
    let mut told = Vec::new();
    for event in audience.take().0 {
        told.push(String::from_utf8(event.as_bytes().to_vec()).unwrap());
    }
    (all, told)
}

/// A node joins the gossip once others are where it is, and leaves it when most of them are far
/// ahead, as after its computer slept.
#[test]
fn a_node_that_fell_behind_leaves_the_gossip() {
    let status = |peer: u64, slot: u64| {
        let status = StatusV2 {
            fork_digest: [1; 4],
            finalized_root: [0; 32],
            finalized_epoch: 0,
            head_root: [slot as u8; 32],
            head_slot: slot,
            earliest_available_slot: 0,
        };
        Event::Status(peer, status, Vec::new())
    };
    let orders = orders_of(
        "behind",
        None,
        |_, _, _, _| vec![status(1, 1000)],
        move |events, look| {
            pause(200);
            events.put(status(2, 0));
            events.put(status(3, 0));
            pause(200);
            events.put(status(2, 1000));
            pause(200);
            look.published();
        },
    );
    let mut follows = Vec::new();
    for order in &orders {
        if let Order::Follow(does) = order {
            follows.push(*does);
        }
    }
    assert_eq!(follows, [true, false]);
}

fn slot_now(spec: &Spec, state: &BeaconState) -> u64 {
    (milliseconds() - state.genesis_time * 1000) / spec.slot_duration_ms
}

/// What is signed for an object in the first epoch.
fn message_of<T: Ssz>(spec: &Spec, state: &BeaconState, purpose: [u8; 4], object: &T) -> Root {
    let version = spec.version_of(Fork::Fulu);
    let domain = signing::domain(spec, purpose, version, state.genesis_validators_root);
    signing::signing_root(spec, object, &domain)
}

/// A block with three blobs, and all of its columns. The other result is what an execution client
/// says that has the blobs.
pub fn block_with_blobs(
    spec: &Spec,
    state: &BeaconState,
    genesis: Root,
    setup: &Setup,
) -> (SignedBeaconBlock, Vec<DataColumnSidecar>, String) {
    let prover = CellProver::new(setup);
    let mut signed = SignedBeaconBlock::zero(spec);
    signed.message.slot = slot_now(spec, state);
    signed.message.parent_root = genesis;
    signed.message.body.execution_payload.timestamp =
        state.genesis_time + signed.message.slot * spec.slot_duration_ms / 1000;
    let mut items = Vec::new();
    let (mut cells, mut proofs) = (Vec::new(), Vec::new());
    for i in 0..3 {
        let mut blob = vec![0; 131_072];
        blob[1] = i;
        let commitment = setup.blob_to_kzg_commitment(&blob).unwrap();
        signed.message.body.blob_kzg_commitments.push(commitment);
        let (of_blob, more) = prover.compute_cells_and_kzg_proofs(setup, &blob).unwrap();
        cells.push(of_blob);
        let texts: Vec<String> = more
            .iter()
            .map(|proof| format!("\"{}\"", to_hex(proof)))
            .collect();
        items.push(format!(
            "{{\"blob\":\"{}\",\"proofs\":[{}]}}",
            to_hex(&blob),
            texts.join(",")
        ));
        proofs.extend(more);
    }
    let root = message_of(spec, state, DOMAIN_BEACON_PROPOSER, &signed.message);
    signed.signature = key(0).sign(&root).to_bytes();
    let sidecars = column_sidecars(spec, &signed, &cells, &proofs).unwrap();
    let answer = format!("\"result\":[{}]", items.join(","));
    (signed, sidecars, answer)
}

/// 40 columns of a block, some of which are wrong or came twice, between a vote and a block that
/// nobody can read.
fn columns(spec: &Spec, state: &BeaconState, genesis: Root, setup: &Setup) -> Vec<Event> {
    let (_, mut sidecars, _) = block_with_blobs(spec, state, genesis, setup);
    sidecars.truncate(40);
    let right = encode(spec, &sidecars[11]);
    // Proofs of other cells, though each is a point of the curve.
    for wrong in [5, 11, 36] {
        sidecars[wrong].kzg_proofs = sidecars[wrong + 1].kzg_proofs.clone();
    }

    let mut events = vec![message(100, Topic::Vote(0), vec![1])];
    for (i, sidecar) in sidecars.iter().enumerate() {
        let topic = Topic::Column(sidecar.index);
        events.push(message(i as u8, topic, encode(spec, sidecar)));
        if i == 11 {
            events.push(message(111, Topic::Column(11), right.clone()));
            events.push(message(112, Topic::Column(11), right.clone()));
        }
    }
    // On the wrong subnet.
    events.push(message(113, Topic::Column(12), right));
    events.push(message(101, Topic::Block, vec![1]));
    events
}

#[test]
fn columns_are_judged_together() {
    let mut wanted = vec![(101, Verdict::Reject)];
    let mut later = vec![(113, Verdict::Reject)];
    for i in 0..40 {
        let verdict = match i {
            5 | 11 | 36 => Verdict::Reject,
            _ => Verdict::Accept,
        };
        // The first 32 come before the vote.
        let list = if i < 30 { &mut wanted } else { &mut later };
        list.push((i, verdict));
        if i == 11 {
            list.push((111, Verdict::Accept));
            list.push((112, Verdict::Ignore));
        }
    }
    wanted.push((100, Verdict::Reject));
    wanted.extend(later);
    assert_eq!(verdicts("columns", columns), wanted);
}

/// Votes for the first block and messages of the sync committee, of which some are wrong or came
/// twice. Gives what is right to say of each.
fn votes(spec: &Spec, state: &BeaconState, genesis: Root) -> (Vec<Event>, Vec<(u8, Verdict)>) {
    let slot = slot_now(spec, state);
    let place = |pubkey: &Pubkey| {
        let all = state.validators.to_vec();
        all.iter().position(|v| v.pubkey == *pubkey).unwrap() as u64
    };
    let (mut events, mut wanted) = (Vec::new(), Vec::new());
    let mut add = |topic: Topic, data: Vec<u8>, verdict: Verdict| {
        let id = events.len() as u8;
        events.push(message(id, topic, data));
        wanted.push((id, verdict));
    };

    let members = &state.current_sync_committee.pubkeys;
    let part = members.len() / 4;
    let mut known = Vec::new();
    for (i, pubkey) in members.iter().enumerate() {
        let (index, subnet) = (place(pubkey), (i / part) as u64);
        let root = message_of(spec, state, DOMAIN_SYNC_COMMITTEE, &genesis);
        let mut signed = SyncCommitteeMessage::zero(spec);
        signed.slot = slot;
        signed.beacon_block_root = genesis;
        signed.validator_index = index;
        // Two signatures are of others, and would cancel out if they were only added up.
        let signer = match i {
            9 => place(&members[10]),
            10 => place(&members[9]),
            _ => index,
        };
        signed.signature = key(signer).sign(&root).to_bytes();
        let verdict = if signer != index {
            Verdict::Reject
        } else if known.contains(&(index, subnet)) {
            Verdict::Ignore
        } else {
            known.push((index, subnet));
            Verdict::Accept
        };
        add(Topic::SyncMessage(subnet), encode(spec, &signed), verdict);
        if i == 3 {
            // The same again, and on a wrong subnet.
            add(
                Topic::SyncMessage(subnet),
                encode(spec, &signed),
                Verdict::Ignore,
            );
            add(
                Topic::SyncMessage(4),
                encode(spec, &signed),
                Verdict::Reject,
            );
        }
    }
    let mut unreadable = SyncCommitteeMessage::zero(spec);
    unreadable.slot = slot;
    unreadable.validator_index = place(&members[0]);
    unreadable.signature = [7; 96];
    add(
        Topic::SyncMessage(1),
        encode(spec, &unreadable),
        Verdict::Reject,
    );
    (events, wanted)
}

#[test]
fn votes_are_judged_together() {
    let mut wanted = Vec::new();
    let mut verdicts = verdicts("votes", |spec, state, genesis, _| {
        let (events, right) = votes(spec, state, genesis);
        wanted = right;
        events
    });
    verdicts.sort_by_key(|(id, _)| *id);
    assert_eq!(verdicts, wanted);
}

#[test]
fn columns_come_from_the_execution_client() {
    let client = Client::new("blobs");
    *client.blobs.lock().unwrap() = Some(String::new());
    let columns = Arc::new(Mutex::new(Vec::new()));
    let (made, late) = (Arc::clone(&columns), Arc::clone(&columns));
    let mut place = (0, [0; 32]);
    let (orders, told) = told_and_ordered(
        "blobs",
        Some(&client),
        |spec, state, genesis, setup| {
            let (signed, sidecars, answer) = block_with_blobs(spec, state, genesis, setup);
            *client.blobs.lock().unwrap() = Some(answer);
            for sidecar in &sidecars {
                made.lock().unwrap().push(encode(spec, sidecar));
            }
            place = (signed.message.slot, signed.message.root(spec));
            // One has come before the block.
            vec![
                message(5, Topic::Column(5), encode(spec, &sidecars[5])),
                message(200, Topic::Block, encode(spec, &signed)),
            ]
        },
        move |events, seen| {
            let end = milliseconds() + 20_000;
            while seen.published() == 0 {
                assert!(milliseconds() < end, "the blobs don't come");
                pause(5);
            }
            // Now all come by gossip too, before the node has sent all of its own.
            let columns = late.lock().unwrap();
            for (index, data) in columns.iter().take(65).enumerate() {
                let topic = Topic::Column(index as u64);
                events.put(message(index as u8 + 100, topic, data.clone()));
            }
            pause(300);
        },
    );
    let columns = columns.lock().unwrap();
    let mut published = Vec::new();
    for order in &orders {
        if let Order::Publish { topic, data, .. } = order {
            let Topic::Column(index) = topic else {
                panic!("something else was published");
            };
            assert!(*data == columns[*index as usize]);
            assert!(!published.contains(&(*index as u8)));
            published.push(*index as u8);
        }
    }
    let count = published.len();
    assert!((16..63).contains(&count), "{count} were sent");
    // Each column that is right is an event, once, whoever it is from.
    let (slot, root) = (place.0, to_hex(&place.1));
    let mut heard = Vec::new();
    for event in &told {
        if let Some(data) = event.strip_prefix("event: data_column_sidecar\ndata: ") {
            heard.push(data.trim_end().to_string());
        }
    }
    heard.sort();
    let mut wanted: Vec<String> = (0..65)
        .map(|index| format!(r#"{{"block_root":"{root}","index":"{index}","slot":"{slot}"}}"#))
        .collect();
    wanted.sort();
    assert_eq!(heard, wanted);
    let verdicts = verdicts_in(&orders);
    assert!(verdicts.contains(&(200, Verdict::Accept)));
    assert!(verdicts.contains(&(5, Verdict::Accept)));
    for index in 0..65 {
        // Each goes on to others once, by this node's own message or by the one that came. The
        // node doesn't need the last one, so it didn't make it.
        let is_known = index == 5 || published.contains(&index);
        let verdict = if is_known {
            Verdict::Ignore
        } else {
            Verdict::Accept
        };
        assert!(
            verdicts.contains(&(index + 100, verdict)),
            "{index}: {verdicts:?}"
        );
    }
}

/// Without the method, or without the blobs, the columns still come from others.
#[test]
fn a_client_without_blobs_is_no_harm() {
    for (name, answer) in [
        ("no-method", None),
        ("no-blobs", Some("\"result\":null")),
        ("no-list", Some("\"result\":[1]")),
        (
            "error",
            Some("\"error\":{\"code\":-38004,\"message\":\"too many\"}"),
        ),
    ] {
        let client = Client::new(name);
        *client.blobs.lock().unwrap() = answer.map(str::to_string);
        let orders = orders_of(
            name,
            Some(&client),
            |spec, state, genesis, setup| {
                let (signed, sidecars, _) = block_with_blobs(spec, state, genesis, setup);
                vec![
                    message(200, Topic::Block, encode(spec, &signed)),
                    message(7, Topic::Column(7), encode(spec, &sidecars[7])),
                ]
            },
            |_, seen| {
                pause(300);
                assert_eq!(seen.published(), 0);
            },
        );
        let verdicts = verdicts_in(&orders);
        assert!(verdicts.contains(&(200, Verdict::Accept)), "{verdicts:?}");
        assert!(verdicts.contains(&(7, Verdict::Accept)), "{verdicts:?}");
    }
}

/// Nodes that ask for something take turns, also with all else that isn't urgent, and what a node
/// has asked for goes with it.
#[test]
fn nodes_that_ask_take_turns() {
    let mut news = News::new();
    let ask = |peer, stream| Event::Asked {
        peer,
        stream,
        request: Request::LightFinality,
        most: 1,
    };
    let id = |event: Event| match event {
        Event::Asked { peer, stream, .. } => (peer, stream),
        Event::Gone(number) => (number, 1000),
        _ => panic!("another event"),
    };
    let mut events: Vec<Event> = (0..8).map(|stream| ask(1, stream)).collect();
    events.push(ask(2, 0));
    events.push(Event::Gone(50));
    events.push(Event::Gone(51));
    news.add(events, 0);
    let mut order = Vec::new();
    for _ in 0..6 {
        order.push(id(news.next_other().unwrap()));
    }
    let expected = [(1, 0), (50, 1000), (2, 0), (51, 1000), (1, 1), (1, 2)];
    assert_eq!(order, expected);
    assert!(!news.has_only_urgent(0) && !news.is_empty());
    news.add(vec![ask(3, 0), Event::Gone(1)], 0);
    let rest: Vec<_> = std::iter::from_fn(|| news.next_other()).map(id).collect();
    assert_eq!(rest.len(), 2);
    assert!(rest.contains(&(3, 0)) && rest.contains(&(1, 1000)) && news.is_empty());
}
