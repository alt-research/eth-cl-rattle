// What the chain's thread does first, and how it judges many columns at once.

use super::gloas::{genesis, key};
use crate::chain::Chain;
use crate::clock::milliseconds;
use crate::network::{Event, Order};
use crate::news::News;
use crate::node::{Origin, Settings, open};
use crate::queue::Queue;
use follow::Genesis;
use gossip::Topic;
use gossipsub::Verdict;
use kzg::{CellProver, Setup};
use produce::column_sidecars;
use transition::constants::DOMAIN_BEACON_PROPOSER;
use transition::signing;
use types::{FAR_FUTURE, FORKS, Fork, SignedBeaconBlock, Spec, Ssz, encode};

fn message(id: u8, topic: Topic, data: Vec<u8>) -> Event {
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
    // A node that left has to leave after the messages of others that came before.
    events.push(Event::Gone(8));
    news.add(events);
    let ids = |events: &[Event]| events.iter().map(id_of).collect::<Vec<u8>>();
    assert_eq!(news.next_urgent().as_ref().map(id_of), Some(2));
    // What comes later goes behind all that is like it.
    news.add(vec![
        message(9, Topic::Block, Vec::new()),
        message(10, Topic::Column(8), Vec::new()),
        message(11, Topic::Aggregate, Vec::new()),
    ]);
    assert_eq!(news.next_urgent().as_ref().map(id_of), Some(5));
    assert_eq!(news.next_urgent().as_ref().map(id_of), Some(9));
    assert!(news.next_urgent().is_none());
    assert_eq!(ids(&news.next_columns(2)), [1, 4]);
    assert_eq!(ids(&news.next_columns(9)), [6, 10]);
    assert!(news.next_columns(9).is_empty() && !news.is_empty());
    let mut rest = Vec::new();
    while let Some(event) = news.next_other() {
        rest.push(id_of(&event));
    }
    assert_eq!(rest, [0, 3, 7, 8, 11]);
    assert!(news.is_empty());
}

/// A chain of Fulu gets 40 columns of a block, some of which are wrong or came twice, between
/// a vote and a block that nobody can read.
#[test]
fn columns_are_judged_together() {
    let mut spec = Spec::minimal(Fork::Fulu);
    for fork in FORKS {
        spec.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    let state = genesis(&spec);
    let folder = std::env::temp_dir().join(format!("beacon-news-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    std::fs::write(path("genesis.ssz"), encode(&spec, &state)).unwrap();
    let (data, file) = (path("data"), path("genesis.ssz"));
    let settings = Settings {
        spec: &spec,
        folder: &data,
        start: "",
        engine: None,
        threads: 1,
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
    let setup = Setup::from_json_text(text, true).unwrap();
    let prover = CellProver::new(&setup);
    let mut signed = SignedBeaconBlock::zero(&spec);
    signed.message.slot =
        (milliseconds() / 1000 - state.genesis_time) * 1000 / spec.slot_duration_ms;
    signed.message.parent_root = node.anchor.root;
    let (mut cells, mut proofs) = (Vec::new(), Vec::new());
    for i in 0..3 {
        let mut blob = vec![0; 131_072];
        blob[1] = i;
        let commitment = setup.blob_to_kzg_commitment(&blob).unwrap();
        signed.message.body.blob_kzg_commitments.push(commitment);
        let (of_blob, more) = prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap();
        cells.push(of_blob);
        proofs.extend(more);
    }
    let version = spec.version_of(Fork::Fulu);
    let domain = signing::domain(
        &spec,
        DOMAIN_BEACON_PROPOSER,
        version,
        state.genesis_validators_root,
    );
    let root = signing::signing_root(&spec, &signed.message, &domain);
    signed.signature = key(0).sign(&root).to_bytes();
    let mut sidecars = column_sidecars(&spec, &signed, &cells, &proofs).unwrap();
    sidecars.truncate(40);
    let right = encode(&spec, &sidecars[11]);
    // Proofs of other cells, though each is a point of the curve.
    for wrong in [5, 11, 36] {
        sidecars[wrong].kzg_proofs = sidecars[wrong + 1].kzg_proofs.clone();
    }

    let events = Queue::new();
    let orders = Queue::new();
    events.put(message(100, Topic::Vote(0), vec![1]));
    for (i, sidecar) in sidecars.iter().enumerate() {
        let topic = Topic::Column(sidecar.index);
        events.put(message(i as u8, topic, encode(&spec, sidecar)));
        if i == 11 {
            events.put(message(111, Topic::Column(11), right.clone()));
            events.put(message(112, Topic::Column(11), right.clone()));
        }
    }
    // On the wrong subnet.
    events.put(message(113, Topic::Column(12), right));
    events.put(message(101, Topic::Block, vec![1]));
    let chain = Chain::new(
        node,
        None,
        setup,
        (0..64).collect(),
        0,
        events.other_end(),
        orders.other_end(),
    );
    drop(events);
    assert_eq!(chain.run(), Err("the network has stopped".to_string()));

    let mut verdicts = Vec::new();
    for order in orders.take() {
        if let Order::Verdict(id, verdict) = order {
            verdicts.push((id[0], verdict));
        }
    }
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
    assert_eq!(verdicts, wanted);
    std::fs::remove_dir_all(&folder).unwrap();
}
