// The network: its subnets, its messages, and two nodes that talk to each other.

use super::free_port;
use crate::clock::{microseconds, milliseconds, pause};
use crate::join::{first_whole_slot, groups_to_keep};
use crate::network::discover::{Finder, contact};
use crate::network::listen::Families;
use crate::network::place::Place;
use crate::network::rules::{Beacon, pack, rating, topics};
use crate::network::subnets::{Joined, Subnets, long_lived};
use crate::network::{
    Clock, Event, Order, Queues, Random, Settings, Share, custody_columns, run, udp,
};
use crate::queue::{Bell, Queue};
use crate::threads::both;
use beacon_api::MetaData;
use enr::Builder;
use gossip::Topic;
use gossipsub::{Gossipsub, Rules, Verdict};
use link::Link;
use p2p_address::{PeerId, SecretKey};
use p2p_quic::Connection;
use peers::{CallLimits, Contact};
use reqresp::StatusV2;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, UdpSocket};
use std::time::Duration;
use tls::Identity;
use types::{FORKS, Fork, Root, Spec};

/// From hexadecimal digits.
fn bytes(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().chunks(2);
    let read = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    digits.map(read).collect()
}

fn root(text: &str) -> Root {
    bytes(text).try_into().unwrap()
}

fn votes(subnets: &[u64]) -> u64 {
    subnets.iter().map(|subnet| 1 << subnet).sum()
}

/// The names and epochs are those of a test that Lighthouse had. The subnets are what the
/// specs' `compute_subscribed_subnets` gives in Python, with 90 rounds and with 10.
#[test]
fn long_lived_subnets_are_those_of_the_specs() {
    let mainnet = Spec::mainnet(Fork::Fulu);
    let minimal = Spec::minimal(Fork::Fulu);
    for (name, epoch, first, first_on_minimal) in [
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            54321,
            4,
            42,
        ),
        (
            "c438183619322fed157cf9c6b16e2d5cabeb959208f0ebd4950cddd9ce97b5bd",
            1017090249,
            61,
            32,
        ),
        (
            "296a5c6726b584c5d7bda5294b1ceb67e1b427aa79bc401dca98136e4729a9fc",
            1827566880,
            23,
            50,
        ),
        (
            "3d4cd62623fbcdaab520d46c9b6b890be3404c75d6e0bcffaeea8387f2077534",
            846255942,
            38,
            41,
        ),
        (
            "57e4aa8c038bbde64dda2036548752f1781db39f3506d08fba135880b98f793e",
            766597383,
            53,
            12,
        ),
        (
            "4686456aa7e34e5ff5836a5e2660fff89807b6c51cf03504bc6db9ef65766149",
            1204990115,
            39,
            40,
        ),
        (
            "81831a9cbd9ba762a9b55a4c263bb92c48c1883194c7be9e91fa9a035852e052",
            1616209495,
            48,
            60,
        ),
        (
            "3e73d340a18f8f7a1d168eaba02a9aa75b63b5fff0fa11836e473a31aed9b915",
            1774367616,
            39,
            26,
        ),
        (
            "86b57c4aa11d9a3fde53e0bf9d88a9ddff5e10a174cfd0dcc4787f68623da957",
            1484598751,
            34,
            8,
        ),
        (
            "e5896dd7a31f2560f3c1ac9c5de60b68f1439e76407cc506d582b648ad76165d",
            3525502229,
            37,
            3,
        ),
    ] {
        let name = root(name);
        let expected = votes(&[first, first + 1]);
        assert_eq!(long_lived(&mainnet, &name, epoch), expected);
        let expected = votes(&[first_on_minimal, first_on_minimal + 1]);
        assert_eq!(long_lived(&minimal, &name, epoch), expected);
    }
}

#[test]
fn long_lived_subnets_change_after_256_epochs() {
    let s = Spec::mainnet(Fork::Fulu);
    // The last byte of the name moves the change to another epoch.
    let mut name = [0; 32];
    name[31] = 200;
    let subnets = |epoch| long_lived(&s, &name, epoch);
    assert_eq!(subnets(0), subnets(55));
    assert_ne!(subnets(55), subnets(56));
    assert_eq!(subnets(56), subnets(311));
    assert_ne!(subnets(311), subnets(312));
}

#[test]
fn odd_settings_do_no_harm() {
    let mut s = Spec::mainnet(Fork::Fulu);
    s.attestation_subnet_count = 0;
    s.epochs_per_subnet_subscription = 0;
    assert_eq!(long_lived(&s, &[7; 32], 5), 0);
    s.attestation_subnet_count = u64::MAX;
    s.attestation_subnet_extra_bits = u64::MAX;
    s.subnets_per_node = 2;
    long_lived(&s, &[0xff; 32], u64::MAX);
}

#[test]
fn sets_of_subnets() {
    let all = Subnets {
        votes: votes(&[0, 5, 63]),
        sync: 0b1001,
        columns: 1 << 127,
    };
    assert_eq!(
        all.topics(),
        [
            Topic::Vote(0),
            Topic::Vote(5),
            Topic::Vote(63),
            Topic::SyncMessage(0),
            Topic::SyncMessage(3),
            Topic::Column(127),
        ]
    );
    for topic in [
        Topic::Block,
        Topic::Vote(64),
        Topic::SyncMessage(4),
        Topic::Column(128),
    ] {
        assert!(Subnets::of(topic).is_empty());
    }
    let five = Subnets::of(Topic::Vote(5));
    assert_eq!(all.without(five).with(five), all);
    // Two nodes in a subnet are too few, and three are enough.
    assert_eq!(all.lacking(&[all, all]), all);
    assert_eq!(all.lacking(&[all, all, five]), all.without(five));
    assert!(all.lacking(&[all, all, all]).is_empty());
    // While a node catches up, only columns count.
    let columns = Subnets::of(Topic::Column(127));
    assert_eq!(all.only_columns(), columns);
    assert_eq!(all.only_columns().with(all.without_columns()), all);
    assert_eq!(all.only_columns().lacking(&[all, five, five]), columns);
}

#[test]
fn others_subnets_are_kept_for_each_digest() {
    let (old, new) = ([1; 4], [2; 4]);
    let mut joined = Joined::new();
    for digest in [old, new] {
        joined.note(digest, Topic::Vote(3), true);
        joined.note(digest, Topic::SyncMessage(1), true);
        joined.note(digest, Topic::Block, true);
    }
    joined.note(old, Topic::Vote(3), false);
    let at = |votes, sync| Subnets {
        votes,
        sync,
        columns: 0,
    };
    assert_eq!(joined.at(old), at(0, 2));
    assert_eq!(joined.at(new), at(8, 2));
    assert!(joined.at([3; 4]).is_empty());
}

#[test]
fn own_messages_have_the_ids_that_others_give_them() {
    let name = Topic::Vote(7).name([0x6a, 0x95, 0xa1, 0x09]);
    assert_eq!(name, b"/eth2/6a95a109/beacon_attestation_7/ssz_snappy");
    let rules = Beacon::new(&clock(), 0);
    let (packed, id) = pack(&name, b"a vote");
    assert_eq!(rules.unpack(&name, &packed), Some(b"a vote".to_vec()));
    assert_eq!(
        id.to_vec(),
        bytes("101807a744cface7826c7d920653776aab6a478a")
    );
    assert_eq!(rules.message_id(&name, &packed), id);
    // What can't be unpacked has an id of another kind.
    let id = rules.message_id(&name, &[0xff, 0xff]);
    assert_eq!(
        id.to_vec(),
        bytes("ebf9ef352228370547a8057a95f6ef5f6ce26df2")
    );
}

#[test]
fn bad_votes_cost_as_much_as_bad_blocks() {
    let clock = gossipsub::Clock::mainnet();
    for (fork, vote, subnets) in [
        (Fork::Fulu, Topic::Vote(1), 64.0),
        (Fork::Izar, Topic::Vote(0), 1.0),
    ] {
        let s = Spec::mainnet(fork);
        let cost = |topic| {
            let rating = rating(&s, topic, &clock);
            rating.weight * rating.invalid_weight
        };
        for topic in [vote, Topic::SyncMessage(1), Topic::Exit] {
            assert!((cost(topic) - cost(Topic::Block)).abs() < 1e-9);
        }
        // All subnets of votes together have the same weight in each fork.
        assert_eq!(rating(&s, vote, &clock).weight * subnets, 1.0);
    }
}

/// Slow peers are swapped where the node waits for messages, and only there. Other messages
/// leave room for these.
#[test]
fn what_a_block_consists_of_is_timed() {
    let s = Spec::mainnet(Fork::Gloas);
    let clock = gossipsub::Clock::mainnet();
    for (topic, is_timed) in [
        (Topic::Block, true),
        (Topic::Payload, true),
        (Topic::Column(5), true),
        (Topic::Vote(1), false),
        (Topic::PayloadVote, false),
        (Topic::Exit, false),
    ] {
        assert_eq!(rating(&s, topic, &clock).is_timed, is_timed);
        assert_eq!(rating(&s, topic, &clock).is_vital, is_timed);
    }
}

/// All nodes are in the one subnet of votes, and in none of what has ended.
#[test]
fn topics_from_izar_on() {
    let subnets = Subnets {
        votes: votes(&[5, 6]),
        sync: 1,
        columns: 0,
    };
    let before = topics(Fork::Heze, &[3, 131], 128, subnets);
    let after = topics(Fork::Izar, &[3, 131], 128, subnets);
    let ended = [
        Topic::Aggregate,
        Topic::Exit,
        Topic::CredentialsChange,
        Topic::Contribution,
        Topic::LightFinality,
        Topic::LightOptimistic,
        Topic::SyncMessage(0),
        Topic::Vote(5),
        Topic::Vote(6),
    ];
    for topic in ended {
        assert!(before.contains(&topic) && !after.contains(&topic));
    }
    assert!(!before.contains(&Topic::Vote(0)));
    let mut left = before.clone();
    left.retain(|topic| !ended.contains(topic));
    left.push(Topic::Vote(0));
    assert_eq!(after.len(), left.len());
    for topic in left {
        assert!(after.contains(&topic), "{topic:?}");
    }

    let izar = Spec::mainnet(Fork::Izar);
    for name in [[0; 32], [7; 32], [0xff; 32]] {
        assert_eq!(long_lived(&izar, &name, 54321), votes(&[0]));
    }
}

/// While a message waits, there are the bytes that came and those of what is in them, which
/// can't be more than any message may have.
#[test]
fn what_a_message_takes_while_it_waits() {
    let rules = Beacon::new(&clock(), 0);
    let name = Topic::Block.name(clock().digest(0));
    let (packed, _) = pack(&name, &[7; 100_000]);
    assert!(packed.len() < 10_000);
    assert_eq!(rules.size(&name, &packed), 100_000 + packed.len());
    // One that says it has 4 GiB, which nobody unpacks, and one that says nothing.
    let long = [0xff, 0xff, 0xff, 0xff, 0x0f, 0];
    assert_eq!(rules.size(&name, &long), 6);
    assert_eq!(rules.size(&name, &[0xff; 3]), 3);
}

/// Before and after each fork, a message can have as many bytes as its type allows, and one more
/// keeps it from being unpacked.
#[test]
fn no_message_is_longer_than_its_type_allows() {
    let mut clock = clock();
    for (index, epoch) in clock.spec.epochs.iter_mut().enumerate() {
        *epoch = 10 * index as u64;
    }
    // Twelve blobs from the start of Fulu on.
    clock.spec.blob_schedule = vec![(60, 12)];
    let subnets = Subnets {
        votes: 0b10,
        sync: 0b10,
        columns: 0,
    };
    let mut limits = Vec::new();
    for fork in FORKS {
        let start = clock.spec.start_of(fork);
        let mut s = clock.spec.at(fork);
        s.max_blob_commitments_per_block = 12;
        // A node of the fork before knows the topics already, and one of the next still does.
        for epoch in [start.saturating_sub(1), start, start + 10] {
            let rules = Beacon::new(&clock, epoch);
            for topic in topics(fork, &[3], 128, subnets) {
                let name = topic.name(clock.digest(start));
                let most = topic.most_bytes(&s).unwrap_or(usize::MAX).min(10 << 20);
                if most > 1 << 20 && epoch != start {
                    continue;
                }
                let largest = vec![7; most];
                let (packed, id) = pack(&name, &largest);
                assert!(rules.unpack(&name, &packed) == Some(largest), "{topic:?}");
                assert_eq!(rules.message_id(&name, &packed), id);
                assert_eq!(rules.size(&name, &packed), most + packed.len());
                let (packed, id) = pack(&name, &vec![7; most + 1]);
                assert!(rules.unpack(&name, &packed).is_none(), "{topic:?}");
                assert_ne!(rules.message_id(&name, &packed), id);
                assert_eq!(rules.size(&name, &packed), packed.len());
                limits.push((fork, topic, most));
            }
        }
    }
    assert!(limits.contains(&(Fork::Deneb, Topic::Vote(1), 485)));
    assert!(limits.contains(&(Fork::Electra, Topic::Vote(1), 240)));
    assert!(limits.contains(&(Fork::Izar, Topic::Block, 10 << 20)));
    assert!(limits.contains(&(Fork::Fulu, Topic::Column(3), 12 * 2144 + 356)));
}

/// The part of an RPC that says that a node has joined a topic.
fn subscription(name: &[u8]) -> Vec<u8> {
    let mut rpc = vec![0x0a, name.len() as u8 + 4, 8, 1, 0x12, name.len() as u8];
    rpc.extend_from_slice(name);
    rpc
}

#[test]
fn own_messages_that_come_back_are_nothing_new() {
    let times = gossipsub::Clock::mainnet();
    let mut gossip = Gossipsub::new(gossipsub::Config::ethereum(&times), &[1; 32], 0);
    let rules = Beacon::new(&clock(), 0);
    let digest = clock().digest(0);
    let (name, other) = (Topic::Vote(7).name(digest), peer_name(2));
    gossip.connect(&other, gossipsub::Version::V12, true, &[], 0);
    let rpc = subscription(&name);
    assert!(gossip.receive(&other, &rpc, &rules, 0).is_ok());
    gossip.take_events();
    // This node isn't in the topic, but the other one gets the message at once.
    let (packed, id) = pack(&name, b"a vote");
    assert!(gossip.publish(&name, &packed, &id, 1));
    let rpcs = gossip.take_rpcs();
    let (to, rpc) = rpcs.first().unwrap();
    assert!(rpcs.len() == 1 && *to == other);
    // It comes back once this node has joined, too.
    for _ in 0..2 {
        assert!(gossip.receive(&other, rpc, &rules, 2).is_ok());
        assert!(gossip.take_events().is_empty());
        gossip.subscribe(
            &name,
            rating(&Spec::mainnet(Fork::Fulu), Topic::Vote(7), &times),
            2,
        );
    }
    assert!(!gossip.publish(&name, &packed, &id, 3));
}

fn place() -> Place {
    Place {
        sequence: 1000,
        subnets: Subnets {
            votes: votes(&[8, 9]),
            sync: 0,
            columns: 0,
        },
        groups: 4,
        ip: Some(Ipv4Addr::new(8, 8, 8, 8)),
        ip6: None,
        v4: true,
        v6: false,
        tcp: 9000,
        udp: 9000,
        quic: None,
        outside: None,
    }
}

#[test]
fn metadata_has_a_new_number_after_each_change() {
    let mut place = place();
    let old = place.subnets;
    assert!(!place.change(old));
    assert_eq!(place.sequence, 1000);
    let new = Subnets {
        votes: votes(&[63, 0]),
        sync: 0b0101,
        columns: 0,
    };
    assert!(place.change(new));
    assert_eq!(
        place.metadata(),
        MetaData {
            sequence_number: 1001,
            attestation_subnets: [1, 0, 0, 0, 0, 0, 0, 0x80],
            sync_subnets: 5,
            custody_group_count: 4,
        }
    );
    let answer = place.answer();
    assert_eq!(answer.seq_number, 1001);
    assert_eq!(answer.attnets.as_bytes(), [1, 0, 0, 0, 0, 0, 0, 0x80]);
    assert_eq!(answer.syncnets.as_bytes(), [5]);
    let old_answer = place.old_answer();
    assert_eq!(old_answer.seq_number, 1001);
    assert!(old_answer.attnets == answer.attnets && old_answer.syncnets == answer.syncnets);
    let new_answer = place.new_answer();
    assert_eq!(new_answer.seq_number, 1001);
    assert!(new_answer.attnets == answer.attnets && new_answer.custody_group_count == 4);
    assert!(place.change(old));
    assert_eq!(place.metadata().sequence_number, 1002);
}

/// A chain whose rules have been those of Fulu from the start.
pub(super) fn clock() -> Clock {
    let mut spec = Spec::mainnet(Fork::Fulu);
    for (index, epoch) in spec.epochs.iter_mut().enumerate() {
        *epoch = if index <= Fork::Fulu.index() {
            0
        } else {
            types::FAR_FUTURE
        };
    }
    spec.blob_schedule = Vec::new();
    Clock {
        spec,
        genesis_time: milliseconds() / 1000 - 1000,
        genesis_validators_root: [7; 32],
    }
}

/// Izar has no sync committees, so a node stops naming their subnets when it starts.
#[test]
fn records_from_izar_on() {
    let mut clock = clock();
    for fork in [Fork::Gloas, Fork::Heze] {
        clock.spec.epochs[fork.index()] = 0;
    }
    clock.spec.epochs[Fork::Izar.index()] = 3;
    let mut place = place();
    place.subnets.sync = 0b0010;
    let mut builder = Builder::new(1);
    for (epoch, names_them) in [(2, true), (3, false)] {
        let card = place.card(&clock, epoch);
        card.write(&mut builder);
        let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
        assert_eq!(record.bytes(b"syncnets").is_some(), names_them);
        assert!(record.bytes(b"attnets").is_some());
        // Other nodes can do without.
        let s = clock.spec.at(clock.spec.fork_at(epoch));
        let found = contact(&s, &record, card.fork.digest).unwrap();
        assert_eq!(found.sync, if names_them { 0b0010 } else { 0 });
    }
}

#[test]
fn records_name_the_subnets() {
    let mut place = place();
    place.subnets.sync = 0b0010;
    let card = place.card(&clock(), 2);
    let mut builder = Builder::new(1);
    card.write(&mut builder);
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    assert!(enr::has_bit(&record, b"attnets", 8) && enr::has_bit(&record, b"attnets", 9));
    let s = Spec::mainnet(Fork::Fulu);
    let found = contact(&s, &record, card.fork.digest).unwrap();
    assert_eq!((found.votes, found.sync), (votes(&[8, 9]), 0b0010));
    // The record's four groups have a column each, in subnets of their own.
    let columns = custody_columns(&s, record.id(), 4);
    assert_eq!(found.columns, Subnets::of_columns(&columns, 128).columns);
    assert_eq!(found.columns.count_ones(), 4);
    assert_eq!(
        contact(&Spec::mainnet(Fork::Electra), &record, card.fork.digest)
            .unwrap()
            .columns,
        0
    );
    assert!(contact(&s, &record, [0; 4]).is_none());
    // A record without these entries, or with ones that are too short.
    builder.set(b"attnets", &[1]);
    builder.remove(b"syncnets");
    builder.remove(b"cgc");
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    let found = contact(&s, &record, card.fork.digest).unwrap();
    assert_eq!((found.votes, found.sync), (0, 0));
    assert_eq!(found.columns.count_ones(), 4);
    // More groups than there are mean all.
    builder.set_number(b"cgc", 1000);
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    assert_eq!(
        contact(&s, &record, card.fork.digest).unwrap().columns,
        u128::MAX
    );
}

/// The ends that the chain's thread has.
pub(super) struct Ends {
    pub(super) orders: Queue<Order>,
    pub(super) events: Queue<Event>,
    pub(super) dialed: Queue<(Contact, Option<TcpStream>)>,
}

impl Ends {
    /// Waits for an event, and drops all others.
    pub(super) fn wait<T>(&self, what: &str, choose: impl Fn(Event) -> Option<T>) -> T {
        for _ in 0..1000 {
            for event in self.events.take() {
                if let Event::Failed(reason) = &event {
                    panic!("{reason}");
                }
                if let Some(found) = choose(event) {
                    return found;
                }
            }
            pause(10);
        }
        panic!("there was no {what}");
    }
}

pub(super) fn node(secret: u8, port: u16) -> (Settings, Queues, Ends) {
    let settings = Settings {
        clock: clock(),
        secret: [secret; 32],
        sequence: 1000,
        tcp: port,
        udp: 0,
        quic: None,
        listen: IpAddr::from([127, 0, 0, 1]),
        ip: None,
        ip6: None,
        bootnodes: Vec::new(),
        limits: CallLimits::USUAL,
        target: 10,
        groups: 4,
        outside: None,
    };
    let ends = Ends {
        orders: Queue::new(),
        events: Queue::new(),
        dialed: Queue::new(),
    };
    let queues = Queues {
        orders: ends.orders.other_end(),
        events: ends.events.other_end(),
        contacts: Vec::new(),
        dialed: ends.dialed.other_end(),
    };
    (settings, queues, ends)
}

fn peer_name(secret: u8) -> PeerId {
    let key = SecretKey::new(&[secret; 32], &[9; 32]).unwrap();
    key.public().peer_id()
}

pub(super) fn metadata(event: Event) -> Option<MetaData> {
    match event {
        Event::MetaData(metadata) => Some(metadata),
        _ => None,
    }
}

/// What two nodes do that are connected. The first only sends to the subnet that the second
/// is in.
fn talk(ours: &Ends, theirs: &Ends, port: u16) {
    let long_lived = ours.wait("metadata", metadata).attestation_subnets;
    let first = theirs.wait("metadata", metadata);
    assert_eq!(first.sequence_number, 1000);
    assert_eq!(first.sync_subnets, 0);
    let taken = u64::from_le_bytes(long_lived) | u64::from_le_bytes(first.attestation_subnets);
    let subnet = taken.trailing_ones() as u64;
    for ends in [ours, theirs] {
        ends.orders.put(Order::Status(StatusV2 {
            fork_digest: [0; 4],
            finalized_root: [0; 32],
            finalized_epoch: 0,
            head_root: [0; 32],
            head_slot: 0,
            earliest_available_slot: 0,
        }));
        ends.orders.put(Order::Follow(true));
    }
    theirs.orders.put(Order::Subnets {
        votes: 1 << subnet,
        sync: 0b0100,
    });
    let second = theirs.wait("new metadata", metadata);
    assert_eq!(second.sequence_number, 1001);
    assert_eq!(second.sync_subnets, 0b0100);
    // The subnets of votes that validators need for a while aren't told.
    assert_eq!(second.attestation_subnets, first.attestation_subnets);

    let contact = Contact {
        name: peer_name(2),
        sequence: 0,
        ip: vec![127, 0, 0, 1],
        port,
        quic: 0,
        elsewhere: None,
        votes: 0,
        sync: 0,
        columns: 0,
    };
    let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    ours.dialed.put((contact, Some(socket)));
    let status = |event| matches!(event, Event::Status(..)).then_some(());
    ours.wait("status", status);
    theirs.wait("status", status);
    // Until both have heard of the other's topics.
    pause(500);

    let start = milliseconds();
    for (topic, text) in [
        (Topic::Vote(subnet), b"a vote".to_vec()),
        (Topic::SyncMessage(2), b"a signature".to_vec()),
        (Topic::Block, vec![3; 300_000]),
    ] {
        // The second time does nothing.
        for _ in 0..2 {
            ours.orders.put(Order::Publish {
                topic,
                epoch: 2,
                data: text.clone(),
            });
        }
        let (id, found, data) = theirs.wait("message", |event| match event {
            Event::Message {
                id, topic, data, ..
            } => Some((id, topic, data)),
            _ => None,
        });
        assert!(found == topic && data == text);
        theirs.orders.put(Order::Verdict(id, Verdict::Accept));
    }
    // If each had waited for a heartbeat of gossip, there would have been two between them.
    assert!(milliseconds() - start < 1400);
    pause(1500);
    for ends in [ours, theirs] {
        for event in ends.events.take() {
            assert!(!matches!(event, Event::Message { .. } | Event::Gone(_)));
        }
    }
}

#[test]
fn own_messages_reach_other_nodes() {
    let port = free_port();
    let (settings, queues, ours) = node(1, free_port());
    let (other_settings, other_queues, theirs) = node(2, port);
    both(
        move || run(settings, queues),
        move || {
            both(
                move || run(other_settings, other_queues),
                // The networks end when these ends are gone.
                move || talk(&ours, &theirs, port),
            )
        },
    );
}

/// Messages that wait for the chain's verdict can't fill the memory, though each is small on
/// the network, and another node sends them faster than they are judged.
#[test]
fn messages_that_wait_have_a_limit_in_bytes() {
    let port = free_port();
    let (settings, queues, ours) = node(1, free_port());
    let (other_settings, other_queues, theirs) = node(2, port);
    both(
        move || run(settings, queues),
        move || {
            both(
                move || run(other_settings, other_queues),
                move || flood(&ours, &theirs, port),
            )
        },
    );
}

/// Blocks come through, however many other messages wait for a verdict.
#[test]
fn messages_leave_room_for_blocks() {
    let port = free_port();
    let (settings, queues, ours) = node(1, free_port());
    let (other_settings, other_queues, theirs) = node(2, port);
    let work = move || {
        befriend(&ours, &theirs, port);
        for i in 0..2500u32 {
            ours.orders.put(Order::Publish {
                topic: Topic::Exit,
                epoch: 2,
                data: i.to_le_bytes().to_vec(),
            });
            if i % 50 == 49 {
                pause(5);
            }
        }
        pause(500);
        let mut waiting = 0;
        for event in theirs.events.take() {
            waiting += matches!(event, Event::Message { .. }) as usize;
        }
        assert_eq!(waiting, 1536);
        ours.orders.put(Order::Publish {
            topic: Topic::Block,
            epoch: 2,
            data: vec![1; 100_000],
        });
        theirs.wait("block", |event| match event {
            Event::Message { topic, .. } => {
                assert_eq!(topic, Topic::Block);
                Some(())
            }
            _ => None,
        });
    };
    both(
        move || run(settings, queues),
        move || both(move || run(other_settings, other_queues), work),
    );
}

/// Has the first node dial the second, and waits until they talk.
fn befriend(ours: &Ends, theirs: &Ends, port: u16) {
    for ends in [ours, theirs] {
        // Once it has started.
        ends.wait("metadata", metadata);
        ends.orders.put(genesis_status());
        ends.orders.put(Order::Follow(true));
    }
    let contact = Contact {
        name: peer_name(2),
        sequence: 0,
        ip: vec![127, 0, 0, 1],
        port,
        quic: 0,
        elsewhere: None,
        votes: 0,
        sync: 0,
        columns: 0,
    };
    let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    ours.dialed.put((contact, Some(socket)));
    let status = |event| matches!(event, Event::Status(..)).then_some(());
    ours.wait("status", status);
    theirs.wait("status", status);
    pause(500);
}

/// Sends long blocks to another node that judges none of them, and counts the bytes of those
/// that wait.
fn flood(ours: &Ends, theirs: &Ends, port: u16) {
    befriend(ours, theirs, port);
    let mut waiting = 0usize;
    for i in 0..40 {
        // Each takes some 400 kB on the network.
        ours.orders.put(Order::Publish {
            topic: Topic::Block,
            epoch: 2,
            data: vec![i; 8 << 20],
        });
        // Until it has come, or was dropped.
        let before = waiting;
        for _ in 0..200 {
            for event in theirs.events.take() {
                if let Event::Message { data, .. } = event {
                    waiting += data.len();
                }
            }
            if waiting > before {
                break;
            }
            pause(10);
        }
    }
    assert!(waiting > 64 << 20 && waiting <= 256 << 20, "{waiting}");
}

/// Whatever one address sends to discovery's socket while the network's thread is busy, those
/// of others are still there once it has time.
#[test]
fn one_address_can_not_keep_others_from_discovery() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let here = socket.local_addr().unwrap();
    let place = place();
    let mut card = place.card(&clock(), 2);
    card.ip = Some(Ipv4Addr::LOCALHOST);
    card.udp = here.port();
    let (secret, seed) = ([1; 32], [2; 32]);
    let (v4, bell) = (Families::V4, Bell::new());
    let nobody = Vec::new();
    let mut finder = Finder::new(
        &secret, &seed, 1, &card, nobody, socket, v4, v4, false, &bell,
    )
    .unwrap();
    let reader = finder.reader(&[3; 32]);
    // Packets of nodes that the finder doesn't know. It has to ask who they are.
    let to = enr::Record::from_text(&finder.text()).unwrap();
    let packet = |secret: u8| {
        let own = Builder::new(1).sign(&[secret; 32], &seed).unwrap();
        let settings = discv5::Settings {
            family: discv5::Family::V4,
            bootnodes: Vec::new(),
            protocols: Vec::new(),
            may_move: false,
        };
        let mut other = discv5::Discovery::new(&[secret; 32], &own, &seed, settings);
        other.talk(0, &to, b"any", b"thing").unwrap();
        other.take_packets().pop().unwrap().1
    };
    let work = move || {
        let one = UdpSocket::bind("127.0.0.1:0").unwrap();
        let flood = packet(4);
        for i in 0..3000 {
            one.send_to(&flood, here).unwrap();
            // The socket itself holds only some hundred.
            if i % 100 == 99 {
                pause(5);
            }
        }
        let another = UdpSocket::bind("127.0.0.2:0").unwrap();
        another
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        another.send_to(&packet(5), here).unwrap();
        pause(200);
        finder.run(milliseconds(), 1 << 40, 0);
        let (size, from) = another.recv_from(&mut [0; 2000]).unwrap();
        assert!(size >= 63 && from == here);
    };
    both(move || reader.run(), work);
}

#[test]
fn made_up_topics_do_not_count() {
    // Fulu begins at 10, and more blobs are allowed at 20 and 30.
    let mut spec = clock().spec;
    spec.epochs[Fork::Fulu.index()] = 10;
    spec.blob_schedule = vec![(20, 12), (30, 15)];
    let clock = Clock { spec, ..clock() };
    for (epoch, near, far) in [
        (0, vec![0, 10], vec![20, 30]),
        (9, vec![0, 10], vec![20, 30]),
        (10, vec![9, 10, 20], vec![30]),
        (25, vec![19, 20, 30], vec![9]),
        (99, vec![29, 99], vec![9, 19]),
    ] {
        let rules = Beacon::new(&clock, epoch);
        for other in near {
            let name = Topic::Block.name(clock.digest(other));
            assert!(rules.is_topic(&name), "{other} at {epoch}");
        }
        for other in far {
            let name = Topic::Block.name(clock.digest(other));
            assert!(!rules.is_topic(&name), "{other} at {epoch}");
        }
    }
    let rules = Beacon::new(&clock, 10);
    let digest = clock.digest(10);
    for topic in [
        Topic::Vote(63),
        Topic::SyncMessage(3),
        Topic::Column(127),
        Topic::Exit,
    ] {
        assert!(rules.is_topic(&topic.name(digest)));
    }
    for topic in [Topic::Vote(64), Topic::SyncMessage(4), Topic::Column(128)] {
        assert!(!rules.is_topic(&topic.name(digest)));
    }
    let name = String::from_utf8(Topic::Vote(7).name(digest)).unwrap();
    for odd in [
        name.replace("_7/", "_07/"),
        name.replace("beacon_block", "beacon_rock")
            .replace("_7/", "_x/"),
        format!("{name}/"),
        String::new(),
    ] {
        assert!(!rules.is_topic(odd.as_bytes()), "{odd}");
    }
}

#[test]
fn a_hostile_node_leaves_room_for_topics() {
    let rules = Beacon::new(&clock(), 0);
    let times = gossipsub::Clock::mainnet();
    let mut gossip = Gossipsub::new(gossipsub::Config::ethereum(&times), &[1; 32], 0);
    let other = peer_name(2);
    gossip.connect(&other, gossipsub::Version::V12, true, &[], 0);
    for number in 0..3000u32 {
        let [a, b, c, d] = number.to_be_bytes();
        let rpc = subscription(&Topic::Block.name([a, b, c, d]));
        assert!(gossip.receive(&other, &rpc, &rules, 0).is_ok());
    }
    let name = Topic::Vote(7).name(clock().digest(0));
    gossip.subscribe(
        &name,
        rating(&Spec::mainnet(Fork::Fulu), Topic::Vote(7), &times),
        1,
    );
    assert!(gossip.is_subscribed(&name));
}

/// A node checks the columns of eight groups, however few it keeps, and those that it keeps are
/// among them.
#[test]
fn more_columns_are_checked_than_kept() {
    let s = clock().spec;
    for secret in 1..20 {
        let name = crate::network::custody_name(&peer_name(secret)).unwrap();
        let columns = Share::new(&s, &name, s.custody_requirement);
        assert_eq!((columns.checked.len(), columns.kept.len()), (8, 4));
        for column in &columns.kept {
            assert!(columns.checked.contains(column));
        }
        for groups in [8, 9, 128] {
            let columns = Share::new(&s, &name, groups);
            assert_eq!(columns.kept.len(), groups as usize);
            assert_eq!(columns.checked, columns.kept);
        }
    }
}

/// Four groups are enough without validators. A node never keeps fewer than it did, and one
/// that keeps more has them only from its start on.
#[test]
fn a_node_keeps_four_groups_or_more() {
    let s = clock().spec;
    assert_eq!(groups_to_keep(&s, 0, 0), 4);
    assert_eq!(groups_to_keep(&s, 3, 0), 4);
    assert_eq!(groups_to_keep(&s, 9, 0), 9);
    assert_eq!(groups_to_keep(&s, 9, 20), 20);
    assert_eq!(groups_to_keep(&s, 500, 0), 128);

    let (eight, four) = ([16, 20, 37, 54, 92, 114, 115, 116], [16, 20, 37, 54]);
    assert_eq!(first_whole_slot(7, &eight, &four, 100), 7);
    assert_eq!(first_whole_slot(7, &four, &four, 100), 7);
    assert_eq!(first_whole_slot(7, &four, &eight, 100), 100);
}

#[test]
fn all_blobs_are_saved_but_not_all_columns() {
    let columns = Share {
        checked: vec![0, 1, 5, 9],
        kept: vec![1, 9],
    };
    let left = |fork: Fork| {
        let mut data = Vec::new();
        for number in [0, 1, 5, 9] {
            data.push((number, vec![number as u8]));
        }
        columns.drop_unkept(&Spec::mainnet(fork), &mut data);
        data
    };
    assert_eq!(left(Fork::Deneb).len(), 4);
    assert_eq!(left(Fork::Electra).len(), 4);
    assert_eq!(left(Fork::Fulu), [(1, vec![1]), (9, vec![9])]);
    assert_eq!(left(Fork::Gloas), [(1, vec![1]), (9, vec![9])]);
}

/// What a node says of itself, from the newest event of each kind, once both say `groups`.
fn told(ends: &Ends, groups: u64) -> (MetaData, Option<Share>) {
    let (mut metadata, mut columns, mut record) = (None, None, None);
    for _ in 0..1000 {
        for event in ends.events.take() {
            match event {
                Event::MetaData(told) => metadata = Some(told),
                Event::Record(text) => record = Some(enr::Record::from_text(&text).unwrap()),
                Event::Columns(told) => columns = Some(told),
                Event::Failed(reason) => panic!("{reason}"),
                _ => {}
            }
        }
        let cgc = record
            .as_ref()
            .and_then(|record| enr::count(record, b"cgc"));
        if let Some(told) = &metadata
            && told.custody_group_count == groups
            && cgc == Some(groups)
        {
            return (*told, columns);
        }
        pause(10);
    }
    panic!("the node didn't say that it keeps {groups} groups");
}

/// A node that keeps more groups for its validators says so, and joins the topics of their
/// columns. It never keeps fewer.
fn grow(ends: &Ends, name: &Root) {
    let (first, _) = told(ends, 4);
    ends.orders.put(Order::Custody(32));
    let (second, columns) = told(ends, 32);
    assert_eq!(second.sequence_number, first.sequence_number + 1);
    let columns = columns.unwrap();
    assert_eq!(columns.kept, custody_columns(&clock().spec, name, 32));
    assert_eq!(columns.kept.len(), 32);
    assert_eq!(columns.checked, columns.kept);
    // Fewer, or as many, change nothing.
    ends.orders.put(Order::Custody(16));
    ends.orders.put(Order::Custody(32));
    pause(1500);
    for event in ends.events.take() {
        assert!(!matches!(event, Event::MetaData(_) | Event::Columns(_)));
    }
    // More than all are all.
    ends.orders.put(Order::Custody(1000));
    let (all, columns) = told(ends, 128);
    assert_eq!(all.sequence_number, first.sequence_number + 2);
    assert_eq!(columns.unwrap().kept.len(), 128);
}

#[test]
fn more_custody_groups_are_told() {
    let (settings, queues, ends) = node(3, free_port());
    let name = crate::network::custody_name(&peer_name(3)).unwrap();
    both(move || run(settings, queues), move || grow(&ends, &name));
}

/// The record of the node with this secret, at 127.0.0.1.
pub(super) fn record_of(secret: u8, tcp: u16, quic: Option<u16>) -> enr::Record {
    let place = Place {
        ip: Some(Ipv4Addr::LOCALHOST),
        tcp,
        udp: free_port(),
        quic,
        ..place()
    };
    let clock = clock();
    let card = place.card(&clock, clock.epoch(milliseconds()));
    let mut builder = Builder::new(1);
    card.write(&mut builder);
    builder.sign(&[secret; 32], &[6; 32]).unwrap()
}

pub(super) fn genesis_status() -> Order {
    Order::Status(StatusV2 {
        fork_digest: [0; 4],
        finalized_root: [0; 32],
        finalized_epoch: 0,
        head_root: [0; 32],
        head_slot: 0,
        earliest_available_slot: 0,
    })
}

/// Waits until a node has met another and has its status, and gives what it knows of it.
fn meet(ends: &Ends) -> beacon_api::Peer {
    let mut peer = None;
    let mut has_status = false;
    // This takes far less, unless the machine is busy.
    for _ in 0..6000 {
        for event in ends.events.take() {
            match event {
                Event::Failed(reason) => panic!("{reason}"),
                Event::Met(_, met) => peer = Some(met),
                Event::Status(..) => has_status = true,
                _ => {}
            }
        }
        if has_status && let Some(peer) = peer.take() {
            return peer;
        }
        pause(10);
    }
    panic!("no node was met");
}

/// A node that dials the other one from its record alone. It is handed the contacts that
/// it wants to dial over TCP.
pub(super) fn dialing_node(
    secret: u8,
    quic: Option<u16>,
    other: enr::Record,
) -> (Settings, Queues, Ends, Queue<Contact>) {
    let (mut settings, mut queues, ends) = node(secret, free_port());
    settings.quic = quic;
    settings.bootnodes = vec![other];
    let contacts = Queue::new();
    queues.contacts = vec![contacts.other_end()];
    (settings, queues, ends, contacts)
}

#[test]
fn nodes_talk_over_quic() {
    let (tcp, quic) = (free_port(), free_port());
    let (mut other_settings, other_queues, theirs) = node(2, tcp);
    other_settings.quic = Some(quic);
    let (settings, queues, ours, contacts) =
        dialing_node(1, Some(free_port()), record_of(2, tcp, Some(quic)));
    both(
        move || run(settings, queues),
        move || {
            both(
                move || run(other_settings, other_queues),
                move || {
                    for ends in [&ours, &theirs] {
                        ends.orders.put(genesis_status());
                        ends.orders.put(Order::Follow(true));
                    }
                    let peer = meet(&ours);
                    assert_eq!(peer.address, format!("/ip4/127.0.0.1/udp/{quic}/quic-v1"));
                    assert!(!peer.is_inbound);
                    let peer = meet(&theirs);
                    assert!(peer.address.ends_with("/quic-v1") && peer.is_inbound);
                    pause(500);
                    // Gossip goes both ways, and a block is many datagrams.
                    for (from, to, data) in [
                        (&ours, &theirs, vec![3; 300_000]),
                        (&theirs, &ours, vec![4; 300_000]),
                    ] {
                        from.orders.put(Order::Publish {
                            topic: Topic::Block,
                            epoch: 2,
                            data: data.clone(),
                        });
                        let got = to.wait("a block", |event| match event {
                            Event::Message { topic, data, .. } => Some((topic, data)),
                            _ => None,
                        });
                        assert!(got.0 == Topic::Block && got.1 == data);
                    }
                    // Nothing was dialed over TCP.
                    assert!(contacts.take().is_empty());
                    for ends in [&ours, &theirs] {
                        for event in ends.events.take() {
                            assert!(!matches!(event, Event::Gone(_)));
                        }
                    }
                },
            )
        },
    );
}

/// A node that this test plays, with one socket for all its connections over QUIC.
struct Dialer {
    socket: UdpSocket,
    identity: Identity,
    random: Random,
    connections: Vec<Connection>,
    /// How many datagrams came for each connection.
    answers: Vec<usize>,
}

impl Dialer {
    fn new(secret: u8) -> Dialer {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let key = SecretKey::new(&[secret; 32], &[9; 32]).unwrap();
        let mut random = Random::new().unwrap();
        let [first, second, third] = [(); 3].map(|()| random.take().unwrap());
        Dialer {
            socket,
            identity: p2p_quic::identity(&key, &first, &second, &third).unwrap(),
            random,
            connections: Vec::new(),
            answers: Vec::new(),
        }
    }

    /// Dials once more, and gives the connection's place.
    fn dial(&mut self, port: u16) -> usize {
        self.socket.connect(("127.0.0.1", port)).unwrap();
        let connection = Connection::dial(
            &self.identity,
            None,
            &udp::entropy(&mut self.random).unwrap(),
            // The other side hangs up if it can't send its gossip.
            Link::protocols(&clock().rules(milliseconds())),
            udp::CONFIG,
            udp::new_cid(&mut self.random).unwrap(),
            udp::new_cid(&mut self.random).unwrap(),
            microseconds(),
        );
        self.connections.push(connection.unwrap());
        self.answers.push(0);
        self.connections.len() - 1
    }

    /// Runs all connections for so many milliseconds, or until there is what is waited for.
    fn run(&mut self, ms: u64, is_done: impl Fn(&Dialer) -> bool) -> bool {
        let end = milliseconds() + ms;
        let mut buffer = [0; 2048];
        while milliseconds() < end {
            for connection in &mut self.connections {
                let _ = connection.tick(microseconds());
                while let Some(datagram) = connection.transmit(microseconds()) {
                    let _ = self.socket.send(&datagram);
                }
            }
            if let Ok(size) = self.socket.recv(&mut buffer) {
                let datagram = &buffer[..size];
                // Behind the first byte, and the version if the header is a long one.
                let start = if datagram[0] & 0x80 == 0 { 1 } else { 6 };
                for (place, connection) in self.connections.iter_mut().enumerate() {
                    if datagram[start..].starts_with(connection.local_cid().as_slice()) {
                        self.answers[place] += 1;
                        let _ = connection.receive(datagram, microseconds());
                    }
                }
            }
            if is_done(self) {
                return true;
            }
        }
        false
    }

    /// Whether a connection is there and stays for a while.
    fn is_let_in(&mut self, place: usize) -> bool {
        assert!(self.run(9000, |all| all.connections[place].is_ready()));
        !self.run(300, |all| {
            let connection = &all.connections[place];
            connection.is_closed() || !connection.is_ready()
        })
    }
}

#[test]
fn a_node_that_is_here_cannot_make_work_by_dialing_again() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut dialer = Dialer::new(7);
            let first = dialer.dial(port);
            assert!(dialer.is_let_in(first));
            // The second time, the other side has to find out who it is.
            let second = dialer.dial(port);
            assert!(!dialer.is_let_in(second));
            // It knows from then on, and doesn't even answer.
            let third = dialer.dial(port);
            assert!(!dialer.run(1000, |all| all.answers[third] > 0));
            assert!(dialer.connections[first].is_ready());
            // Another node at another address can come meanwhile.
            let mut other = Dialer::new(8);
            let place = other.dial(port);
            assert!(other.is_let_in(place));
            // When the first connection is over, the node is let in again. It needn't even
            // dial again, as it repeats its first datagram.
            dialer.run(50, |_| false);
            dialer.connections[first].go_away(0);
            assert!(dialer.is_let_in(third));
        },
    );
}

#[test]
fn a_node_that_hangs_up_at_once_gets_a_rest() {
    let port = free_port();
    let (mut settings, queues, ends) = node(2, free_port());
    settings.quic = Some(port);
    both(
        move || run(settings, queues),
        move || {
            ends.orders.put(genesis_status());
            let mut dialer = Dialer::new(7);
            let hang_up_at_once = |dialer: &mut Dialer| {
                let place = dialer.dial(port);
                assert!(dialer.run(9000, |all| all.connections[place].is_ready()));
                // Until the other side has seen the end of the handshake too.
                dialer.run(100, |_| false);
                dialer.connections[place].go_away(0);
                dialer.run(100, |_| false);
            };
            // Twice may happen, and a longer stay makes good for it.
            hang_up_at_once(&mut dialer);
            hang_up_at_once(&mut dialer);
            let longer = dialer.dial(port);
            assert!(dialer.is_let_in(longer));
            dialer.run(1000, |_| false);
            dialer.connections[longer].go_away(0);
            dialer.run(100, |_| false);
            for _ in 0..3 {
                hang_up_at_once(&mut dialer);
            }
            let next = dialer.dial(port);
            assert!(!dialer.run(1000, |all| all.answers[next] > 0));
            // Another node at another address can come.
            let mut other = Dialer::new(8);
            let place = other.dial(port);
            assert!(other.is_let_in(place));
        },
    );
}

#[test]
fn a_node_without_quic_is_dialed_over_tcp() {
    // Its record names a port for QUIC, but nothing answers there.
    let tcp = free_port();
    let (other_settings, other_queues, theirs) = node(2, tcp);
    let silent = free_port();
    let (settings, queues, ours, contacts) =
        dialing_node(1, Some(free_port()), record_of(2, tcp, Some(silent)));
    both(
        move || run(settings, queues),
        move || {
            both(
                move || run(other_settings, other_queues),
                move || {
                    for ends in [&ours, &theirs] {
                        ends.orders.put(genesis_status());
                    }
                    let start = milliseconds();
                    let mut tried = None;
                    for _ in 0..1000 {
                        if let Some(contact) = contacts.take().pop() {
                            tried = Some(contact);
                            break;
                        }
                        pause(10);
                    }
                    let contact = tried.expect("no TCP dial");
                    let waited = milliseconds() - start;
                    assert!(waited < 5000, "{waited} ms");
                    assert_eq!((contact.port, contact.quic), (tcp, silent));
                    let socket = TcpStream::connect(("127.0.0.1", tcp)).unwrap();
                    ours.dialed.put((contact, Some(socket)));
                    let peer = meet(&ours);
                    assert_eq!(peer.address, format!("/ip4/127.0.0.1/tcp/{tcp}"));
                    meet(&theirs);
                },
            )
        },
    );
}

/// Whether this machine has IPv6 on its loopback. Some containers don't.
fn has_loopback6() -> bool {
    UdpSocket::bind("[::1]:0").is_ok()
}

#[test]
fn one_socket_takes_both_families() {
    use crate::network::listen::{self, Families};
    let all = IpAddr::from(Ipv6Addr::UNSPECIFIED);
    let (socket, families) = listen::udp(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
    assert_eq!(families, Families::V4);
    drop(socket);
    if !has_loopback6() {
        return;
    }
    let (socket, families) = listen::udp(IpAddr::from(Ipv6Addr::LOCALHOST), 0).unwrap();
    assert_eq!(families, Families::V6);
    drop(socket);
    let (socket, families) = listen::udp(all, 0).unwrap();
    assert_eq!(families, Families::BOTH);
    let port = socket.local_addr().unwrap().port();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let four = UdpSocket::bind("127.0.0.1:0").unwrap();
    let six = UdpSocket::bind("[::1]:0").unwrap();
    four.send_to(b"4", ("127.0.0.1", port)).unwrap();
    six.send_to(b"6", ("::1", port)).unwrap();
    let mut buffer = [0; 8];
    for _ in 0..2 {
        let (_, from) = socket.recv_from(&mut buffer).unwrap();
        let from = listen::canonical(from);
        let expected = match buffer[0] {
            b'4' => four.local_addr().unwrap(),
            _ => six.local_addr().unwrap(),
        };
        assert_eq!(from, expected);
        // The answer goes to an IPv4 address mapped into IPv6.
        socket
            .send_to(b"back", listen::to_send(from, families.v6))
            .unwrap();
    }
    for other in [&four, &six] {
        other
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        assert_eq!(other.recv_from(&mut buffer).unwrap().0, 4);
    }
    // The same for TCP.
    let (listener, families) = listen::tcp(all, 0).unwrap();
    assert_eq!(families, Families::BOTH);
    let port = listener.local_addr().unwrap().port();
    for ip in ["127.0.0.1", "::1"] {
        let dialed = TcpStream::connect((ip, port)).unwrap();
        let (_, from) = listener.accept().unwrap();
        assert_eq!(listen::canonical(from), dialed.local_addr().unwrap());
    }
    // A port that is taken is an error, and not a reason to fall back to IPv4.
    assert!(listen::tcp(all, port).is_err());
}

#[test]
fn addresses_of_ipv6_that_others_can_reach() {
    use crate::network::listen::{canonical, is_public6, to_send};
    for (text, is_public) in [
        ("2a01:4f8::1", true),
        ("2600::1", true),
        ("2001:db8::1", false),
        ("2001::1", false),
        ("2002:c000:201::1", false),
        ("fd00::1", false),
        ("fe80::1", false),
        ("::1", false),
        ("::ffff:8.8.8.8", false),
        ("ff02::1", false),
    ] {
        assert_eq!(is_public6(text.parse().unwrap()), is_public, "{text}");
    }
    let four: std::net::SocketAddr = "8.8.8.8:9000".parse().unwrap();
    let mapped: std::net::SocketAddr = "[::ffff:8.8.8.8]:9000".parse().unwrap();
    let six: std::net::SocketAddr = "[2a01:4f8::1]:9000".parse().unwrap();
    assert_eq!(canonical(mapped), four);
    assert_eq!(canonical(six), six);
    assert_eq!(to_send(four, true), mapped);
    assert_eq!(to_send(four, false), four);
    assert_eq!(to_send(six, true), six);
}

#[test]
fn records_have_both_families() {
    let six: Ipv6Addr = "2a01:4f8::1".parse().unwrap();
    let place = Place {
        ip6: Some(six),
        v6: true,
        quic: Some(9001),
        ..place()
    };
    let card = place.card(&clock(), 2);
    let mut builder = Builder::new(1);
    card.write(&mut builder);
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    assert_eq!(record.bytes(b"ip6"), Some(&six.octets()[..]));
    for key in [&b"udp6"[..], b"tcp6", b"quic6"] {
        assert!(record.port(key).is_some());
    }
    let s = Spec::mainnet(Fork::Fulu);
    let found = contact(&s, &record, card.fork.digest).unwrap();
    assert_eq!(
        (found.ip, found.port, found.quic),
        (vec![8, 8, 8, 8], 9000, 9001)
    );
    let elsewhere = found.elsewhere.unwrap();
    assert_eq!(elsewhere.ip, six.octets().to_vec());
    assert_eq!((elsewhere.port, elsewhere.quic), (9000, 9001));
    // Without IPv6, nothing of it is in the record.
    let card = Place { v6: false, ..place }.card(&clock(), 2);
    let mut builder = Builder::new(1);
    card.write(&mut builder);
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    assert!(record.bytes(b"ip6").is_none() && record.port(b"tcp6").is_none());
    assert!(
        contact(&s, &record, card.fork.digest)
            .unwrap()
            .elsewhere
            .is_none()
    );
    // A node of IPv6 alone has nothing of IPv4 in its record.
    let card = Place {
        v4: false,
        v6: true,
        ..place
    }
    .card(&clock(), 2);
    let mut builder = Builder::new(1);
    card.write(&mut builder);
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    assert!(record.bytes(b"ip").is_none() && record.port(b"udp").is_none());
    assert_eq!(record.bytes(b"ip6"), Some(&six.octets()[..]));
    // One with one port for both families, as EIP-778 allows.
    builder.remove(b"udp6");
    builder.remove(b"tcp6");
    builder.remove(b"quic6");
    builder.set_number(b"udp", 9000);
    let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
    let found = contact(&s, &record, card.fork.digest).unwrap();
    assert_eq!((found.ip, found.port), (six.octets().to_vec(), 9000));
    assert!(found.elsewhere.is_none());
    // Ones that can't be any node's: none, and an IPv4 address in IPv6.
    for ip in [
        Ipv6Addr::UNSPECIFIED,
        Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped(),
    ] {
        builder.set(b"ip6", &ip.octets());
        let record = builder.sign(&[5; 32], &[6; 32]).unwrap();
        assert!(contact(&s, &record, card.fork.digest).is_none());
    }
}

/// The record of the node with this secret, at ::1 alone.
/// An address of IPv6 that the user gives is in the record, also on a private network
/// without a way to the internet over IPv6.
#[test]
fn a_private_address_of_ipv6_is_told() {
    if !has_loopback6() {
        return;
    }
    let private: Ipv6Addr = "fd42:6::31".parse().unwrap();
    let (mut settings, queues, ends) = node(4, free_port());
    settings.listen = IpAddr::from(Ipv6Addr::UNSPECIFIED);
    settings.ip6 = Some(private);
    both(
        move || run(settings, queues),
        move || {
            // The record is told when it changes.
            ends.orders.put(Order::Custody(8));
            for _ in 0..500 {
                for event in ends.events.take() {
                    if let Event::Record(text) = event {
                        let record = enr::Record::from_text(&text).unwrap();
                        assert_eq!(record.bytes(b"ip6"), Some(&private.octets()[..]));
                        assert!(record.port(b"tcp6").is_some());
                        return;
                    }
                }
                pause(10);
            }
            panic!("there was no record");
        },
    );
}

fn record6_of(secret: u8, tcp: u16, quic: Option<u16>, also_v4: bool) -> enr::Record {
    let place = Place {
        ip: also_v4.then_some(Ipv4Addr::LOCALHOST),
        ip6: Some(Ipv6Addr::LOCALHOST),
        v4: also_v4,
        v6: true,
        tcp,
        udp: free_port(),
        quic,
        ..place()
    };
    let clock = clock();
    let card = place.card(&clock, clock.epoch(milliseconds()));
    let mut builder = Builder::new(1);
    card.write(&mut builder);
    builder.sign(&[secret; 32], &[6; 32]).unwrap()
}

#[test]
fn nodes_talk_over_quic_and_ipv6() {
    if !has_loopback6() {
        return;
    }
    let (tcp, quic) = (free_port(), free_port());
    let (mut other_settings, other_queues, theirs) = node(2, tcp);
    other_settings.quic = Some(quic);
    other_settings.listen = IpAddr::from(Ipv6Addr::LOCALHOST);
    let (mut settings, queues, ours, contacts) =
        dialing_node(1, Some(free_port()), record6_of(2, tcp, Some(quic), false));
    settings.listen = IpAddr::from(Ipv6Addr::UNSPECIFIED);
    both(
        move || run(settings, queues),
        move || {
            both(
                move || run(other_settings, other_queues),
                move || {
                    for ends in [&ours, &theirs] {
                        ends.orders.put(genesis_status());
                    }
                    let peer = meet(&ours);
                    assert_eq!(peer.address, format!("/ip6/::1/udp/{quic}/quic-v1"));
                    let peer = meet(&theirs);
                    assert!(peer.address.starts_with("/ip6/::1/udp/") && peer.is_inbound);
                    assert!(contacts.take().is_empty());
                },
            )
        },
    );
}

#[test]
fn a_node_is_dialed_at_its_other_address() {
    use crate::network::{Dialer, run_with};
    if !has_loopback6() {
        return;
    }
    // It listens on ::1 alone, but its record has 127.0.0.1 first.
    let tcp = free_port();
    let (mut other_settings, other_queues, theirs) = node(2, tcp);
    other_settings.listen = IpAddr::from(Ipv6Addr::LOCALHOST);
    let (mut settings, mut queues, ours) = node(1, free_port());
    settings.bootnodes = vec![record6_of(2, tcp, None, true)];
    settings.listen = IpAddr::from(Ipv6Addr::UNSPECIFIED);
    let contacts = Queue::new();
    queues.contacts = vec![contacts.other_end()];
    let dialer = Dialer {
        contacts,
        done: ours.dialed.other_end(),
    };
    both(
        move || run_with(vec![dialer], settings, queues),
        move || {
            both(
                move || run(other_settings, other_queues),
                move || {
                    for ends in [&ours, &theirs] {
                        ends.orders.put(genesis_status());
                    }
                    let peer = meet(&ours);
                    assert_eq!(peer.address, format!("/ip6/::1/tcp/{tcp}"));
                    meet(&theirs);
                    // The dialer ends when the network does.
                    drop(ours);
                },
            )
        },
    );
}
