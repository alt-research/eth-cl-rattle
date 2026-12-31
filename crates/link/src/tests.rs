// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::link::Transport;
use crate::*;
use noise::Entropy;
use p2p_address::{Multiaddr, SecretKey};
use p2p_connection::{Connection, Event};
use reqresp::{
    Answer, BlocksByRange, Chunk, Code, ColumnsByRange, Protocol, Request, StatusV1, StatusV2,
    goodbye, write_answer, write_error,
};
use types::{Fork, Seq, SignedBeaconBlock, Spec, Ssz};

const ROOT: [u8; 32] = [7; 32];

fn key(seed: u8) -> SecretKey {
    SecretKey::new(&[seed; 32], &[9; 32]).unwrap()
}

fn entropy(seed: u8) -> Entropy {
    Entropy {
        secret: [seed; 32],
        ephemeral: [seed + 1; 32],
        mask: [seed + 2; 32],
    }
}

fn address() -> Multiaddr {
    Multiaddr::from_text("/ip4/10.0.0.1/tcp/9000").unwrap()
}

fn spec(fork: Fork) -> Spec {
    Spec::mainnet(fork)
}

/// Carries bytes between two links, `step` at a time, until both are quiet.
fn carry(first: &mut Link, second: &mut Link, s: &Spec, step: usize) -> (Vec<News>, Vec<News>) {
    let (mut at_first, mut at_second) = (Vec::new(), Vec::new());
    loop {
        let there = first.take_output();
        for piece in there.chunks(step) {
            at_second.extend(second.receive(s, ROOT, piece));
        }
        let back = second.take_output();
        for piece in back.chunks(step) {
            at_first.extend(first.receive(s, ROOT, piece));
        }
        if there.is_empty() && back.is_empty() {
            return (at_first, at_second);
        }
    }
}

fn both(first: &Spec, second: &Spec) -> (Link, Link) {
    let name = key(2).public().peer_id();
    let dials = Side::Dialed(Some(name));
    (
        Link::new(first, dials, &key(1), &entropy(10), address(), "one").unwrap(),
        Link::new(
            second,
            Side::Accepted,
            &key(2),
            &entropy(20),
            address(),
            "two",
        )
        .unwrap(),
    )
}

fn status(slot: u64) -> (StatusV2, StatusV1) {
    let new = StatusV2 {
        fork_digest: [1, 2, 3, 4],
        finalized_root: [5; 32],
        finalized_epoch: 6,
        head_root: [7; 32],
        head_slot: slot,
        earliest_available_slot: 9,
    };
    let old = StatusV1 {
        fork_digest: new.fork_digest,
        finalized_root: new.finalized_root,
        finalized_epoch: new.finalized_epoch,
        head_root: new.head_root,
        head_slot: new.head_slot,
    };
    (new, old)
}

/// A request of the first, that the second got.
fn asked(news: &[News]) -> (u32, &Request) {
    for item in news {
        if let News::Asked(stream, request) = item {
            return (*stream, request);
        }
    }
    panic!("nothing was asked");
}

/// The chunks that came, and whether the answer has ended well.
fn answer(news: &[News], number: u64) -> (Vec<&Chunk>, bool) {
    let mut chunks = Vec::new();
    let mut has_ended = false;
    for item in news {
        match item {
            News::Chunk(found, chunk) if *found == number => chunks.push(chunk),
            News::Answered(found) if *found == number => has_ended = true,
            _ => {}
        }
    }
    (chunks, has_ended)
}

#[test]
fn both_say_who_they_are_and_gossip() {
    for step in [1, 13, 100_000] {
        let s = spec(Fork::Fulu);
        let (mut first, mut second) = both(&s, &s);
        assert!(first.ask(vec![Request::Ping(1)]).is_none());
        let (at_first, at_second) = carry(&mut first, &mut second, &s, step);
        for (news, name, agent) in [(&at_first, 2, "two"), (&at_second, 1, "one")] {
            let name = key(name).public().peer_id();
            assert!(matches!(&news[0], News::Secured(found) if *found == name));
            assert!(matches!(&news[1], News::Ready));
            let info = news.iter().find_map(|item| match item {
                News::Identified(info) => Some(info),
                _ => None,
            });
            assert_eq!(info.unwrap().agent, agent.as_bytes());
            let is_gossiping = news.iter().any(|item| matches!(item, News::Gossips(_)));
            assert!(is_gossiping);
        }
        let long = vec![3; 3_000_000];
        first.gossip(b"abc");
        first.gossip(&long);
        let (_, at_second) = carry(&mut first, &mut second, &s, step.max(1000));
        assert_eq!(at_second.len(), 2);
        assert!(matches!(&at_second[0], News::Rpc(rpc) if rpc == b"abc"));
        assert!(matches!(&at_second[1], News::Rpc(rpc) if *rpc == long));
        assert!(first.error().is_none() && second.error().is_none());
    }
}

#[test]
fn requests_get_answers() {
    for step in [1, 13, 100_000] {
        let s = spec(Fork::Fulu);
        let (mut first, mut second) = both(&s, &s);
        carry(&mut first, &mut second, &s, step);
        let (new, old) = status(8);
        let request = vec![Request::StatusV2(new), Request::StatusV1(old)];
        let number = first.ask(request).unwrap();
        let (_, at_second) = carry(&mut first, &mut second, &s, step);
        let (stream, request) = asked(&at_second);
        assert!(*request == Request::StatusV2(new));
        let reply = Answer::StatusV2(status(20).0);
        second.send(stream, &write_answer(&s, ROOT, &reply));
        second.finish(stream);
        assert!(!second.is_answering(stream));
        let (at_first, _) = carry(&mut first, &mut second, &s, step);
        let (chunks, has_ended) = answer(&at_first, number);
        assert!(has_ended && chunks.len() == 1);
        assert!(*chunks[0] == Chunk::Data(Fork::Fulu, reply));

        // A request without a body, and one whose answer has many chunks.
        let number = first.ask(vec![Request::MetaDataV3]).unwrap();
        let (_, at_second) = carry(&mut first, &mut second, &s, step);
        let (stream, request) = asked(&at_second);
        assert!(*request == Request::MetaDataV3);
        second.send(stream, &write_error(Code::ServerError, b"no"));
        second.finish(stream);
        let (at_first, _) = carry(&mut first, &mut second, &s, step);
        let (chunks, has_ended) = answer(&at_first, number);
        assert!(has_ended);
        assert!(*chunks[0] == Chunk::Error(Code::ServerError, b"no".to_vec()));

        let range = BlocksByRange {
            start_slot: 0,
            count: 3,
            step: 1,
        };
        let number = first.ask(vec![Request::BlocksByRange(range)]).unwrap();
        let (_, at_second) = carry(&mut first, &mut second, &s, step);
        let (stream, _) = asked(&at_second);
        let mut found = 0;
        for _ in 0..3 {
            let block = Answer::Block(SignedBeaconBlock::zero(&spec(Fork::Phase0)));
            second.send(stream, &write_answer(&s, ROOT, &block));
            let (at_first, _) = carry(&mut first, &mut second, &s, step);
            let (chunks, has_ended) = answer(&at_first, number);
            found += chunks.len();
            assert_eq!(has_ended, found == 3);
        }
    }
}

#[test]
fn a_node_without_a_version_gets_another() {
    let s = spec(Fork::Gloas);
    let (mut first, mut second) = both(&s, &s);
    carry(&mut first, &mut second, &s, 1000);
    let (new, old) = status(8);
    let versions = vec![Request::StatusV1(old), Request::StatusV2(new)];
    first.ask(versions).unwrap();
    let (_, at_second) = carry(&mut first, &mut second, &s, 1000);
    assert!(*asked(&at_second).1 == Request::StatusV2(new));
    let number = first.ask(vec![Request::MetaDataV2]).unwrap();
    let (at_first, _) = carry(&mut first, &mut second, &s, 1000);
    let is_unknown = |item: &News| matches!(item, News::Failed(n, Reason::Unknown) if *n == number);
    assert!(at_first.iter().any(is_unknown));
    assert!(first.is_ready());
}

/// A connection that goes on when a fork begins has the methods of that fork from then on.
#[test]
fn a_fork_begins() {
    let (old, new) = (spec(Fork::Electra), spec(Fork::Fulu));
    let (mut first, mut second) = both(&old, &old);
    carry(&mut first, &mut second, &old, 1000);
    let (status, _) = status(8);
    first.ask(vec![Request::StatusV2(status)]).unwrap();
    let (_, at_second) = carry(&mut first, &mut second, &old, 1000);
    assert!(*asked(&at_second).1 == Request::StatusV2(status));
    let columns = Request::ColumnsByRange(ColumnsByRange {
        start_slot: 1,
        count: 2,
        columns: Seq::new(vec![3]),
    });
    let number = first.ask(vec![columns.clone()]).unwrap();
    let (at_first, at_second) = carry(&mut first, &mut second, &old, 1000);
    assert!(!at_second.iter().any(|item| matches!(item, News::Asked(..))));
    let has_failed = |item: &News| matches!(item, News::Failed(n, _) if *n == number);
    assert!(at_first.iter().any(has_failed));
    first.ask(vec![columns.clone()]).unwrap();
    let (_, at_second) = carry(&mut first, &mut second, &new, 1000);
    assert!(*asked(&at_second).1 == columns);
}

#[test]
fn requests_that_are_given_up() {
    let s = spec(Fork::Fulu);
    let (mut first, mut second) = both(&s, &s);
    carry(&mut first, &mut second, &s, 1000);
    let number = first.ask(vec![Request::Ping(1)]).unwrap();
    let (_, at_second) = carry(&mut first, &mut second, &s, 1000);
    let (stream, _) = asked(&at_second);
    first.cancel(number);
    let (at_first, _) = carry(&mut first, &mut second, &s, 1000);
    assert!(at_first.is_empty());
    assert!(!second.is_answering(stream));
    // This does nothing any more.
    second.send(stream, b"x");
    second.finish(stream);
    first
        .ask(vec![Request::Goodbye(goodbye::SHUTDOWN)])
        .unwrap();
    let (_, at_second) = carry(&mut first, &mut second, &s, 1000);
    assert!(*asked(&at_second).1 == Request::Goodbye(goodbye::SHUTDOWN));
    first.close();
    carry(&mut first, &mut second, &s, 1000);
    assert!(second.error().is_some());
}

/// A node that has a good key, but sends nonsense on the streams.
#[test]
fn nonsense() {
    let s = spec(Fork::Fulu);
    let mut state = 1u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    let config = yamux::Config {
        window: 1 << 20,
        most_streams: 100,
    };
    let mut refused = 0;
    for round in 0..300 {
        let mut bad = Connection::dial(&key(1), None, &entropy(10), Vec::new(), config).unwrap();
        let mut link =
            Link::new(&s, Side::Accepted, &key(2), &entropy(20), address(), "two").unwrap();
        let mut streams: Vec<u32> = Vec::new();
        for turn in 0..40 {
            let out = bad.take_output();
            for item in link.receive(&s, ROOT, &out) {
                match item {
                    News::AskedBadly(_) => refused += 1,
                    News::Asked(stream, _) => link.send(stream, b"\x01"),
                    _ => {}
                }
            }
            if round % 3 == 0 && turn == 20 {
                link.ask(vec![Request::Ping(1), Request::MetaDataV3]);
            }
            let back = link.take_output();
            let Ok(events) = bad.receive(&back) else {
                break;
            };
            for event in events {
                if let Event::Opened { stream, .. } = event {
                    streams.push(stream);
                }
            }
            if bad.is_ready() {
                let protocol = reqresp::PROTOCOLS[next() % reqresp::PROTOCOLS.len()];
                let name = match next() % 4 {
                    0 => b"/meshsub/1.1.0".to_vec(),
                    1 => b"/ipfs/id/1.0.0".to_vec(),
                    _ => protocol.id().as_bytes().to_vec(),
                };
                if let Some(stream) = bad.open(vec![name]) {
                    streams.push(stream);
                }
                let stream = streams[next() % streams.len()];
                let noise: Vec<u8> = (0..next() % 60).map(|_| next() as u8).collect();
                match next() % 6 {
                    0 => bad.finish(stream),
                    1 => bad.reset(stream),
                    _ => {
                        bad.send(stream, &noise);
                    }
                }
            }
        }
    }
    assert!(refused > 100, "{refused}");
}

/// Carries bytes between a connection that a test drives and a link, until both are quiet.
fn carry_raw(bad: &mut Connection, link: &mut Link, s: &Spec) -> (Vec<News>, Vec<Event>) {
    let (mut news, mut events) = (Vec::new(), Vec::new());
    loop {
        let there = bad.take_output();
        news.extend(link.receive(s, ROOT, &there));
        let back = link.take_output();
        events.extend(bad.receive(&back).unwrap());
        if there.is_empty() && back.is_empty() {
            return (news, events);
        }
    }
}

/// A node may open many streams for its gossip, and each could hold most of a long RPC that
/// never ends. Only the newest one is read, as in the other clients.
#[test]
fn only_the_newest_stream_of_gossip_is_read() {
    let s = spec(Fork::Fulu);
    let config = yamux::Config {
        window: 1 << 20,
        most_streams: 100,
    };
    let gossip = vec![b"/meshsub/1.1.0".to_vec()];
    let mut bad = Connection::dial(&key(1), None, &entropy(10), gossip.clone(), config).unwrap();
    let mut link = Link::new(&s, Side::Accepted, &key(2), &entropy(20), address(), "two").unwrap();
    carry_raw(&mut bad, &mut link, &s);
    assert!(bad.is_ready() && link.is_ready());
    let rpc = vec![5; 100_000];
    let mut framed = Vec::new();
    p2p_wire::put_framed(&mut framed, &rpc);
    let (start, end) = framed.split_at(framed.len() / 2);
    let mut streams = Vec::new();
    for _ in 0..4 {
        let stream = bad.open(gossip.clone()).unwrap();
        assert!(bad.send(stream, start));
        streams.push(stream);
    }
    let (_, events) = carry_raw(&mut bad, &mut link, &s);
    let resets = events
        .iter()
        .filter(|event| matches!(event, Event::Reset(_)))
        .count();
    for stream in &streams {
        bad.send(*stream, end);
    }
    let (news, _) = carry_raw(&mut bad, &mut link, &s);
    let whole = news
        .iter()
        .filter(|item| matches!(item, News::Rpc(found) if *found == rpc))
        .count();
    assert_eq!((whole, resets), (1, 3));
    assert!(link.error().is_none());
}

/// The parts of requests that never end are in memory, so only two of a kind may be on their
/// way in at once.
#[test]
fn few_requests_come_in_at_once() {
    let s = spec(Fork::Fulu);
    let config = yamux::Config {
        window: 1 << 20,
        most_streams: 100,
    };
    let gossip = vec![b"/meshsub/1.1.0".to_vec()];
    let mut bad = Connection::dial(&key(1), None, &entropy(10), gossip, config).unwrap();
    let mut link = Link::new(&s, Side::Accepted, &key(2), &entropy(20), address(), "two").unwrap();
    carry_raw(&mut bad, &mut link, &s);
    let ping = reqresp::write_request(&s, &Request::Ping(7));
    let (start, end) = ping.split_at(ping.len() - 1);
    let open = |bad: &mut Connection, request: Request, bytes: &[u8]| {
        let name = request.protocol().id().as_bytes().to_vec();
        let stream = bad.open(vec![name]).unwrap();
        assert!(bad.send(stream, bytes));
        stream
    };
    let resets = |events: &[Event]| {
        let mut found = Vec::new();
        for event in events {
            if let Event::Reset(stream) = event {
                found.push(*stream);
            }
        }
        found
    };
    let first = open(&mut bad, Request::Ping(7), start);
    let second = open(&mut bad, Request::Ping(7), start);
    let (news, events) = carry_raw(&mut bad, &mut link, &s);
    assert!(news.is_empty() && resets(&events).is_empty());
    // A third one that isn't whole has no room, but one of another kind does, and so has one
    // that comes at once.
    let third = open(&mut bad, Request::Ping(7), start);
    let goodbye = Request::Goodbye(goodbye::SHUTDOWN);
    let other = open(&mut bad, goodbye.clone(), &[]);
    open(&mut bad, Request::Ping(7), &ping);
    let (news, events) = carry_raw(&mut bad, &mut link, &s);
    assert_eq!(resets(&events), [third]);
    let asked = |news: &[News]| {
        let is_ping = |item: &&News| matches!(item, News::Asked(_, Request::Ping(7)));
        news.iter().filter(is_ping).count()
    };
    assert_eq!(asked(&news), 1);
    // Once one of them is whole, there is room again.
    bad.send(first, end);
    let (news, events) = carry_raw(&mut bad, &mut link, &s);
    assert!(asked(&news) == 1 && resets(&events).is_empty());
    let last = open(&mut bad, Request::Ping(7), start);
    carry_raw(&mut bad, &mut link, &s);
    bad.send(second, end);
    bad.send(last, end);
    bad.send(other, &reqresp::write_request(&s, &goodbye));
    let (news, _) = carry_raw(&mut bad, &mut link, &s);
    assert_eq!(asked(&news), 2);
    assert!(
        news.iter()
            .any(|item| matches!(item, News::Asked(_, found) if *found == goodbye))
    );
    assert!(!news.iter().any(|item| matches!(item, News::AskedBadly(_))));
}

#[test]
fn names_of_protocols() {
    for protocol in reqresp::PROTOCOLS {
        assert_eq!(Protocol::from_id(protocol.id()), Some(protocol));
    }
}

/// The time when the links over QUIC begin, in microseconds since 1970: certificates of
/// libp2p are good from 1975 on.
const START: u64 = 1_800_000_000_000_000;

/// Two links over QUIC, the first of which has dialed the second.
fn both_over_quic(s: &Spec) -> (Link, Link) {
    let protocols = Link::protocols(s);
    let cid = |seed: u8| quic::ConnectionId::new(&[seed; 8]).unwrap();
    let tls_entropy = |seed: u8| tls::Entropy {
        random: [seed; 32],
        share: [seed + 1; 32],
        signing: [seed + 2; 32],
    };
    let identity = |seed: u8| {
        p2p_quic::identity(&key(seed), &[seed; 32], &[seed + 3; 32], &[seed + 4; 32]).unwrap()
    };
    let mut dialer = p2p_quic::Connection::dial(
        &identity(1),
        Some(key(2).public().peer_id()),
        &tls_entropy(10),
        protocols.clone(),
        quic_config(),
        cid(1),
        cid(2),
        START,
    )
    .unwrap();
    // The endpoint lets the first datagram in, and the connection takes it then.
    let endpoint = quic::Endpoint::new([5; 32], [6; 32]);
    let first = dialer.transmit(START).unwrap();
    let quic::Route::New(accepted) = endpoint.route(&first, b"here", START, &[7; 32], true, false)
    else {
        panic!("the first datagram isn't let in");
    };
    let listener = p2p_quic::Connection::accept(
        &identity(2),
        &tls_entropy(20),
        protocols,
        quic_config(),
        &accepted,
        cid(3),
        endpoint.reset_token(&cid(3)),
        START,
    )
    .unwrap();
    let quic_address = || Multiaddr::from_text("/ip4/10.0.0.1/udp/9000/quic-v1").unwrap();
    let first_link = Link::quic(s, dialer, &key(1), quic_address(), "one");
    let mut second_link = Link::quic(s, listener, &key(2), quic_address(), "two");
    // The first datagram is given again, as the endpoint has only looked at it.
    let news = second_link.receive_datagram(s, ROOT, &first, START);
    assert!(news.is_empty());
    assert!(first_link.error().is_none());
    (first_link, second_link)
}

fn quic_config() -> quic::Config {
    quic::Config {
        idle_timeout: 10_000_000,
        keep_alive: 0,
        stream_window: 1024 * 1024,
        connection_window: 4 * 1024 * 1024,
        most_streams: 128,
        datagram_size: 1350,
    }
}

/// The timer that a link has noted has to be the one that its connection has now.
fn check_timer(link: &Link) {
    let Transport::Quic(connection) = &link.connection else {
        panic!("it isn't over QUIC");
    };
    assert_eq!(link.deadline(), connection.deadline());
}

/// One round of datagrams between two links over QUIC, each flight in the other order. The
/// time goes on by a millisecond, or to the next timer when nothing is sent. Gives false
/// when both are quiet and wait for no timer but idleness.
fn round_quic(
    first: &mut Link,
    second: &mut Link,
    s: &Spec,
    now: &mut u64,
    news: (&mut Vec<News>, &mut Vec<News>),
) -> bool {
    let (at_first, at_second) = news;
    check_timer(first);
    check_timer(second);
    *now += 1000;
    at_first.extend(first.tick(s, ROOT, *now));
    at_second.extend(second.tick(s, ROOT, *now));
    let mut there = Vec::new();
    while let Some(datagram) = first.transmit(*now) {
        there.push(datagram);
    }
    let mut back = Vec::new();
    while let Some(datagram) = second.transmit(*now) {
        back.push(datagram);
    }
    check_timer(first);
    check_timer(second);
    if there.is_empty() && back.is_empty() {
        let next = [first.deadline(), second.deadline()]
            .into_iter()
            .flatten()
            .min();
        return match next {
            Some(next) if next < *now + 5_000_000 => {
                *now = next.max(*now);
                true
            }
            _ => false,
        };
    }
    for datagram in there.iter().rev() {
        at_second.extend(second.receive_datagram(s, ROOT, datagram, *now));
    }
    for datagram in back.iter().rev() {
        at_first.extend(first.receive_datagram(s, ROOT, datagram, *now));
    }
    true
}

/// Carries datagrams until both links are quiet.
fn carry_quic(
    first: &mut Link,
    second: &mut Link,
    s: &Spec,
    now: &mut u64,
) -> (Vec<News>, Vec<News>) {
    let (mut at_first, mut at_second) = (Vec::new(), Vec::new());
    for _ in 0..10_000 {
        if !round_quic(first, second, s, now, (&mut at_first, &mut at_second)) {
            return (at_first, at_second);
        }
    }
    panic!("the links don't get quiet");
}

/// The windows of a connection count the bytes of all its streams, also of those that ended
/// or were given up. If some were forgotten, the connection would stand still after a while.
#[test]
fn a_connection_over_quic_carries_answers_without_end() {
    let s = spec(Fork::Fulu);
    let (mut first, mut second) = both_over_quic(&s);
    let mut now = START;
    carry_quic(&mut first, &mut second, &s, &mut now);
    let bellatrix = spec(Fork::Bellatrix);
    let mut block = SignedBeaconBlock::zero(&bellatrix);
    block.message.slot = s.start_of(Fork::Bellatrix) * s.slots_per_epoch;
    let mut random = 1u32;
    let noise = (0..300_000).map(|_| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 24) as u8
    });
    let transactions = &mut block.message.body.execution_payload.transactions;
    transactions.push(Seq::new(noise.collect()));
    let bytes = write_answer(&s, ROOT, &Answer::Block(block));
    assert!(bytes.len() > 300_000, "{} bytes", bytes.len());
    let range = BlocksByRange {
        start_slot: 0,
        count: 2,
        step: 1,
    };
    // All in all, this is many times what may wait at once.
    for round in 0..60 {
        let number = first.ask(vec![Request::BlocksByRange(range)]).unwrap();
        let (mut at_first, mut at_second) = (Vec::new(), Vec::new());
        for _ in 0..8 {
            let news = (&mut at_first, &mut at_second);
            round_quic(&mut first, &mut second, &s, &mut now, news);
        }
        let (stream, _) = asked(&at_second);
        if round == 1 {
            let (prefix, rest) = bytes.split_at(150_000);
            second.send(stream, prefix);
            carry_quic(&mut first, &mut second, &s, &mut now);
            assert!(first.answer_progress(number) >= 64 * 1024);
            assert_eq!(first.answer_progress(number + 1), 0);
            second.send(stream, rest);
            let (more, _) = carry_quic(&mut first, &mut second, &s, &mut now);
            at_first.extend(more);
            assert_eq!(first.answer_progress(number), 0);
        } else {
            second.send(stream, &bytes);
        }
        second.send(stream, &bytes);
        if round % 3 == 0 {
            // The asker loses its patience while the answer is on its way.
            for _ in 0..round % 7 {
                let news = (&mut at_first, &mut at_second);
                round_quic(&mut first, &mut second, &s, &mut now, news);
            }
            first.cancel(number);
        }
        let (more, _) = carry_quic(&mut first, &mut second, &s, &mut now);
        at_first.extend(more);
        let (chunks, has_ended) = answer(&at_first, number);
        assert!(
            round % 3 == 0 || (has_ended && chunks.len() == 2),
            "round {round}"
        );
    }
    assert!(first.error().is_none() && second.error().is_none());
}

#[test]
fn both_say_who_they_are_and_gossip_over_quic() {
    let s = spec(Fork::Fulu);
    let (mut first, mut second) = both_over_quic(&s);
    assert!(first.is_quic() && second.is_quic());
    let mut now = START;
    let (at_first, at_second) = carry_quic(&mut first, &mut second, &s, &mut now);
    for (news, name, agent) in [(&at_first, 2, "two"), (&at_second, 1, "one")] {
        let name = key(name).public().peer_id();
        assert!(matches!(&news[0], News::Secured(found) if *found == name));
        assert!(matches!(&news[1], News::Ready));
        let info = news.iter().find_map(|item| match item {
            News::Identified(info) => Some(info),
            _ => None,
        });
        assert_eq!(info.unwrap().agent, agent.as_bytes());
        assert!(news.iter().any(|item| matches!(item, News::Gossips(_))));
    }
    // Both agree on ChaCha20-Poly1305, which is much faster here than AES-GCM.
    for link in [&first, &second] {
        assert_eq!(link.suite(), Some("TLS_CHACHA20_POLY1305_SHA256"));
    }
    // An RPC sent as soon as gossip is agreed on comes after the news of that on the other
    // side too, however the datagrams are ordered, since gossipsub drops what comes from a
    // node that it doesn't know yet. Both send at once, as gossipsub does.
    for reversed in [false, true] {
        let (mut first, mut second) = both_over_quic(&s);
        if reversed {
            std::mem::swap(&mut first, &mut second);
        }
        let mut now = START;
        let (mut at_first, mut at_second) = (Vec::new(), Vec::new());
        let mut has_sent = [false, false];
        for _ in 0..10_000 {
            let goes_on = round_quic(
                &mut first,
                &mut second,
                &s,
                &mut now,
                (&mut at_first, &mut at_second),
            );
            let sides = [(&at_first, &mut first), (&at_second, &mut second)];
            for ((news, link), sent) in sides.into_iter().zip(has_sent.iter_mut()) {
                if !*sent && news.iter().any(|item| matches!(item, News::Gossips(_))) {
                    link.gossip(b"early");
                    *sent = true;
                }
            }
            if !goes_on {
                break;
            }
        }
        for news in [&at_first, &at_second] {
            let gossips = news
                .iter()
                .position(|item| matches!(item, News::Gossips(_)));
            let rpc = news
                .iter()
                .position(|item| matches!(item, News::Rpc(rpc) if rpc == b"early"));
            assert!(gossips.unwrap() < rpc.unwrap(), "{reversed}");
        }
    }

    let long = vec![3; 3_000_000];
    first.gossip(b"abc");
    first.gossip(&long);
    let (_, at_second) = carry_quic(&mut first, &mut second, &s, &mut now);
    assert_eq!(at_second.len(), 2);
    assert!(matches!(&at_second[0], News::Rpc(rpc) if rpc == b"abc"));
    assert!(matches!(&at_second[1], News::Rpc(rpc) if *rpc == long));
    assert!(first.error().is_none() && second.error().is_none());

    // The end has a timer of its own.
    let before = first.deadline();
    first.close();
    check_timer(&first);
    assert_ne!(first.deadline(), before);
    carry_quic(&mut first, &mut second, &s, &mut now);
    assert!(second.error().is_some());
}

const MIB: usize = 1 << 20;

#[test]
fn slow_is_not_stuck() {
    // Nothing waits.
    let mut progress = Progress::NONE;
    assert!(!progress.is_stuck(0, 0, 0) && !progress.is_stuck(5, 0, 10 * PATIENCE));
    // Just enough is taken, and just too little.
    let given = 10 * LEAST;
    for (taken, is_stuck) in [(LEAST, false), (LEAST - 1, true)] {
        let mut progress = Progress::NONE;
        let waiting = |taken: u64| (given - taken) as usize;
        assert!(!progress.is_stuck(given, waiting(0), 1000));
        assert!(!progress.is_stuck(given, waiting(taken), 999 + PATIENCE));
        let mut now = 1000 + PATIENCE;
        assert_eq!(progress.is_stuck(given, waiting(taken), now), is_stuck);
        // The next bytes have as much time again.
        if !is_stuck {
            now += PATIENCE - 2;
            assert!(!progress.is_stuck(given, waiting(taken), now));
            assert!(progress.is_stuck(given, waiting(taken), now + 1));
        }
    }
    // Even a few bytes have to be taken, but not more than there were.
    let mut progress = Progress::NONE;
    assert!(!progress.is_stuck(100, 100, 0));
    assert!(progress.is_stuck(100, 1, PATIENCE));
    let mut progress = Progress::NONE;
    for second in 0..1000u64 {
        // Something always waits, and all that waited is taken a second later.
        assert!(!progress.is_stuck(100 * second + 100, 100, 1000 * second));
    }
}

/// A node that a test drives, over TCP: it takes nothing unless the test does.
fn raw(s: &Spec) -> (Connection, Link) {
    let config = yamux::Config {
        window: MIB as u32,
        most_streams: 100,
    };
    let gossip = vec![b"/meshsub/1.1.0".to_vec()];
    let mut bad = Connection::dial(&key(1), None, &entropy(10), gossip, config).unwrap();
    let mut link = Link::new(s, Side::Accepted, &key(2), &entropy(20), address(), "two").unwrap();
    carry_raw(&mut bad, &mut link, s);
    assert!(bad.is_ready() && link.is_ready());
    (bad, link)
}

/// A request of a node that a test drives, and the stream on which it is to be answered.
fn raw_request(bad: &mut Connection, link: &mut Link, s: &Spec, request: Request) -> (u32, u32) {
    let name = request.protocol().id().as_bytes().to_vec();
    let stream = bad.open(vec![name]).unwrap();
    assert!(bad.send(stream, &reqresp::write_request(s, &request)));
    bad.finish(stream);
    let (news, _) = carry_raw(bad, link, s);
    (stream, asked(&news).0)
}

fn blocks() -> Request {
    Request::BlocksByRange(BlocksByRange {
        start_slot: 0,
        count: 1,
        step: 1,
    })
}

fn columns() -> Request {
    Request::ColumnsByRange(ColumnsByRange {
        start_slot: 0,
        count: 1,
        columns: Seq::new(vec![3]),
    })
}

/// What a node doesn't take is counted, also once its stream is finished, and an answer of which
/// it takes nothing for a while is cut off. One that it takes slowly goes on.
#[test]
fn answers_that_are_not_taken_are_cut_off() {
    let s = spec(Fork::Fulu);
    let (mut bad, mut link) = raw(&s);
    let (slow, first) = raw_request(&mut bad, &mut link, &s, blocks());
    let (stuck, second) = raw_request(&mut bad, &mut link, &s, blocks());
    let (_, third) = raw_request(&mut bad, &mut link, &s, columns());
    link.count();
    assert_eq!(
        (link.waits(), link.answers(Protocol::BlocksByRange, 0)),
        (0, 0)
    );
    for stream in [first, second] {
        link.send(stream, &vec![7; 3 * MIB]);
        link.send(stream, &vec![7; MIB]);
        link.finish(stream);
    }
    // As many as there can be, until they are counted again.
    assert_eq!((link.waits(), link.answers_wait()), (8 * MIB, 8 * MIB));
    carry_raw(&mut bad, &mut link, &s);
    link.count();
    // Of each, a window is on its way.
    // Agreeing on the protocol took a few bytes of it.
    let names = link.waits() - 6 * MIB;
    assert!(names < 200);
    assert_eq!(link.answers_wait(), link.waits());
    assert_eq!(link.answers(Protocol::BlocksByRange, 0), 2);
    assert_eq!(link.answers(Protocol::ColumnsByRange, 0), 0);
    // The third one has no answer yet, which isn't the other node's fault.
    assert_eq!(link.look(1000), 0);
    bad.consumed(slow, MIB / 2);
    carry_raw(&mut bad, &mut link, &s);
    assert_eq!(link.look(999 + PATIENCE), 0);
    // The window opens again for all that was used, so also for the name of the protocol.
    assert_eq!(link.waits(), 5 * MIB + MIB / 2 + names / 2);
    assert_eq!(link.look(1000 + PATIENCE), 1);
    let (_, events) = carry_raw(&mut bad, &mut link, &s);
    let cut = |event: &&Event| matches!(event, Event::Reset(_));
    assert_eq!(events.iter().filter(cut).count(), 1);
    assert!(events.contains(&Event::Reset(stuck)));
    link.count();
    assert_eq!(link.waits(), 2 * MIB + MIB / 2);
    assert_eq!(link.answers(Protocol::BlocksByRange, 0), 1);
    assert!(link.is_answering(third));
    // What is left comes, and nothing is counted then.
    for _ in 0..8 {
        bad.consumed(slow, MIB / 2);
        carry_raw(&mut bad, &mut link, &s);
    }
    link.count();
    assert_eq!(
        (link.waits(), link.answers(Protocol::BlocksByRange, 0)),
        (0, 0)
    );
    assert_eq!(link.look(10 * PATIENCE), 0);
    assert!(link.error().is_none());
}

/// Over QUIC, the bytes of a stream that was cut off stay until the other node confirms that. One
/// that doesn't has to go.
#[test]
fn a_node_over_quic_cannot_keep_what_was_cut_off() {
    let s = spec(Fork::Fulu);
    for confirms in [true, false] {
        let (mut first, mut second) = both_over_quic(&s);
        let mut now = START;
        carry_quic(&mut first, &mut second, &s, &mut now);
        first.ask(vec![blocks()]).unwrap();
        let (_, at_second) = carry_quic(&mut first, &mut second, &s, &mut now);
        let (stream, _) = asked(&at_second);
        second.send(stream, &vec![7; 4 * MIB]);
        second.finish(stream);
        assert_eq!(second.look(0), 0);
        assert_eq!(second.look(PATIENCE), 1);
        second.count();
        assert_eq!(second.waits(), 4 * MIB);
        if confirms {
            carry_quic(&mut first, &mut second, &s, &mut now);
        }
        assert_eq!(second.look(PATIENCE + 1000), 0);
        assert_eq!(second.waits(), if confirms { 0 } else { 4 * MIB });
        assert_eq!(second.look(2 * PATIENCE + 999), 0);
        assert!(second.error().is_none());
        assert_eq!(second.look(2 * PATIENCE + 1000), 0);
        assert_eq!(second.error().is_none(), confirms);
    }
}

/// The stream for gossip can't be cut off, so a node that takes nothing of it has to go.
#[test]
fn gossip_that_is_not_taken_ends_the_connection() {
    let s = spec(Fork::Fulu);
    for takes in [true, false] {
        let (mut bad, mut link) = raw(&s);
        // It is agreed on already, and has a window of 1 MiB.
        link.gossip(&vec![7; 2 * MIB]);
        let (_, events) = carry_raw(&mut bad, &mut link, &s);
        let gossip = events.iter().find_map(|event| match event {
            Event::Data(stream, _) => Some(*stream),
            _ => None,
        });
        assert_eq!(link.look(0), 0);
        assert!(link.waits() > MIB && link.answers_wait() == 0);
        if takes {
            bad.consumed(gossip.unwrap(), MIB / 2);
            carry_raw(&mut bad, &mut link, &s);
        }
        assert_eq!(link.look(PATIENCE - 1), 0);
        assert!(link.error().is_none());
        link.look(PATIENCE);
        assert_eq!(link.error().is_none(), takes);
    }
}

/// An RPC that has begun has to end, and the next one has its own time.
#[test]
fn rpcs_that_do_not_end_are_counted() {
    let s = spec(Fork::Fulu);
    let (mut bad, mut link) = raw(&s);
    let mut framed = Vec::new();
    p2p_wire::put_framed(&mut framed, &vec![5; 100_000]);
    let (start, end) = framed.split_at(60_000);
    assert_eq!(link.unfinished(1), None);
    let gossip = || vec![b"/meshsub/1.1.0".to_vec()];
    let stream = bad.open(gossip()).unwrap();
    bad.send(stream, start);
    carry_raw(&mut bad, &mut link, &s);
    assert_eq!(link.unfinished(5), Some((5, 60_000)));
    assert_eq!(link.unfinished(9), Some((5, 60_000)));
    // It ends, and the next one begins in the same bytes.
    bad.send(stream, end);
    bad.send(stream, &start[..100]);
    let (news, _) = carry_raw(&mut bad, &mut link, &s);
    assert!(news.iter().any(|item| matches!(item, News::Rpc(_))));
    assert_eq!(link.unfinished(20), Some((20, 100)));
    // A new stream takes the place of the old one.
    let other = bad.open(gossip()).unwrap();
    carry_raw(&mut bad, &mut link, &s);
    assert_eq!(link.unfinished(30), None);
    bad.send(other, start);
    carry_raw(&mut bad, &mut link, &s);
    assert_eq!(link.unfinished(40), Some((40, 60_000)));
    bad.reset(other);
    carry_raw(&mut bad, &mut link, &s);
    assert_eq!(link.unfinished(50), None);
    let last = bad.open(gossip()).unwrap();
    bad.send(last, start);
    carry_raw(&mut bad, &mut link, &s);
    link.look(60);
    link.look(60 + RPC_PATIENCE);
    assert!(link.error().is_none());
    link.look(61 + RPC_PATIENCE);
    assert_eq!(link.error(), Some("an RPC takes too long"));
}

/// Many small answers between two looks take no more memory, or time to find one of them.
#[test]
fn answers_that_were_taken_are_forgotten() {
    let s = spec(Fork::Fulu);
    let (mut first, mut second) = both_over_quic(&s);
    let mut now = START;
    carry_quic(&mut first, &mut second, &s, &mut now);
    let mut most = 0;
    for number in 0..1000 {
        first.ask(vec![Request::Ping(number)]).unwrap();
        let (_, at_second) = carry_quic(&mut first, &mut second, &s, &mut now);
        let (stream, _) = asked(&at_second);
        assert!(second.is_awaited(stream));
        second.send(stream, &write_answer(&s, ROOT, &Answer::Ping(number)));
        second.finish(stream);
        carry_quic(&mut first, &mut second, &s, &mut now);
        most = most.max(second.outgoing.len());
    }
    assert!(most <= crate::link::MOST_OUTGOING, "{most}");
    second.count();
    // What is left is the stream for gossip.
    assert_eq!((second.outgoing.len(), second.waits()), (1, 0));
    // Over QUIC, a node that gives up only says that it reads no more.
    let number = first.ask(vec![blocks()]).unwrap();
    let (_, at_second) = carry_quic(&mut first, &mut second, &s, &mut now);
    let (stream, _) = asked(&at_second);
    assert!(second.is_awaited(stream));
    first.cancel(number);
    carry_quic(&mut first, &mut second, &s, &mut now);
    assert!(second.is_answering(stream) && !second.is_awaited(stream));
    second.send(stream, &vec![7; MIB]);
    assert_eq!(second.waits(), 0);
    second.finish(stream);
    second.count();
    assert_eq!(second.outgoing.len(), 1);
}

/// A node that has read an answer may ask for the next one before it has confirmed the last bytes.
/// So the end of an answer isn't one that is still open.
#[test]
fn the_end_of_an_answer_is_not_an_open_one() {
    let s = spec(Fork::Fulu);
    let (mut first, mut second) = both_over_quic(&s);
    let mut now = START;
    carry_quic(&mut first, &mut second, &s, &mut now);
    first.ask(vec![blocks()]).unwrap();
    let (_, at_second) = carry_quic(&mut first, &mut second, &s, &mut now);
    let (stream, _) = asked(&at_second);
    second.send(stream, &vec![7; 1000]);
    second.count();
    assert_eq!(second.waits(), 1000);
    for (little, count) in [(0, 1), (999, 1), (1000, 0)] {
        assert_eq!(second.answers(Protocol::BlocksByRange, little), count);
    }
}
