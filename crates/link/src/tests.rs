// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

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

#[test]
fn names_of_protocols() {
    for protocol in reqresp::PROTOCOLS {
        assert_eq!(Protocol::from_id(protocol.id()), Some(protocol));
    }
}
