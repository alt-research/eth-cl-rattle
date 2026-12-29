// What others can take of this node, and what is left for those who do no harm.

use super::{block, name, root};
use crate::*;
use p2p_address::PeerId;

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;

/// An address of the internet: `of` picks the network, and `at` the machine in it.
fn address(of: u16, at: u8) -> [u8; 4] {
    let [high, low] = of.to_be_bytes();
    [50 + high, low, 7, at]
}

/// A name that nobody has a key for.
fn made_up(number: u32) -> PeerId {
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&[7; 28]);
    bytes.extend_from_slice(&number.to_be_bytes());
    PeerId::from_bytes(&bytes).unwrap()
}

fn at(name: PeerId, ip: &[u8]) -> Contact {
    Contact {
        name,
        sequence: 1,
        ip: ip.to_vec(),
        port: 9000,
        quic: 9001,
        elsewhere: None,
        votes: 0,
        sync: 0,
        columns: 0,
    }
}

/// How many of the calls that come from `ip` every `pause` for a time are taken.
fn call_for(calls: &mut Calls, ip: &[u8], from: u64, time: u64, pause: u64) -> u64 {
    let mut taken = 0;
    for now in (from..from + time).step_by(pause as usize) {
        taken += calls.takes(ip, now) as u64;
    }
    taken
}

#[test]
fn addresses_and_networks() {
    assert_eq!(Area::one(&[1, 2, 3, 4]), Area::one(&[1, 2, 3, 4]));
    assert_ne!(Area::one(&[1, 2, 3, 4]), Area::one(&[1, 2, 3, 5]));
    assert_eq!(Area::network(&[1, 2, 3, 4]), Area::network(&[1, 2, 3, 5]));
    assert_ne!(Area::network(&[1, 2, 3, 4]), Area::network(&[1, 2, 4, 4]));
    let mut ip = [0x20; 16];
    let (one, network) = (Area::one(&ip), Area::network(&ip));
    ip[8] = 1;
    assert_eq!(Area::one(&ip), one);
    ip[7] = 1;
    assert_ne!(Area::one(&ip), one);
    ip[6] = 1;
    assert_eq!(Area::network(&ip), network);
    ip[5] = 1;
    assert_ne!(Area::network(&ip), network);
    // The /24 of 0.0.0.0 isn't that address, and an IPv4 address isn't an IPv6 network.
    assert_ne!(Area::one(&[0; 4]), Area::network(&[0; 4]));
    assert_ne!(Area::one(&[0; 4]), Area::one(&[0; 16]));

    let mut here = [0; 16];
    here[15] = 1;
    assert!(is_loopback(&here) && is_loopback(&[127, 9, 9, 9]));
    here[3] = 1;
    assert!(!is_loopback(&here) && !is_loopback(&[126, 0, 0, 1]) && !is_loopback(&[1]));
    assert!(is_of_internet(&[1, 2, 3, 4]) && is_of_internet(&[0x2a; 16]));
    for ip in [
        [10, 1, 1, 1],
        [172, 17, 0, 1],
        [192, 168, 1, 1],
        [127, 0, 0, 1],
    ] {
        assert!(!is_of_internet(&ip));
    }
    assert!(!is_of_internet(&[0xfd; 16]) && !is_of_internet(&[0xfe; 16]) && !is_of_internet(&[]));
}

#[test]
fn one_address_calls_often() {
    let mut calls = Calls::new(CallLimits::USUAL);
    // 2000 calls in 20 seconds.
    let taken = call_for(&mut calls, &[1, 2, 3, 4], 0, 20 * SECOND, 10);
    assert_eq!(taken, 16 + 3);
    // Others aren't hurt by it, not even one in the same network.
    assert!(calls.takes(&[1, 2, 3, 5], 20 * SECOND));
    assert!(calls.takes(&[9, 2, 3, 4], 20 * SECOND));
    // After a while, all of its burst is there again, and nothing is remembered.
    assert!(!calls.allows(&[1, 2, 3, 4], 20 * SECOND - 1));
    assert_eq!(
        call_for(&mut calls, &[1, 2, 3, 4], 5 * MINUTE, SECOND, 10),
        16
    );
    calls.count(&[1, 1, 1, 1], 60 * MINUTE);
    assert_eq!(calls.len(), 2);

    // Whoever calls once in five seconds is always let in.
    let mut calls = Calls::new(CallLimits::USUAL);
    let taken = call_for(&mut calls, &[1, 2, 3, 4], 0, 60 * MINUTE, 5 * SECOND);
    assert_eq!(taken, 720);

    // With IPv6, one has a whole /64.
    let mut calls = Calls::new(CallLimits::USUAL);
    let mut taken = 0;
    for i in 0..200 {
        let mut ip = [0x20; 16];
        ip[15] = i;
        taken += calls.takes(&ip, 0) as u64;
    }
    assert_eq!(taken, 16);
}

#[test]
fn one_network_calls_often() {
    let mut calls = Calls::new(CallLimits::USUAL);
    let mut taken = 0;
    for i in 0..2000u64 {
        taken += calls.takes(&address(1, i as u8), i * 10) as u64;
    }
    // 64 at once, and then two in a second.
    assert_eq!(taken, 64 + 39);
    assert!(calls.takes(&address(2, 1), 20 * SECOND));
    // An address that is turned away because of its network has nothing counted against it.
    assert!(calls.len() <= 256 + 2);
}

#[test]
fn many_networks_call_often() {
    // Each address calls again and again, and all of them together use up the limit for all.
    let mut calls = Calls::new(CallLimits::USUAL);
    let mut taken = 0;
    let mut newcomers = 0;
    for i in 0..20_000u64 {
        taken += calls.takes(&address(i as u16 % 40, 1), i) as u64;
        if i % 1000 == 999 {
            newcomers += calls.takes(&address(300 + (i / 1000) as u16, 1), i) as u64;
        }
    }
    assert!(taken <= 128 + 1000, "{taken}");
    // Whoever hasn't called lately still gets in.
    assert_eq!(newcomers, 20);
}

#[test]
fn neighbors_and_programs_here_may_call_more() {
    let mut calls = Calls::new(CallLimits::USUAL);
    // Behind a container's gateway there can be everybody, so it has a network's limit.
    assert_eq!(call_for(&mut calls, &[172, 17, 0, 1], 0, SECOND, 1), 64 + 1);
    assert!(calls.takes(&[172, 17, 0, 2], SECOND));
    // Programs on this machine only have the limit for all.
    let mut calls = Calls::new(CallLimits::USUAL);
    assert_eq!(
        call_for(&mut calls, &[127, 0, 0, 1], 0, SECOND, 1),
        128 + 49
    );
    assert!(calls.is_empty());
    let strict = CallLimits {
        trusts_loopback: false,
        ..CallLimits::USUAL
    };
    let mut calls = Calls::new(strict);
    assert_eq!(call_for(&mut calls, &[127, 0, 0, 1], 0, SECOND, 1), 16);
}

#[test]
fn whoever_did_not_prove_an_address() {
    let mut calls = Calls::new(CallLimits::USUAL);
    let ip = address(1, 1);
    // One is let in without a proof, and then not until it is known what came of it.
    assert!(calls.trusts(&ip, 0));
    calls.trust(&ip, 0);
    assert!(!calls.trusts(&ip, 1) && calls.trusts(&ip, 5 * SECOND));
    // It doesn't count against the address: all of its burst is still there.
    assert_eq!(call_for(&mut calls, &ip, 1, 1000, 10), 16);
    // Whoever has called lately has to prove its address.
    assert!(!calls.trusts(&ip, 6 * SECOND));

    // Such calls with addresses of others leave half of the burst, and then have to prove
    // their address.
    let mut calls = Calls::new(CallLimits::USUAL);
    let mut taken = 0;
    for i in 0..1000 {
        if calls.trusts(&address(i, 1), 0) {
            calls.trust(&address(i, 1), 0);
            taken += 1;
        }
    }
    assert_eq!(taken, 64);
    for i in 0..32 {
        assert!(calls.takes(&address(i, 2), 0));
    }
    // The call has come through, so it counts.
    let mut calls = Calls::new(CallLimits::USUAL);
    for _ in 0..16 {
        calls.count(&ip, 0);
    }
    assert!(!calls.allows(&ip, 0));
}

#[test]
fn made_up_nodes_do_not_push_out_others() {
    let mut book = Book::new();
    let honest: Vec<PeerId> = (0..200).map(|i| made_up(1_000_000 + i)).collect();
    for (i, name) in honest.iter().enumerate() {
        // Half of them have been here, and half have only answered.
        book.meet(at(*name, &address(i as u16, 1)), true, 0);
        if i % 2 == 0 {
            assert!(book.arrive(name, 0));
            book.stay(name, true);
            book.leave(name, 10 * MINUTE, 0);
        }
    }
    let now = 20 * MINUTE;
    // All from one address, then from one network, and then from everywhere.
    for i in 0..12_288u32 {
        let ip = match i % 3 {
            0 => address(500, 1),
            1 => address(501, i as u8),
            _ => address((i / 3) as u16, 9),
        };
        book.meet(at(made_up(i), &ip), false, now);
    }
    assert!(book.len() <= 2000);
    let mut dialed = Vec::new();
    for _ in 0..40 {
        for contact in book.to_dial(now, 10, &|_| true) {
            dialed.push(contact.name);
        }
    }
    // Every second one that is dialed is an honest one, and at last all of them are.
    assert_eq!(dialed.len(), 400);
    let count = |names: &[PeerId]| names.iter().filter(|name| honest.contains(name)).count();
    assert!(count(&dialed[..10]) >= 5);
    assert_eq!(count(&dialed), 200);
}

#[test]
fn new_nodes_get_their_turn() {
    let mut book = Book::new();
    for i in 0..100 {
        book.meet(at(made_up(i), &address(i as u16, 1)), true, 0);
        book.meet(
            at(made_up(1000 + i), &address(1000 + i as u16, 1)),
            false,
            0,
        );
    }
    // However many are surely there, every second one that is dialed is one that isn't.
    let chosen = book.to_dial(MINUTE, 20, &|_| true);
    let new = |contact: &&Contact| contact.ip[0] == address(1000, 1)[0];
    assert_eq!(chosen.len(), 20);
    assert_eq!(chosen.iter().filter(new).count(), 10);
}

#[test]
fn nodes_at_one_address() {
    let mut book = Book::new();
    for i in 0..100 {
        book.meet(at(made_up(i), &address(1, 1)), true, 0);
    }
    assert_eq!(book.len(), 8);
    for i in 0..200 {
        book.meet(at(made_up(200 + i), &address(1, i as u8)), true, 0);
    }
    assert_eq!(book.len(), 64);
    // A node that somebody only names doesn't take the place of one that has answered.
    book.meet(at(made_up(999), &address(1, 99)), false, 0);
    assert_eq!(book.to_dial(0, 99, &|c| c.name == made_up(999)).len(), 0);
    // But one that answers does.
    book.meet(at(made_up(999), &address(1, 99)), true, 0);
    assert_eq!(book.to_dial(0, 99, &|c| c.name == made_up(999)).len(), 1);
    // Its other address counts, too.
    let mut both = at(made_up(1000), &address(2, 2));
    both.elsewhere = Some(Elsewhere {
        ip: address(1, 98).to_vec(),
        port: 1,
        quic: 0,
    });
    book.meet(both, false, 0);
    assert_eq!(book.len(), 64);
    // A node can't move to where there is no room, and stays where it was.
    book.meet(at(made_up(1001), &address(3, 3)), false, 0);
    book.meet(at(made_up(1001), &address(1, 97)), false, 0);
    let dialed = book.to_dial(0, 9, &|c| c.name == made_up(1001));
    assert_eq!(dialed[0].ip, address(3, 3));
    // In a private network there can be more.
    let mut book = Book::new();
    for i in 0..100 {
        book.meet(at(made_up(i), &[10, 0, 0, 1]), false, 0);
    }
    assert_eq!(book.len(), 100);
}

#[test]
fn how_sure_it_is_that_a_node_is_there() {
    let is_sure = |book: &Book| book.free(60 * MINUTE, 9, &|_| true) == 1;
    let (here, there) = (address(1, 1), address(2, 2));
    let mut book = Book::new();
    book.meet(at(name(1), &here), false, 0);
    assert!(!is_sure(&book));
    book.meet(at(name(1), &here), true, 0);
    assert!(is_sure(&book));
    // That it is only named again doesn't change that, but a new address does.
    book.meet(at(name(1), &here), false, 0);
    assert!(is_sure(&book));
    let mut moved = at(name(1), &there);
    moved.sequence = 5;
    book.meet(moved.clone(), false, 0);
    assert!(!is_sure(&book));
    // An old record doesn't bring the old address back.
    book.meet(at(name(1), &here), true, 0);
    assert!(book.to_dial(0, 1, &|_| true) == [moved]);
    // It is there if this node has dialed it, not if it has called.
    assert!(book.arrive(&name(1), 0));
    book.stay(&name(1), false);
    book.leave(&name(1), 0, 0);
    assert!(!is_sure(&book));
    assert!(book.arrive(&name(1), 0));
    book.stay(&name(1), true);
    book.leave(&name(1), 0, 0);
    assert!(is_sure(&book));
}

#[test]
fn callers_do_not_fill_the_book() {
    let mut book = Book::new();
    for i in 0..100 {
        book.meet(at(made_up(i), &address(i as u16, 1)), false, 0);
    }
    for i in 1000..6000 {
        assert!(book.arrive(&made_up(i), 0));
        book.leave(&made_up(i), 0, 0);
    }
    assert_eq!(book.len(), 2000);
    assert_eq!(book.to_dial(0, 200, &|_| true).len(), 100);
    // Neither do those that are kept out.
    for i in 10_000..13_000u64 {
        assert!(book.arrive(&made_up(i as u32), i));
        book.blame(&made_up(i as u32), Fault::Fatal, i);
        book.leave(&made_up(i as u32), i, 0);
    }
    assert!(book.len() <= 2000);
    assert!(!book.lets_in(&made_up(12_999), 13_000));
    assert!(!book.lets_in(&made_up(12_500), 13_000));
    assert!(book.lets_in(&made_up(12_499), 13_000));
    assert_eq!(book.to_dial(MINUTE, 200, &|_| true).len(), 100);
}

fn waits(owner: u64, order: u64) -> Waiting {
    Waiting {
        place: order as usize,
        owner,
        bytes: 10,
        order,
    }
}

#[test]
fn who_gives_way() {
    let room = Room {
        places: 8,
        bytes: 800,
    };
    // One has filled all places. Others get some, until all have as much.
    let mut all: Vec<Waiting> = (0..8).map(|i| waits(1, i)).collect();
    let mut order = 8;
    for owner in [2, 3, 2, 3, 2, 3, 2, 3] {
        if let Some(gone) = room.make(&all, owner, 10) {
            assert_eq!(gone.len(), 1);
            // The last one of whoever has the most goes.
            let last = *all.iter().find(|w| w.place == gone[0]).unwrap();
            assert_eq!(last.owner, 1);
            assert!(all.iter().all(|w| w.owner != 1 || w.order <= last.order));
            all.retain(|w| w.place != gone[0]);
            all.push(waits(owner, order));
            order += 1;
        }
    }
    let count = |owner| all.iter().filter(|w| w.owner == owner).count();
    assert_eq!([1, 2, 3].map(count), [3, 3, 2]);
    // Whoever has the most gets nothing more, and a newcomer finds room.
    assert_eq!(room.make(&all, 1, 10), None);
    assert!(room.make(&all, 4, 10).is_some());
    // There is no place for what is larger than all, whoever it is from.
    assert_eq!(room.make(&all, 4, 801), None);
    assert_eq!(room.make(&[], OWN, 801), None);
    assert_eq!(room.make(&[], 4, 800), Some(Vec::new()));
}

#[test]
fn own_things_always_find_room() {
    let room = Room {
        places: 4,
        bytes: 400,
    };
    let all: Vec<Waiting> = (0..4).map(|i| waits(i + 1, i)).collect();
    // All others have one, so none of them gives way for one more, but for an own one it does.
    assert_eq!(room.make(&all, 9, 10), None);
    let gone = room.make(&all, OWN, 10).unwrap();
    assert_eq!(gone.len(), 1);
    // And own ones don't give way to others.
    let own: Vec<Waiting> = (0..4).map(|i| waits(OWN, i)).collect();
    assert_eq!(room.make(&own, 9, 10), None);
}

#[test]
fn many_bytes_count_as_much_as_many_places() {
    let room = Room {
        places: 100,
        bytes: 1000,
    };
    let large = |owner, order| Waiting {
        place: order as usize,
        owner,
        bytes: 300,
        order,
    };
    // One has three large things, and another has five small ones.
    let mut all = vec![large(1, 0), large(1, 1), large(1, 2)];
    for order in 3..8 {
        all.push(waits(2, order));
    }
    assert_eq!(room.make(&all, 3, 50), Some(Vec::new()));
    assert_eq!(room.make(&all, 3, 60), Some(vec![2]));
    assert_eq!(room.make(&all, 3, 400), Some(vec![2, 1]));
    assert_eq!(room.make(&all, 1, 60), None);
}

#[test]
fn lines_in_the_log() {
    let mut lines = Lines::new();
    assert!(lines.renew(0).is_empty());
    let mut taken = [0, 0];
    for _ in 0..1000 {
        taken[0] += lines.takes(About::Blocks) as u64;
    }
    // Another kind has lines of its own.
    for _ in 0..33 {
        taken[1] += lines.takes(About::Nodes) as u64;
    }
    assert_eq!(taken, [16, 32]);
    assert!(lines.renew(11_999).is_empty() && !lines.takes(About::Blocks));
    assert_eq!(
        lines.renew(12_000),
        [
            "985 more lines about blocks are left out",
            "1 more lines about nodes are left out"
        ]
    );
    assert!(lines.takes(About::Blocks) && lines.takes(About::Nodes));
    assert!(lines.renew(24_000).is_empty());
}

/// A block that nobody asked for, whose parent nobody has.
fn gift(slot: u64, proposer: u64) -> follow::Block {
    let mut block = block(slot, 0, root(slot, 9));
    block.signed.message.proposer_index = proposer;
    block
}

#[test]
fn few_nodes_do_not_fill_the_places_for_gifts() {
    let mut pool = Pool::new(10);
    let mut slot = 100;
    let mut send = |pool: &mut Pool, peer: u64, proposer: u64| {
        slot += 1;
        let is_taken = pool.take_block(None, peer, gift(slot, proposer), Vec::new(), 0);
        (is_taken, root(slot, 0))
    };
    for peer in 1..=8 {
        for i in 0..16 {
            assert!(send(&mut pool, peer, peer * 100 + i).0);
        }
    }
    assert_eq!(pool.len(), 128);
    let mut roots = Vec::new();
    for i in 0..8 {
        let (is_taken, root) = send(&mut pool, 9, 5000 + i);
        assert!(is_taken);
        roots.push(root);
    }
    // They can't push it out again, but others find room, and so does this node.
    for peer in 1..=8 {
        for i in 0..16 {
            send(&mut pool, peer, peer * 100 + 50 + i);
        }
    }
    let (is_taken, own) = send(&mut pool, OWN, 1);
    assert!(is_taken);
    roots.push(own);
    assert_eq!(pool.len(), 128);
    assert!(roots.iter().all(|root| pool.block(root).is_some()));
}

/// One key can sign blocks for all slots, and many nodes can send them.
#[test]
fn one_proposer_does_not_fill_the_places_for_gifts() {
    let mut pool = Pool::new(10);
    for peer in 1..=128 {
        assert!(pool.take_block(None, peer, gift(100 + peer, 7), Vec::new(), 0));
    }
    // A node that sends the blocks of many slots has more than each of them.
    for i in 0..10 {
        assert!(pool.take_block(None, 500, gift(500 + i, 8 + i), Vec::new(), 0));
    }
    assert!(!pool.take_block(None, 501, gift(600, 7), Vec::new(), 0));
    assert_eq!(pool.len(), 128);
    for i in 0..10 {
        assert!(pool.block(&root(500 + i, 0)).is_some());
    }
}

/// Whatever others have sent, there is room for what this node has made.
#[test]
fn own_blocks_find_room_in_a_full_pool() {
    let mut pool = Pool::new(10);
    for i in 0..200 {
        assert!(pool.take_block(None, OWN, gift(100 + i, i), Vec::new(), 0));
    }
    assert_eq!(pool.len(), 200);
    assert!(!pool.take_block(None, 1, gift(400, 1), Vec::new(), 0));
}

#[test]
fn few_nodes_do_not_fill_the_places_for_early_payloads() {
    let mut pool = Pool::new(10);
    let known = |_: &types::Root| true;
    for peer in 1..=16 {
        for fork in 0..2 {
            let root = root(peer * 1000 + fork, 9);
            assert!(pool.take_payload(&root, 11, peer, vec![1], false, 0));
        }
    }
    let real = root(11, 0);
    assert!(pool.take_payload(&real, 11, 99, vec![2], false, 0));
    // The others can't push it out again.
    for peer in 100..200 {
        pool.take_payload(&root(peer * 1000, 9), 11, peer, vec![1], false, 0);
    }
    pool.expect_payload(real, 11, Vec::new());
    assert_eq!(pool.unchecked_payloads(&known), [(real, 11, vec![2])]);
}

#[test]
fn nodes_take_turns() {
    let mut turns = Turns::new();
    // One asks for much, and others for a little after that.
    for i in 0..100 {
        turns.put(1, (1, i));
    }
    turns.put(2, (2, 0));
    turns.put(3, (3, 0));
    turns.put(3, (3, 1));
    let next = |turns: &mut Turns<(u64, u64)>| turns.take().unwrap();
    let first: Vec<_> = (0..6).map(|_| next(&mut turns)).collect();
    assert_eq!(first, [(1, 0), (2, 0), (3, 0), (1, 1), (3, 1), (1, 2)]);
    // Whoever comes back waits for one thing of each other, and so does whoever stays: those that
    // always come back don't keep it out.
    for i in 1..50 {
        turns.put(2, (2, i));
        assert_eq!(next(&mut turns), (1, 2 + i));
        assert_eq!(next(&mut turns), (2, i));
    }
    // Nothing is done for those that are gone.
    turns.put(3, (3, 2));
    turns.forget(1);
    assert_eq!(next(&mut turns), (3, 2));
    assert!(turns.is_empty() && turns.take().is_none());
}
