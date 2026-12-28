// Which nodes go when there are too many.

use crate::network::prune::{Peer, to_dial, to_prune};
use crate::network::subnets::Subnets;

fn votes(subnets: &[u32]) -> Subnets {
    let mut votes = 0u64;
    for subnet in subnets {
        votes |= 1 << subnet;
    }
    Subnets {
        votes,
        sync: 0,
        columns: 0,
    }
}

fn peer(subnets: Subnets, since: u64) -> Peer {
    Peer {
        subnets,
        score: 0,
        is_dialed: false,
        since,
        is_new: false,
    }
}

#[test]
fn nobody_goes_below_the_target() {
    let peers: Vec<Peer> = (0..5).map(|i| peer(votes(&[1]), i)).collect();
    assert!(to_prune(&peers, votes(&[1]), 5).is_empty());
    assert!(to_prune(&peers, votes(&[1]), 9).is_empty());
    assert!(to_prune(&[], votes(&[1]), 0).is_empty());
}

#[test]
fn bad_scores_go_first_then_those_of_no_subnet() {
    let mut peers: Vec<Peer> = (0..10).map(|i| peer(votes(&[1]), i)).collect();
    peers[3].score = -5;
    peers[6].score = -15;
    peers.push(peer(votes(&[40]), 20));
    peers.push(peer(Subnets::NONE, 21));
    assert_eq!(to_prune(&peers, votes(&[1]), 10), vec![6, 3]);
    assert_eq!(to_prune(&peers, votes(&[1]), 9), vec![6, 3, 11]);
    // Then the newest.
    assert_eq!(to_prune(&peers, votes(&[1]), 7), vec![6, 3, 11, 10, 9]);
}

#[test]
fn the_last_of_a_subnet_stay() {
    // Subnet 2 has three nodes, and subnet 1 seven.
    let mut peers: Vec<Peer> = (0..7).map(|i| peer(votes(&[1]), i)).collect();
    for i in 0..3 {
        peers.push(peer(votes(&[2]), 100 + i));
    }
    let wanted = votes(&[1, 2]);
    assert_eq!(to_prune(&peers, wanted, 7), vec![6, 5, 4]);
    // Fewer go than asked, since three are left in each subnet.
    assert_eq!(to_prune(&peers, wanted, 2), vec![6, 5, 4, 3]);
    // A node in a rare subnet stays even with a bad score.
    peers[8].score = -50;
    assert!(!to_prune(&peers, wanted, 2).contains(&8));
}

#[test]
fn the_most_crowded_go_first() {
    // Columns: subnet 0 has six nodes and subnet 1 five. The node in both stays longest,
    // since it is one of fewer.
    let column = |subnets: &[u32]| {
        let mut columns = 0u128;
        for subnet in subnets {
            columns |= 1 << subnet;
        }
        Subnets {
            votes: 0,
            sync: 0,
            columns,
        }
    };
    let mut peers = Vec::new();
    for i in 0..5 {
        peers.push(peer(column(&[0]), i));
    }
    for i in 0..4 {
        peers.push(peer(column(&[1]), 10 + i));
    }
    peers.push(peer(column(&[0, 1]), 100));
    let wanted = column(&[0, 1]);
    // The newest of subnet 0 first. Then both have five, and the newest of those in one
    // subnet goes.
    assert_eq!(to_prune(&peers, wanted, 8), vec![4, 8]);
    assert_eq!(to_prune(&peers, wanted, 6), vec![4, 8, 3, 7]);
}

#[test]
fn dialed_and_new_nodes_stay() {
    // Six that were dialed, and four new ones.
    let mut peers: Vec<Peer> = (0..10).map(|i| peer(Subnets::NONE, i)).collect();
    for (place, peer) in peers.iter_mut().enumerate() {
        peer.is_dialed = place < 6;
        peer.is_new = place >= 6;
    }
    // A fifth of the target are kept of those dialed: one of 5, and none of 4.
    assert_eq!(to_prune(&peers, votes(&[1]), 5), vec![5, 4, 3, 2, 1]);
    assert_eq!(to_prune(&peers, votes(&[1]), 4), vec![5, 4, 3, 2, 1, 0]);
    assert_eq!(to_prune(&peers, votes(&[1]), 6), vec![5, 4, 3, 2]);
}

#[test]
fn some_are_dialed_even_if_others_take_all_places() {
    // 50 are wanted, and 68 fit in.
    let room = |all, is_dialing, dialed| to_dial(all, is_dialing, dialed, 50, 68);
    assert_eq!(room(0, false, 0), (50, 50));
    assert_eq!(room(49, true, 3), (50, 50));
    // With enough nodes, it is for the subnets alone.
    assert_eq!(room(50, false, 10), (53, 0));
    // But too few of these were dialed.
    assert_eq!(room(50, false, 9), (53, 53));
    assert_eq!(room(60, false, 0), (63, 63));
    assert_eq!(room(67, false, 0), (68, 68));
    assert_eq!(room(70, false, 0), (68, 68));
    // Those that are being dialed come first.
    assert_eq!(room(63, true, 3), (0, 0));

    // All others have called, and wait to call again. Each round, some more are dialed, and the
    // others go until a fifth are dialed ones, which stay.
    let (mut called, mut dialed) = (60, 0);
    for _ in 0..10 {
        let all = called + dialed;
        dialed += room(all, false, dialed).1.saturating_sub(all);
        let mut peers: Vec<Peer> = (0..called + dialed)
            .map(|i| peer(Subnets::NONE, i as u64))
            .collect();
        for peer in &mut peers[..dialed] {
            peer.is_dialed = true;
        }
        let gone = to_prune(&peers, Subnets::NONE, 50);
        let gone_dialed = gone.iter().filter(|place| **place < dialed).count();
        dialed -= gone_dialed;
        called = 60 - dialed;
    }
    assert!((10..=12).contains(&dialed), "{dialed}");
}
