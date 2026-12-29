// How memory and places are shared out among other nodes.

use crate::network::room::{Caller, Entry, entry, for_answer, most_near, surplus};
use crate::network::udp;

const MIB: usize = 1 << 20;

/// Lets nodes ask for the longest answers until none of them gets more, where nobody takes
/// anything, and gives what each has then.
fn fill(count: usize) -> Vec<usize> {
    let mut each = vec![0; count];
    loop {
        let before = each.clone();
        for place in 0..count {
            let all = each.iter().sum();
            each[place] += for_answer(each[place], all).unwrap_or(0);
        }
        if each == before {
            return each;
        }
    }
}

#[test]
fn memory_for_answers_is_shared_out() {
    // A few nodes get four of the longest answers at once, and never wait for the others.
    for count in 1..4 {
        assert_eq!(fill(count), vec![64 * MIB; count]);
    }
    // The more there are, the less each one has. Each gets something, and all together never
    // have much more than half a gigabyte.
    for count in [8, 20, 60, 144] {
        let each = fill(count);
        let all: usize = each.iter().sum();
        assert!(each.iter().all(|bytes| *bytes >= MIB));
        assert!(all <= (512 + count) * MIB, "{count} have {} MiB", all / MIB);
        assert!(all >= 300 * MIB, "{count} have {} MiB", all / MIB);
    }
    // One that comes while others take nothing still gets a whole answer, or most of one.
    let all: usize = fill(8).iter().sum();
    assert!(for_answer(0, all).unwrap() >= 8 * MIB);
    // Gossip on its way to a socket is no answer, but a megabyte is one.
    assert_eq!(for_answer(200 << 10, 500 * MIB), Some(3 * MIB));
    assert_eq!(for_answer(MIB, 500 * MIB), None);
    assert_eq!(for_answer(usize::MAX, usize::MAX), None);
}

/// Connections from these addresses, the oldest first, of which some have said who they are.
fn callers<'a>(all: &[(&'a [u8], bool)]) -> Vec<Caller<'a>> {
    let mut callers = Vec::new();
    for (place, (ip, is_proved)) in all.iter().enumerate() {
        callers.push(Caller {
            place: 100 + place,
            ip,
            is_proved: *is_proved,
        });
    }
    callers
}

#[test]
fn an_address_has_eight_places() {
    let (home, other): (&[u8], &[u8]) = (&[8, 8, 8, 8], &[8, 8, 8, 9]);
    let mut all = vec![(home, true); 7];
    all.push((other, false));
    assert_eq!(entry(home, &callers(&all), 60), Entry::Free);
    all.push((home, false));
    // One that hasn't said who it is makes room, but none of the others does.
    assert_eq!(entry(home, &callers(&all), 60), Entry::Instead(108));
    assert_eq!(entry(other, &callers(&all), 60), Entry::Free);
    all[8] = (home, true);
    assert_eq!(entry(home, &callers(&all), 60), Entry::Refused);
    assert_eq!(entry(other, &callers(&all), 60), Entry::Free);
    // Many nodes can be behind one private address, or on this machine.
    for ip in [
        &[127, 0, 0, 1][..],
        &[10, 1, 2, 3],
        &[172, 17, 0, 1],
        &[192, 168, 0, 1],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ] {
        assert_eq!(entry(ip, &callers(&[(ip, true); 60]), 60), Entry::Free);
    }
    // One machine has at least a /64 of IPv6.
    let near: &[u8] = &[0x2a, 1, 4, 5, 6, 7, 8, 9, 1, 1, 1, 1, 1, 1, 1, 1];
    let same: &[u8] = &[0x2a, 1, 4, 5, 6, 7, 8, 9, 2, 2, 2, 2, 2, 2, 2, 2];
    let far: &[u8] = &[0x2a, 1, 4, 5, 6, 7, 8, 8, 1, 1, 1, 1, 1, 1, 1, 1];
    let all = callers(&[(near, true); 8]);
    assert_eq!(entry(same, &all, 60), Entry::Refused);
    assert_eq!(entry(far, &all, 60), Entry::Free);
}

#[test]
fn the_address_with_the_most_makes_room() {
    let (one, two, new): (&[u8], &[u8], &[u8]) = (&[10, 0, 0, 1], &[10, 0, 0, 2], &[8, 8, 8, 8]);
    let mut all = vec![(two, false); 3];
    all.push((one, true));
    all.extend(vec![(one, false); 28]);
    assert_eq!(entry(new, &callers(&all), 60), Entry::Free);
    all.push((two, false));
    // The oldest one of the 28 that say nothing.
    assert_eq!(entry(new, &callers(&all), 60), Entry::Instead(104));
    assert_eq!(entry(two, &callers(&all), 60), Entry::Instead(104));
    // Among equals, the one that comes counts too.
    let mut all = vec![(one, false); 16];
    all.extend(vec![(two, false); 16]);
    assert_eq!(entry(two, &callers(&all), 60), Entry::Instead(116));
    assert_eq!(entry(new, &callers(&all), 60), Entry::Instead(100));
}

#[test]
fn only_as_many_go_as_have_to() {
    let kept = [(50, 3), (40, 1), (40, 0), (1, 2)];
    for (most, going) in [
        (131, vec![]),
        (130, vec![3]),
        (81, vec![3]),
        (80, vec![3, 1]),
        (40, vec![3, 1, 0]),
        (0, vec![3, 1, 0, 2]),
    ] {
        assert_eq!(surplus(&kept, most), going);
    }
}

/// All connections over QUIC together have a limit, and the usual number of them has room for
/// whole windows.
#[test]
fn windows_of_many_connections() {
    const MIB: u64 = 1 << 20;
    let window = |most| udp::config_for(most).connection_window;
    assert_eq!(window(0), 4 * MIB);
    // With a target of 64 there are 144, and 13 more that this node dials.
    assert_eq!(window(2 * 64 + 16 + 13), 4 * MIB);
    for most in 161..=640 {
        assert!(window(most) < 4 * MIB && window(most) >= udp::CONFIG.stream_window);
        assert!(window(most) * most as u64 <= 640 * MIB);
    }
    assert_eq!(window(5000), udp::CONFIG.stream_window);
}

/// One network of the internet has a part of the places, from however many addresses it calls.
#[test]
fn a_network_has_a_part_of_the_places() {
    assert_eq!([4, 64, 200].map(most_near), [16, 16, 50]);
    let ips: Vec<[u8; 4]> = (1..=20).map(|last| [8, 8, 8, last]).collect();
    let mut all: Vec<(&[u8], bool)> = ips[..16].iter().map(|ip| (&ip[..], true)).collect();
    let other: &[u8] = &[8, 8, 9, 1];
    assert_eq!(entry(&ips[16], &callers(&all[..15]), 16), Entry::Free);
    assert_eq!(entry(&ips[16], &callers(&all), 16), Entry::Refused);
    assert_eq!(entry(other, &callers(&all), 16), Entry::Free);
    // The oldest one there that hasn't said who it is makes room.
    all[3].1 = false;
    all[5].1 = false;
    assert_eq!(entry(&ips[16], &callers(&all), 16), Entry::Instead(103));
    // Private networks are the user's own.
    let ips: Vec<[u8; 4]> = (1..=20).map(|last| [10, 8, 8, last]).collect();
    let all: Vec<(&[u8], bool)> = ips.iter().map(|ip| (&ip[..], true)).collect();
    assert_eq!(entry(&[10, 8, 8, 99], &callers(&all), 16), Entry::Free);
    // Of IPv6, it is a /48.
    let ips: Vec<[u8; 16]> = (0..16)
        .map(|i| [0x2a, 1, 4, 5, 6, 7, 0, i, 0, 0, 0, 0, 0, 0, 0, 1])
        .collect();
    let all: Vec<(&[u8], bool)> = ips.iter().map(|ip| (&ip[..], true)).collect();
    let (mut near, mut far) = (ips[0], ips[0]);
    near[6] = 9;
    far[5] = 9;
    assert_eq!(entry(&near, &callers(&all), 16), Entry::Refused);
    assert_eq!(entry(&far, &callers(&all), 16), Entry::Free);
}
