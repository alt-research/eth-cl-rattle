// Addresses that may belong to one user. Whoever rents some mostly gets them from one network,
// and with IPv6 everybody has many. So what one address may do is counted for all of its area.

use portmap::is_public;

/// One address, or a network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Area {
    /// The first bytes of its addresses, and how many of them count. IPv4 and IPv6 differ in
    /// that number.
    bytes: [u8; 8],
    size: u8,
}

impl Area {
    fn of(ip: &[u8], size: u8) -> Area {
        let mut bytes = [0; 8];
        for (place, byte) in bytes.iter_mut().zip(ip.iter().take(size as usize)) {
            *place = *byte;
        }
        Area { bytes, size }
    }

    /// An address of IPv4, or the /64 of IPv6 that everybody has who has one.
    pub fn one(ip: &[u8]) -> Area {
        Area::of(ip, if ip.len() == 16 { 8 } else { 4 })
    }

    /// The /24 of IPv4 or the /48 of IPv6 that an address is in.
    pub fn network(ip: &[u8]) -> Area {
        Area::of(ip, if ip.len() == 16 { 6 } else { 3 })
    }
}

/// Whether an address is this machine's own.
pub fn is_loopback(ip: &[u8]) -> bool {
    match ip {
        [first, _, _, _] => *first == 127,
        [zeros @ .., 1] => ip.len() == 16 && zeros.iter().all(|byte| *byte == 0),
        _ => false,
    }
}

/// Whether an address is one of the internet. Behind a private one there can be everybody, as
/// when all connections of a container come from its host.
pub fn is_of_internet(ip: &[u8]) -> bool {
    match ip {
        [a, b, c, d] => is_public([*a, *b, *c, *d]),
        // Of IPv6, 2000::/3 is.
        _ => ip.first().is_some_and(|first| first & 0xe0 == 0x20),
    }
}
