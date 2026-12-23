// The sockets on which this node listens, for IPv4 and IPv6. On `::` one socket of each
// kind takes both families, as in Nimbus, and in Teku when it listens on `::`. Lighthouse
// and Lodestar have two sockets on the same port, one for each family, but that needs a
// socket of IPv6 to be kept from IPv4 before it is bound, and Rattle's library binds a
// socket as it makes it. A socket of both families sees others at IPv4 addresses mapped
// into IPv6, which are turned back here, and sends to them at such addresses.

use crate::sockets;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

/// Which families of addresses a socket takes, or this node can reach.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Families {
    pub v4: bool,
    pub v6: bool,
}

impl Families {
    pub const BOTH: Families = Families { v4: true, v6: true };
    pub const V4: Families = Families {
        v4: true,
        v6: false,
    };
    pub const V6: Families = Families {
        v4: false,
        v6: true,
    };

    /// What a socket bound to `ip` takes, but for `::`.
    fn of(ip: IpAddr) -> Families {
        match ip {
            IpAddr::V4(_) => Families::V4,
            IpAddr::V6(_) => Families::V6,
        }
    }

    pub fn text(self) -> &'static str {
        match (self.v4, self.v6) {
            (true, true) => "IPv4 and IPv6",
            (false, true) => "IPv6",
            _ => "IPv4",
        }
    }
}

/// Whether to listen on all addresses of both families.
fn is_both(ip: IpAddr) -> bool {
    ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
}

fn all_of_v4(port: u16) -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], port))
}

/// A socket of UDP on `ip`. On `::` it takes both families, or IPv4 alone if this machine
/// has no IPv6 or keeps sockets of IPv6 to IPv6 (`net.ipv6.bindv6only`).
pub fn udp(ip: IpAddr, port: u16) -> io::Result<(UdpSocket, Families)> {
    let address = SocketAddr::new(ip, port);
    if !is_both(ip) {
        return Ok((UdpSocket::bind(address)?, Families::of(ip)));
    }
    match UdpSocket::bind(address) {
        Ok(socket) => {
            if sockets::udp_is_v6_only(&socket) == Some(false) {
                return Ok((socket, Families::BOTH));
            }
        }
        Err(error) if error.kind() == ErrorKind::AddrInUse => return Err(error),
        Err(_) => {}
    }
    Ok((UdpSocket::bind(all_of_v4(port))?, Families::V4))
}

/// The same for TCP.
pub fn tcp(ip: IpAddr, port: u16) -> io::Result<(TcpListener, Families)> {
    let address = SocketAddr::new(ip, port);
    if !is_both(ip) {
        return Ok((TcpListener::bind(address)?, Families::of(ip)));
    }
    match TcpListener::bind(address) {
        Ok(listener) => {
            if sockets::tcp_is_v6_only(&listener) == Some(false) {
                return Ok((listener, Families::BOTH));
            }
        }
        Err(error) if error.kind() == ErrorKind::AddrInUse => return Err(error),
        Err(_) => {}
    }
    Ok((TcpListener::bind(all_of_v4(port))?, Families::V4))
}

/// How much a socket of UDP asks to keep of what comes in, as quic-go does: 7 MiB.
pub const BUFFER: u32 = 7 << 20;

/// Asks for a larger receive buffer, for datagrams that come faster than they are read.
/// Linux's default of 208 KiB holds about 90 datagrams of QUIC. Linux gives twice what is
/// asked for, half of it for its own records, but at most twice net.core.rmem_max. Gives a
/// warning if that is less than `BUFFER`, as in quic-go. Cargo's builds don't ask.
pub fn enlarge(socket: &UdpSocket, what: &str) -> Option<String> {
    let size = sockets::enlarge(socket, BUFFER)?;
    if size >= BUFFER {
        return None;
    }
    Some(format!(
        "The UDP socket of {what} keeps {} KiB of what comes in, not 7 MiB: \
         sysctl -w net.core.rmem_max={BUFFER} allows more",
        size / 1024
    ))
}

/// The other side's address, as IPv4 if a socket of both families saw it mapped into IPv6.
pub fn canonical(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(IpAddr::V4(ip), v6.port());
    }
    address
}

/// Whether an address is of IPv4 mapped into IPv6. No node is at such an address: in a
/// record it could get past the checks of private addresses, since it is IPv4 to Linux.
pub fn is_mapped(address: SocketAddr) -> bool {
    canonical(address) != address
}

/// Where a socket of IPv6 sends to: an IPv4 address mapped into IPv6.
pub fn to_send(address: SocketAddr, is_v6: bool) -> SocketAddr {
    match address {
        SocketAddr::V4(v4) if is_v6 => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => address,
    }
}

/// This machine's address toward the internet in a family, if it has a route there. The
/// way is asked to addresses of documentation, 192.0.2.1 and 2001:db8::1, to which there is
/// a route if there is one to the internet. Nothing is sent.
pub fn source(v6: bool) -> Option<IpAddr> {
    let (from, to) = if v6 {
        (
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 9)),
        )
    } else {
        (all_of_v4(0), SocketAddr::from(([192, 0, 2, 1], 9)))
    };
    let socket = UdpSocket::bind(from).ok()?;
    socket.connect(to).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Which families this node can reach others in, of those that its sockets take. Without a
/// route to the internet in any of them, as in a private network, it tries all that they
/// take.
pub fn reachable(sockets: Families) -> Families {
    let reached = Families {
        v4: sockets.v4 && source(false).is_some(),
        v6: sockets.v6 && source(true).is_some(),
    };
    if !reached.v4 && !reached.v6 {
        return sockets;
    }
    reached
}

/// Whether others on the internet can reach an IPv6 address: one of 2000::/3, but not of
/// documentation (2001:db8::/32), of Teredo (2001::/32) or of 6to4 (2002::/16), whose
/// IPv4 address in it is what counts.
pub fn is_public6(ip: Ipv6Addr) -> bool {
    let [a, b, c, d, ..] = ip.octets();
    let is_global = a & 0xe0 == 0x20;
    let is_documentation = [a, b, c, d] == [0x20, 0x01, 0x0d, 0xb8];
    let is_teredo = [a, b, c, d] == [0x20, 0x01, 0, 0];
    let is_6to4 = [a, b] == [0x20, 0x02];
    is_global && !is_documentation && !is_teredo && !is_6to4
}

/// This machine's IPv6 address that others on the internet can reach, if it has one.
pub fn public6() -> Option<Ipv6Addr> {
    match source(true)? {
        IpAddr::V6(ip) if is_public6(ip) => Some(ip),
        _ => None,
    }
}
