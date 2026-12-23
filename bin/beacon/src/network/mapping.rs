// Asks the router of a home network to pass connections from outside on to this node: to
// its TCP port, its UDP port for discovery and the one for QUIC. It tries UPnP first, and
// then NAT-PMP, as Nimbus and go-libp2p do. A thread of its own does this, since a router
// can take seconds to answer. It renews the mappings, and takes them away at the end.
//
// The router is trusted no more than another node: `crates/portmap` reads what it says,
// with limits, and only its own address is followed. Each exchange has a time limit.

use crate::clock::{milliseconds, pause};
use crate::node::log;
use crate::queue::Queue;
use crate::signals::Watch;
use http::{Address, Response};
use portmap::igd::{self, Answer};
use portmap::{Place, Protocol, Service, ipv4_text, is_local, is_public, pmp, ssdp};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::Duration;

/// How long all answers to a search may take, and an exchange over HTTP, in milliseconds.
const SEARCH_MS: u64 = 3000;
const HTTP_MS: u64 = 3000;

/// How long a socket waits for the next datagram or bytes, in milliseconds.
const STEP_MS: u64 = 250;

/// How long the mapper sleeps at most between two looks at its mappings, in milliseconds. A
/// request to stop, or the network's end going away, wakes it sooner.
const REST_MS: u64 = 60_000;

/// How many answers to a search are looked at.
const MOST_ROUTERS: usize = 8;

/// How many times NAT-PMP asks, waiting twice as long each time from 250 ms: 3.75 s in
/// all. RFC 6886 says nine times, which takes a minute.
const PMP_TRIES: u32 = 4;

/// The lease that is asked for, in seconds: an hour, as Lighthouse asks.
const LEASE: u32 = 3600;

/// Where Linux has its routes.
const ROUTES: &str = "/proc/net/route";

/// The ports of this node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ports {
    pub tcp: u16,
    pub udp: u16,
    pub quic: Option<u16>,
}

/// What the router passes on to this node, as others should hear it: its address outside if
/// that is one that others can reach, and the ports outside.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outside {
    pub ip: Option<Ipv4Addr>,
    pub tcp: Option<u16>,
    pub udp: Option<u16>,
    pub quic: Option<u16>,
}

impl Outside {
    pub const NONE: Outside = Outside {
        ip: None,
        tcp: None,
        udp: None,
        quic: None,
    };
}

/// How a router is asked.
enum Router {
    Upnp(Service),
    Pmp(SocketAddrV4),
}

/// A port that is mapped.
struct Mapping {
    protocol: Protocol,
    internal: u16,
    external: u16,
    /// What is in the record for it.
    role: Role,
    renew_at: u64,
    failures: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Tcp,
    Udp,
    Quic,
}

pub struct Mapper {
    ports: Ports,
    /// Where the search goes: the group of SSDP, or a made-up router in tests.
    search_to: SocketAddr,
    /// The gateway, unless `/proc/net/route` is read, and the port of its NAT-PMP.
    gateway: Option<Ipv4Addr>,
    pmp_port: u16,
    /// To the network's thread, which is gone at the end.
    pub outside: Queue<Outside>,
    /// Whether the mapper runs. Before that, there is nothing to take away.
    pub started: Queue<()>,
    /// Someone asks to take the mappings away now, and hears when they are.
    pub stop: Queue<()>,
    pub stopped: Queue<()>,
}

/// The other ends of these, for the thread that ends the program.
pub struct Ending {
    started: Queue<()>,
    stop: Queue<()>,
    stopped: Queue<()>,
}

/// Linux's table of routes, which is short.
fn read_routes() -> Option<String> {
    String::from_utf8(std::fs::read(ROUTES).ok()?).ok()
}

/// This machine's address toward `to`. Nothing is sent.
fn local_address(to: SocketAddr) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
    socket.connect(to).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// Sends a request over HTTP and reads the status and the body of the answer, with at most
/// `most` bytes, all within `HTTP_MS`.
fn exchange(place: &Place, request: &[u8], most: usize) -> Result<(u16, Vec<u8>), String> {
    let address = SocketAddr::from((place.ip, place.port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(HTTP_MS))
        .map_err(|error| error.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(STEP_MS)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(HTTP_MS)));
    stream
        .write_all(request)
        .map_err(|error| error.to_string())?;
    let until = milliseconds().saturating_add(HTTP_MS);
    let mut response = Response::new(most);
    let mut buffer = vec![0; 4096];
    while milliseconds() < until {
        match stream.read(&mut buffer) {
            Ok(0) => {
                if response.close() {
                    return Ok((response.status, std::mem::take(&mut response.body)));
                }
                return Err("the answer was cut off".to_string());
            }
            Ok(count) => {
                let part = buffer.get(..count).unwrap_or(&[]);
                if response.take(part)? {
                    return Ok((response.status, std::mem::take(&mut response.body)));
                }
            }
            Err(error)
                if error.kind() == ErrorKind::WouldBlock
                    || error.kind() == ErrorKind::TimedOut
                    || error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Err("the router took too long".to_string())
}

/// The address of a place, for the requests of `crates/http`.
fn http_address(place: &Place) -> Address {
    Address {
        host: format!("{}:{}", ipv4_text(place.ip), place.port),
        path: place.path.clone(),
        tls: None,
    }
}

/// Asks a service to do an action.
fn act(service: &Service, action: &portmap::igd::Action) -> Answer {
    let fields = [
        ("Content-Type", "text/xml; charset=\"utf-8\""),
        ("SOAPAction", action.soap_action.as_str()),
        ("Connection", "close"),
    ];
    let request = http::post_to(&http_address(&service.control), "", &fields, &action.body);
    match exchange(&service.control, &request, igd::MOST_ANSWER) {
        Ok((status, body)) => igd::read(status, &body),
        Err(_) => Answer::Bad,
    }
}

/// Sends a datagram to the gateway's NAT-PMP and waits for an answer from it, asking again
/// after 250 ms, 500 ms and so on.
fn ask_pmp(to: SocketAddrV4, request: &[u8], tries: u32) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
    let to = SocketAddr::V4(to);
    let mut wait = STEP_MS;
    let mut buffer = vec![0; pmp::MOST_ANSWER];
    for _ in 0..tries {
        let _ = socket.send_to(request, to);
        let until = milliseconds().saturating_add(wait);
        let _ = socket.set_read_timeout(Some(Duration::from_millis(wait)));
        while milliseconds() < until {
            match socket.recv_from(&mut buffer) {
                // Only the gateway's own port answers (RFC 6886, 3.2).
                Ok((count, from)) if from == to => {
                    return Some(buffer.get(..count).unwrap_or(&[]).to_vec());
                }
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => return None,
                Err(_) => break,
            }
        }
        wait = wait.saturating_mul(2);
    }
    None
}

impl Mapper {
    /// Asks the gateway of the default route, and searches for one in the group of SSDP.
    pub fn new(ports: Ports) -> Mapper {
        Mapper::with(
            ports,
            SocketAddr::from((ssdp::GROUP, ssdp::PORT)),
            None,
            pmp::PORT,
        )
    }

    /// The same with another place to search, and a gateway, for tests.
    pub fn with(
        ports: Ports,
        search_to: SocketAddr,
        gateway: Option<Ipv4Addr>,
        pmp_port: u16,
    ) -> Mapper {
        Mapper {
            ports,
            search_to,
            gateway,
            pmp_port,
            outside: Queue::new(),
            stop: Queue::new(),
            stopped: Queue::new(),
            started: Queue::new(),
        }
    }

    pub fn ending(&self) -> Ending {
        Ending {
            started: self.started.other_end(),
            stop: self.stop.other_end(),
            stopped: self.stopped.other_end(),
        }
    }

    fn gateway(&self) -> Option<Ipv4Addr> {
        match self.gateway {
            Some(gateway) => Some(gateway),
            None => portmap::default_gateway(&read_routes()?).map(Ipv4Addr::from),
        }
    }

    /// Whether to go on: nobody asked to stop, and the network is there.
    fn goes_on(&self) -> bool {
        self.stop.take().is_empty() && !self.outside.is_alone()
    }

    /// Searches for a router with UPnP. Only answers from the gateway are taken, if it is
    /// known, and otherwise from addresses of the home network, and only a description at
    /// the address that answered is read.
    fn search(&self, gateway: Option<Ipv4Addr>) -> Option<Service> {
        let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
        // UDA 1.1, 1.3.2: two hops at most.
        let _ = socket.set_multicast_ttl_v4(2);
        let _ = socket.set_read_timeout(Some(Duration::from_millis(STEP_MS)));
        let _ = socket.send_to(&ssdp::search(), self.search_to);
        let until = milliseconds().saturating_add(SEARCH_MS);
        let mut buffer = vec![0; ssdp::MOST_ANSWER];
        let mut tried: Vec<Ipv4Addr> = Vec::new();
        while milliseconds() < until && tried.len() < MOST_ROUTERS {
            let (count, from) = match socket.recv_from(&mut buffer) {
                Ok(answer) => answer,
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock
                        || error.kind() == ErrorKind::TimedOut
                        || error.kind() == ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(_) => return None,
            };
            let IpAddr::V4(sender) = from.ip() else {
                continue;
            };
            let may_be = match gateway {
                Some(gateway) => sender == gateway,
                None => is_local(sender.octets()),
            };
            if !may_be || tried.contains(&sender) {
                continue;
            }
            let Some(location) = ssdp::location(buffer.get(..count).unwrap_or(&[])) else {
                continue;
            };
            if location.ip != sender.octets() {
                continue;
            }
            tried.push(sender);
            let request = http::get(&http_address(&location), "", "text/xml");
            if let Ok((status, description)) =
                exchange(&location, &request, portmap::xml::MOST_DOCUMENT)
                && status == 200
                && let Some(service) = igd::service(&location, &description)
            {
                return Some(service);
            }
        }
        None
    }

    /// The ports to map, by role.
    fn wanted(&self) -> Vec<(Protocol, u16, Role)> {
        let mut wanted = vec![
            (Protocol::Tcp, self.ports.tcp, Role::Tcp),
            (Protocol::Udp, self.ports.udp, Role::Udp),
        ];
        if let Some(quic) = self.ports.quic
            && quic != self.ports.udp
        {
            wanted.push((Protocol::Udp, quic, Role::Quic));
        }
        wanted
    }

    /// Maps a port with UPnP. Gives the port outside and the lease.
    fn add_upnp(
        service: &Service,
        protocol: Protocol,
        internal: u16,
        external: u16,
        client: Ipv4Addr,
    ) -> Result<(u16, u32), u16> {
        let client = client.octets();
        let mut lease = LEASE;
        let add = igd::add(service, protocol, external, internal, client, lease, false);
        let mut answer = act(service, &add);
        if answer == Answer::Refused(igd::ONLY_PERMANENT) {
            lease = 0;
            let add = igd::add(service, protocol, external, internal, client, lease, false);
            answer = act(service, &add);
        }
        if answer == Answer::Refused(igd::CONFLICT) && service.picks_ports() {
            let add = igd::add(service, protocol, external, internal, client, lease, true);
            if let Answer::Done(found) = act(service, &add) {
                return igd::port_of(&found).map(|port| (port, lease)).ok_or(0);
            }
        }
        match answer {
            Answer::Done(_) => Ok((external, lease)),
            Answer::Refused(code) => Err(code),
            Answer::Bad => Err(0),
        }
    }

    /// Maps a port with NAT-PMP. Gives the port outside and the lifetime.
    fn add_pmp(
        gateway: SocketAddrV4,
        protocol: Protocol,
        internal: u16,
        external: u16,
    ) -> Option<(u16, u32)> {
        let request = pmp::ask(protocol, internal, external, pmp::LIFETIME);
        let answer = ask_pmp(gateway, &request, PMP_TRIES)?;
        let grant = pmp::read_grant(&answer, protocol, internal).ok()?;
        if grant.external == 0 || grant.lifetime == 0 {
            return None;
        }
        Some((grant.external, grant.lifetime))
    }

    /// Finds a router, and maps all ports. Gives the router, its address outside if it
    /// says, this machine's address toward it and the mappings, or nothing if no router
    /// maps any port.
    fn start(&self) -> Option<(Router, Option<Ipv4Addr>, Ipv4Addr, Vec<Mapping>)> {
        let gateway = self.gateway();
        let toward = match gateway {
            Some(gateway) => SocketAddr::V4(SocketAddrV4::new(gateway, self.pmp_port)),
            None => self.search_to,
        };
        let client = local_address(toward)?;
        if is_public(client.octets()) {
            log(&format!(
                "This machine has an address that others can reach, {client}: no ports to map"
            ));
            return None;
        }
        let now = milliseconds();
        let mut mappings = Vec::new();
        if let Some(service) = self.search(gateway) {
            let ip = match act(&service, &igd::ask_address(&service)) {
                Answer::Done(found) => igd::address_of(&found).map(Ipv4Addr::from),
                _ => None,
            };
            for (protocol, internal, role) in self.wanted() {
                match Mapper::add_upnp(&service, protocol, internal, internal, client) {
                    Ok((external, lease)) => mappings.push(Mapping {
                        protocol,
                        internal,
                        external,
                        role,
                        renew_at: portmap::renewal(now, lease),
                        failures: 0,
                    }),
                    Err(code) => log(&format!(
                        "The router {} doesn't map {} port {internal}, with code {code}",
                        ipv4_text(service.control.ip),
                        protocol.name()
                    )),
                }
            }
            if !mappings.is_empty() {
                return Some((Router::Upnp(service), ip, client, mappings));
            }
        }
        let gateway = SocketAddrV4::new(gateway?, self.pmp_port);
        let answer = ask_pmp(gateway, &pmp::ASK_ADDRESS, PMP_TRIES)?;
        let (ip, _) = pmp::read_address(&answer).ok()?;
        for (protocol, internal, role) in self.wanted() {
            if let Some((external, lifetime)) =
                Mapper::add_pmp(gateway, protocol, internal, internal)
            {
                mappings.push(Mapping {
                    protocol,
                    internal,
                    external,
                    role,
                    renew_at: portmap::renewal(now, lifetime),
                    failures: 0,
                });
            }
        }
        if mappings.is_empty() {
            return None;
        }
        Some((
            Router::Pmp(gateway),
            Some(Ipv4Addr::from(ip)),
            client,
            mappings,
        ))
    }

    /// Renews a mapping that is due. Gives whether its port outside changed.
    fn renew(router: &Router, client: Ipv4Addr, mapping: &mut Mapping, now: u64) -> bool {
        let (protocol, internal, external) = (mapping.protocol, mapping.internal, mapping.external);
        let granted = match router {
            Router::Upnp(service) => {
                Mapper::add_upnp(service, protocol, internal, external, client).ok()
            }
            Router::Pmp(gateway) => Mapper::add_pmp(*gateway, protocol, internal, external),
        };
        match granted {
            Some((external, lease)) => {
                let is_new = external != mapping.external;
                mapping.external = external;
                mapping.failures = 0;
                mapping.renew_at = portmap::renewal(now, lease);
                is_new
            }
            None => {
                mapping.failures = mapping.failures.saturating_add(1);
                mapping.renew_at = portmap::retry(now, mapping.failures);
                false
            }
        }
    }

    /// Takes the mappings away, with one try each.
    fn remove(router: &Router, mappings: &[Mapping]) {
        for mapping in mappings {
            match router {
                Router::Upnp(service) => {
                    let _ = act(
                        service,
                        &igd::delete(service, mapping.protocol, mapping.external),
                    );
                }
                Router::Pmp(gateway) => {
                    let request = pmp::ask(mapping.protocol, mapping.internal, 0, 0);
                    let _ = ask_pmp(*gateway, &request, 1);
                }
            }
        }
    }

    /// What others should hear of.
    fn outside_of(ip: Option<Ipv4Addr>, mappings: &[Mapping]) -> Outside {
        let mut outside = Outside::NONE;
        if let Some(ip) = ip
            && is_public(ip.octets())
        {
            outside.ip = Some(ip);
        }
        for mapping in mappings {
            match mapping.role {
                Role::Tcp => outside.tcp = Some(mapping.external),
                Role::Udp => outside.udp = Some(mapping.external),
                Role::Quic => outside.quic = Some(mapping.external),
            }
        }
        outside
    }

    /// Maps the ports, keeps them mapped while the network is there, and takes them away
    /// when it is gone or when somebody asks.
    pub fn run(self) {
        self.started.put(());
        let Some((router, ip, client, mut mappings)) = self.start() else {
            log("No router maps ports for this node");
            return;
        };
        let outside = Mapper::outside_of(ip, &mappings);
        let mut ports = Vec::new();
        for mapping in &mappings {
            ports.push(format!(
                "{} {} to {}",
                mapping.protocol.name(),
                mapping.external,
                mapping.internal
            ));
        }
        let how = match &router {
            Router::Upnp(service) => format!("UPnP at {}", ipv4_text(service.control.ip)),
            Router::Pmp(gateway) => format!("NAT-PMP at {}", gateway.ip()),
        };
        let shown = match ip {
            Some(ip) if outside.ip.is_some() => format!("{ip}"),
            Some(ip) => format!("{ip}, which others can't reach,"),
            None => "an address that it doesn't say".to_string(),
        };
        log(&format!(
            "The router maps ports with {how}, from {shown}: {}",
            ports.join(", ")
        ));
        // The network's end going away wakes the thread as a request to stop does.
        self.outside.ring(&self.stop.bell());
        self.outside.put(outside);
        while self.goes_on() {
            let now = milliseconds();
            let mut has_moved = false;
            let mut next = now.saturating_add(REST_MS);
            for mapping in mappings.iter_mut() {
                if now >= mapping.renew_at && Mapper::renew(&router, client, mapping, now) {
                    has_moved = true;
                }
                next = next.min(mapping.renew_at);
            }
            if has_moved {
                self.outside.put(Mapper::outside_of(ip, &mappings));
            }
            let sleep = next.saturating_sub(milliseconds()).clamp(STEP_MS, REST_MS);
            self.stop.wait(sleep);
        }
        Mapper::remove(&router, &mappings);
        log("The router's mappings are taken away");
        self.stopped.put(());
        mappings.clear();
    }
}

/// How long the router may take to hear that the mappings go, in milliseconds. Docker and
/// systemd wait about ten seconds before they kill a program.
const REMOVAL_MS: u64 = 5000;

impl Ending {
    /// Has the mappings taken away, if the mapper runs, and waits until they are or the
    /// router has taken too long.
    pub fn take_away(&self) {
        if self.started.take().is_empty() {
            return;
        }
        self.stop.put(());
        let until = milliseconds().saturating_add(REMOVAL_MS);
        while milliseconds() < until && self.stopped.take().is_empty() && !self.stop.is_alone() {
            pause(50);
        }
    }
}

/// Waits for SIGINT or SIGTERM, then has the mappings taken away and ends the program.
pub fn stop_on_signal(signals: Watch, ending: Ending) {
    loop {
        let Some(name) = signals.wait() else {
            pause(100);
            continue;
        };
        log(&format!("Stopping: {name}"));
        ending.take_away();
        std::process::exit(0);
    }
}
