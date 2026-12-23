// A made-up router on 127.0.0.1, with UPnP and NAT-PMP, some of which lie or stall. No
// datagram leaves this machine: the search goes to the router's own port, not to the
// group of SSDP.

use crate::network::mapping::{Mapper, Outside, Ports};
use crate::queue::Queue;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PORTS: Ports = Ports {
    tcp: 9001,
    udp: 9000,
    quic: Some(9001),
};

fn description(control: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><root><device><deviceList><device><deviceList><device><serviceList><service>\
         <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>{control}</controlURL>\
         </service></serviceList></device></deviceList></device></deviceList></device></root>"
    )
}

/// What a made-up router does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// It maps all that it is asked to.
    Good,
    /// It takes only leases for good (code 725).
    OnlyPermanent,
    /// Its description is elsewhere than where the search's answer came from.
    Elsewhere,
    /// It sends its description a byte at a time, for ever.
    Slow,
    /// It sends a description without end.
    Endless,
    /// It answers each action with what isn't XML.
    Garbage,
}

/// The actions that a router was asked for, as `ACTION PROTOCOL PORT LEASE`.
type Log = Arc<Mutex<Vec<String>>>;

fn field<'a>(body: &'a str, name: &str) -> &'a str {
    let open = format!("<{name}>");
    let Some(start) = body.find(&open) else {
        return "";
    };
    let rest = &body[start + open.len()..];
    &rest[..rest.find('<').unwrap_or(rest.len())]
}

fn serve(mut stream: TcpStream, kind: Kind, log: &Log) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let Ok(count) = stream.read(&mut buffer) else {
            return;
        };
        if count == 0 {
            return;
        }
        request.extend_from_slice(&buffer[..count]);
        let text = String::from_utf8_lossy(&request).to_string();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .map(|value| value.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            if request.len() >= end + 4 + length {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&request).to_string();
    if text.starts_with("GET /root.xml") {
        match kind {
            Kind::Slow => {
                for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".repeat(1000) {
                    if stream.write_all(&[byte]).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
            Kind::Endless => {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n<root>");
                let chunk = "<a>x</a>".repeat(1000);
                while stream.write_all(chunk.as_bytes()).is_ok() {}
            }
            _ => {
                let body = description("/ctl");
                let _ = stream.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                        .as_bytes(),
                );
            }
        }
        return;
    }
    let action = text
        .lines()
        .find_map(|line| line.strip_prefix("SOAPAction: "))
        .unwrap_or("")
        .rsplit('#')
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    log.lock().unwrap().push(format!(
        "{action} {} {} {}",
        field(&text, "NewProtocol"),
        field(&text, "NewExternalPort"),
        field(&text, "NewLeaseDuration")
    ));
    let (status, body) = if kind == Kind::Garbage {
        (200, "<<<".to_string())
    } else if action == "GetExternalIPAddress" {
        (200, "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>81.2.3.4</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>".to_string())
    } else if kind == Kind::OnlyPermanent
        && action == "AddPortMapping"
        && field(&text, "NewLeaseDuration") != "0"
    {
        (500, "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>725</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>".to_string())
    } else {
        (
            200,
            format!("<s:Envelope><s:Body><u:{action}Response/></s:Body></s:Envelope>"),
        )
    };
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

/// Starts a router of UPnP on 127.0.0.1. Gives the port that the search goes to.
fn upnp_router(kind: Kind, log: Log) -> u16 {
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http.local_addr().unwrap().port();
    let ssdp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ssdp_port = ssdp.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut buffer = [0; 2048];
        while let Ok((count, from)) = ssdp.recv_from(&mut buffer) {
            let search = String::from_utf8_lossy(&buffer[..count]).to_string();
            assert!(search.starts_with("M-SEARCH * HTTP/1.1\r\n"));
            let host = if kind == Kind::Elsewhere {
                "127.0.0.2"
            } else {
                "127.0.0.1"
            };
            let answer = format!(
                "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://{host}:{http_port}/root.xml\r\n\r\n"
            );
            // Another device of the network answers too, and is passed over.
            let _ = ssdp.send_to(
                b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://127.0.0.1:1/x\r\n\r\n",
                from,
            );
            let _ = ssdp.send_to(answer.as_bytes(), from);
        }
    });
    thread::spawn(move || {
        for stream in http.incoming() {
            let Ok(stream) = stream else { continue };
            let log = log.clone();
            thread::spawn(move || serve(stream, kind, &log));
        }
    });
    ssdp_port
}

/// Starts a gateway with NAT-PMP on 127.0.0.1, which gives port + 30000 outside. Gives its
/// port.
fn pmp_router(log: Log) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut buffer = [0; 64];
        while let Ok((count, from)) = socket.recv_from(&mut buffer) {
            let request = &buffer[..count];
            if request == [0, 0] {
                let _ = socket.send_to(&[0, 128, 0, 0, 0, 0, 0, 7, 81, 2, 3, 4], from);
                continue;
            }
            assert_eq!(count, 12);
            let internal = u16::from_be_bytes([request[4], request[5]]);
            let lifetime = u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
            log.lock()
                .unwrap()
                .push(format!("map {} {internal} {lifetime}", request[1]));
            let external = if lifetime == 0 { 0 } else { internal + 30000 };
            let mut answer = vec![0, 128 + request[1], 0, 0, 0, 0, 0, 7];
            answer.extend_from_slice(&internal.to_be_bytes());
            answer.extend_from_slice(&external.to_be_bytes());
            answer.extend_from_slice(&lifetime.to_be_bytes());
            let _ = socket.send_to(&answer, from);
        }
    });
    port
}

/// A port on which nothing answers.
fn silent_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs a mapper. Gives what it told, and the network's end of that, which takes the
/// mappings away when it is dropped.
fn map(
    search: u16,
    pmp: u16,
    seconds: u64,
) -> (
    Vec<Outside>,
    Queue<Outside>,
    thread::JoinHandle<()>,
    Queue<()>,
) {
    let to = SocketAddr::from(([127, 0, 0, 1], search));
    let mapper = Mapper::with(PORTS, to, Some(Ipv4Addr::LOCALHOST), pmp);
    let network = mapper.outside.other_end();
    let stopped = mapper.stopped.other_end();
    let thread = thread::spawn(move || mapper.run());
    let start = Instant::now();
    let mut told = Vec::new();
    while start.elapsed() < Duration::from_secs(seconds) && told.is_empty() && !thread.is_finished()
    {
        told = network.take();
        thread::sleep(Duration::from_millis(20));
    }
    (told, network, thread, stopped)
}

fn actions(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

#[test]
fn maps_ports_with_upnp_and_takes_them_away() {
    let log = Log::default();
    let search = upnp_router(Kind::Good, log.clone());
    let (told, network, thread, stopped) = map(search, silent_port(), 20);
    assert_eq!(
        told,
        vec![Outside {
            ip: Some(Ipv4Addr::new(81, 2, 3, 4)),
            tcp: Some(9001),
            udp: Some(9000),
            quic: Some(9001),
        }]
    );
    assert_eq!(
        actions(&log),
        [
            "GetExternalIPAddress   ",
            "AddPortMapping TCP 9001 3600",
            "AddPortMapping UDP 9000 3600",
            "AddPortMapping UDP 9001 3600"
        ]
    );
    drop(network);
    thread.join().unwrap();
    assert_eq!(stopped.take().len(), 1);
    assert_eq!(
        actions(&log)[4..],
        [
            "DeletePortMapping TCP 9001 ",
            "DeletePortMapping UDP 9000 ",
            "DeletePortMapping UDP 9001 "
        ]
    );
}

/// A program that is told to end has the mappings taken away first. Before the mapper runs,
/// as while the node waits for its first state, it ends at once.
#[test]
fn takes_mappings_away_at_the_end() {
    let log = Log::default();
    let search = upnp_router(Kind::Good, log.clone());
    let to = SocketAddr::from(([127, 0, 0, 1], search));
    let mapper = Mapper::with(PORTS, to, Some(Ipv4Addr::LOCALHOST), silent_port());
    let ending = mapper.ending();
    let network = mapper.outside.other_end();
    let start = Instant::now();
    ending.take_away();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(actions(&log).is_empty());
    let thread = thread::spawn(move || mapper.run());
    while network.take().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(20));
    }
    ending.take_away();
    assert_eq!(actions(&log).len(), 7);
    assert!(
        actions(&log)[4..]
            .iter()
            .all(|action| action.starts_with("DeletePortMapping"))
    );
    thread.join().unwrap();
}

#[test]
fn takes_a_lease_for_good_if_it_has_to() {
    let log = Log::default();
    let search = upnp_router(Kind::OnlyPermanent, log.clone());
    let (told, _network, _thread, _) = map(search, silent_port(), 20);
    assert_eq!(told.len(), 1);
    assert_eq!(
        actions(&log)[1..3],
        ["AddPortMapping TCP 9001 3600", "AddPortMapping TCP 9001 0"]
    );
}

#[test]
fn maps_ports_with_nat_pmp_and_takes_the_ports_it_gets() {
    let log = Log::default();
    let (told, network, thread, stopped) = map(silent_port(), pmp_router(log.clone()), 20);
    assert_eq!(
        told,
        vec![Outside {
            ip: Some(Ipv4Addr::new(81, 2, 3, 4)),
            tcp: Some(39001),
            udp: Some(39000),
            quic: Some(39001),
        }]
    );
    assert_eq!(
        actions(&log),
        ["map 2 9001 3600", "map 1 9000 3600", "map 1 9001 3600"]
    );
    drop(network);
    thread.join().unwrap();
    assert_eq!(stopped.take().len(), 1);
    assert_eq!(
        actions(&log)[3..],
        ["map 2 9001 0", "map 1 9000 0", "map 1 9001 0"]
    );
}

#[test]
fn follows_no_router_that_lies_or_stalls() {
    let mut runs = Vec::new();
    for kind in [Kind::Elsewhere, Kind::Slow, Kind::Endless, Kind::Garbage] {
        runs.push(thread::spawn(move || {
            let log = Log::default();
            let search = upnp_router(kind, log.clone());
            let start = Instant::now();
            let (told, _network, thread, _) = map(search, silent_port(), 30);
            assert!(told.is_empty());
            thread.join().unwrap();
            // The search and the description take three seconds at most, and NAT-PMP
            // four.
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "{:?}",
                start.elapsed()
            );
            if kind == Kind::Garbage {
                assert_eq!(actions(&log).len(), 4);
            } else {
                assert!(actions(&log).is_empty());
            }
        }));
    }
    for run in runs {
        run.join().unwrap();
    }
}

#[test]
fn stops_when_asked() {
    let log = Log::default();
    let search = upnp_router(Kind::Good, log.clone());
    let to = SocketAddr::from(([127, 0, 0, 1], search));
    let mapper = Mapper::with(PORTS, to, Some(Ipv4Addr::LOCALHOST), silent_port());
    let network = mapper.outside.other_end();
    let (stop, stopped) = (mapper.stop.other_end(), mapper.stopped.other_end());
    let thread = thread::spawn(move || mapper.run());
    let start = Instant::now();
    while network.take().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(20));
    }
    stop.put(());
    thread.join().unwrap();
    assert_eq!(stopped.take().len(), 1);
    assert_eq!(actions(&log).len(), 7);
    drop(network);
}
