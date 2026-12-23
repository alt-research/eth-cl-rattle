// A router's description, and what is asked of its service for connections over SOAP:
// to map a port, to take a mapping away, and to say its address outside (WANIPConnection
// versions 1 and 2, WANPPPConnection version 1).

use crate::address::{Place, ipv4_text, read_ipv4};
use crate::xml::{Item, items, text_of};

/// The services that map ports, the best first.
pub const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

/// The longest answer to an action that is read.
pub const MOST_ANSWER: usize = 16 << 10;

/// What routers say when they refuse.
pub const CONFLICT: u16 = 718;
pub const ONLY_PERMANENT: u16 = 725;

/// What `NewPortMappingDescription` says, so that whoever looks at the router knows.
const DESCRIPTION: &str = "eth-cl-rattle beacon";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

/// A service that maps ports, and where it is asked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Service {
    pub kind: String,
    pub control: Place,
}

impl Service {
    /// Whether it has `AddAnyPortMapping`, which picks another port if this one is taken.
    pub fn picks_ports(&self) -> bool {
        self.kind.ends_with(":2")
    }
}

/// How good a service is, or nothing if it maps no ports.
fn rank(kind: &str) -> Option<usize> {
    for (at, known) in SERVICES.iter().enumerate() {
        if kind == *known {
            return Some(at);
        }
    }
    None
}

/// The best service in the description at `location`. Its control has to be on the same
/// host, as does a base for its address.
pub fn service(location: &Place, description: &[u8]) -> Option<Service> {
    let found = items(description)?;
    let mut base = location.clone();
    if let Some(text) = text_of(&found, "URLBase")
        && let Some(place) = Place::read(&text)
        && place.ip == location.ip
    {
        base = place;
    }
    let mut best: Option<(usize, Service)> = None;
    let mut kind: Option<String> = None;
    let mut control: Option<String> = None;
    let mut current: Option<&str> = None;
    for item in &found {
        match item {
            Item::Start(name) => {
                if name == "service" {
                    kind = None;
                    control = None;
                }
                current = Some(name.as_str());
            }
            Item::Text(text) => match current {
                Some("serviceType") => kind = Some(text.clone()),
                Some("controlURL") => control = Some(text.clone()),
                _ => {}
            },
            Item::End(name) => {
                current = None;
                if name != "service" {
                    continue;
                }
                let (Some(found_kind), Some(found_control)) = (kind.take(), control.take()) else {
                    continue;
                };
                let Some(at) = rank(&found_kind) else {
                    continue;
                };
                let Some(place) = base.join(&found_control) else {
                    continue;
                };
                let is_better = match &best {
                    Some((known, _)) => at < *known,
                    None => true,
                };
                if place.ip == location.ip && is_better {
                    best = Some((
                        at,
                        Service {
                            kind: found_kind,
                            control: place,
                        },
                    ));
                }
            }
        }
    }
    best.map(|(_, service)| service)
}

/// An action: the value of its `SOAPAction` line, and its body.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Action {
    pub soap_action: String,
    pub body: Vec<u8>,
}

/// The envelope of an action with these arguments, in their order.
fn action(service: &Service, name: &str, arguments: &[(&str, String)]) -> Action {
    let mut body = String::from(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>",
    );
    body.push_str(&format!("<u:{name} xmlns:u=\"{}\">", service.kind));
    for (argument, value) in arguments {
        body.push_str(&format!("<{argument}>{value}</{argument}>"));
    }
    body.push_str(&format!("</u:{name}></s:Body></s:Envelope>\r\n"));
    Action {
        soap_action: format!("\"{}#{name}\"", service.kind),
        body: body.into_bytes(),
    }
}

/// Asks to pass what comes to `external` on to `client` at `internal`, for `lease`
/// seconds, or for good with 0. `any` asks a service of version 2 to pick another port if
/// that one is taken.
pub fn add(
    service: &Service,
    protocol: Protocol,
    external: u16,
    internal: u16,
    client: [u8; 4],
    lease: u32,
    any: bool,
) -> Action {
    let name = if any {
        "AddAnyPortMapping"
    } else {
        "AddPortMapping"
    };
    let arguments = [
        ("NewRemoteHost", String::new()),
        ("NewExternalPort", external.to_string()),
        ("NewProtocol", protocol.name().to_string()),
        ("NewInternalPort", internal.to_string()),
        ("NewInternalClient", ipv4_text(client)),
        ("NewEnabled", "1".to_string()),
        ("NewPortMappingDescription", DESCRIPTION.to_string()),
        ("NewLeaseDuration", lease.to_string()),
    ];
    action(service, name, &arguments)
}

/// Asks to take a mapping away.
pub fn delete(service: &Service, protocol: Protocol, external: u16) -> Action {
    let arguments = [
        ("NewRemoteHost", String::new()),
        ("NewExternalPort", external.to_string()),
        ("NewProtocol", protocol.name().to_string()),
    ];
    action(service, "DeletePortMapping", &arguments)
}

/// Asks for the router's address outside.
pub fn ask_address(service: &Service) -> Action {
    action(service, "GetExternalIPAddress", &[])
}

/// What a router answered to an action.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    Done(Vec<Item>),
    /// It refused, with this code, or with 0 if it gave none.
    Refused(u16),
    /// The answer can't be read.
    Bad,
}

/// Reads an answer by its status and body.
pub fn read(status: u16, body: &[u8]) -> Answer {
    if body.len() > MOST_ANSWER {
        return Answer::Bad;
    }
    let Some(found) = items(body) else {
        return Answer::Bad;
    };
    if status != 200 && status != 500 {
        return Answer::Bad;
    }
    let code = text_of(&found, "errorCode").and_then(|text| u16::from_str_radix(&text, 10).ok());
    match code {
        Some(code) => Answer::Refused(code),
        None => {
            if status == 200 {
                Answer::Done(found)
            } else {
                Answer::Refused(0)
            }
        }
    }
}

/// The address in an answer to `ask_address`.
pub fn address_of(found: &[Item]) -> Option<[u8; 4]> {
    read_ipv4(&text_of(found, "NewExternalIPAddress")?)
}

/// The port that `AddAnyPortMapping` picked.
pub fn port_of(found: &[Item]) -> Option<u16> {
    let port = u16::from_str_radix(&text_of(found, "NewReservedPort")?, 10).ok()?;
    if port == 0 { None } else { Some(port) }
}
