// Threads that open connections, since each can take seconds, and most nodes of a large
// network can't be reached.

use crate::network::{Queues, Settings, run};
use crate::queue::Queue;
use crate::threads::both;
use peers::Contact;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

/// How long a node has to answer, in seconds.
const PATIENCE: u64 = 5;

/// How long a dialer sleeps at most while nobody is to be dialed, in milliseconds. A contact,
/// or the network's end going away, wakes it sooner.
const REST: u64 = 1000;

/// A thread's queues: whom to dial, and what came of it.
pub struct Dialer {
    pub contacts: Queue<Contact>,
    pub done: Queue<(Contact, Option<TcpStream>)>,
}

pub fn ip_address(bytes: &[u8]) -> Option<IpAddr> {
    if let Some(ip) = bytes.first_chunk::<4>()
        && bytes.len() == 4
    {
        return Some(IpAddr::from(*ip));
    }
    match bytes.first_chunk::<16>() {
        Some(ip) if bytes.len() == 16 => Some(IpAddr::from(*ip)),
        _ => None,
    }
}

fn connect(ip: &[u8], port: u16) -> Option<TcpStream> {
    let address = SocketAddr::new(ip_address(ip)?, port);
    TcpStream::connect_timeout(&address, Duration::from_secs(PATIENCE)).ok()
}

/// Dials a node at its first address, and then at its other one. Without a route to a
/// family, the first try fails at once.
fn dial(contact: &Contact) -> Option<TcpStream> {
    if let Some(socket) = connect(&contact.ip, contact.port) {
        return Some(socket);
    }
    let elsewhere = contact.elsewhere.as_ref()?;
    connect(&elsewhere.ip, elsewhere.port)
}

impl Dialer {
    /// Dials until the other end is gone.
    fn run(self) {
        while !self.contacts.is_alone() {
            for contact in self.contacts.take() {
                let socket = dial(&contact);
                self.done.put((contact, socket));
            }
            self.contacts.wait(REST);
        }
    }
}

/// Runs the network, with a thread for each dialer beside it.
pub fn run_with(mut dialers: Vec<Dialer>, settings: Settings, queues: Queues) {
    match dialers.pop() {
        Some(dialer) => {
            both(
                move || dialer.run(),
                move || run_with(dialers, settings, queues),
            );
        }
        None => run(settings, queues),
    }
}
