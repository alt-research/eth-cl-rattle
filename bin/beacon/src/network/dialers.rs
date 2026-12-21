// Threads that open connections, since each can take seconds, and most nodes of a large
// network can't be reached.

use crate::clock::pause;
use crate::network::{Queues, Settings, run};
use crate::queue::Queue;
use crate::threads::both;
use peers::Contact;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

/// How long a node has to answer, in seconds.
const PATIENCE: u64 = 5;

/// How long to wait before looking for new contacts, in milliseconds.
const REST: u64 = 50;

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

fn dial(contact: &Contact) -> Option<TcpStream> {
    let address = SocketAddr::new(ip_address(&contact.ip)?, contact.port);
    TcpStream::connect_timeout(&address, Duration::from_secs(PATIENCE)).ok()
}

impl Dialer {
    /// Dials until the other end is gone.
    fn run(self) {
        while !self.contacts.is_alone() {
            for contact in self.contacts.take() {
                let socket = dial(&contact);
                self.done.put((contact, socket));
            }
            pause(REST);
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
