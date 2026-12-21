// The sockets of the Beacon API, on one thread that never waits for a client.

use crate::chain::Chain;
use beacon_api::{Connection, Event, Exploring, Node, Validating};
use std::env;
use std::io::{ErrorKind, Read, Write, stderr, stdout};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::ExitCode;

/// More clients than this have to wait until others are done.
const MOST_CLIENTS: usize = 64;
/// How many seconds a client may take for a request, or to read the next part of an
/// answer.
const MOST_SECONDS: u64 = 30;
/// How long a client may take to close, too, once all is said.
const LAST_SECONDS: u64 = 2;
/// Clients that get events get at least a comment after so many seconds.
const COMMENT_SECONDS: u64 = 15;
/// The events of so many blocks go out in a second.
const BLOCKS_IN_SECOND: usize = 8;

struct Client {
    stream: TcpStream,
    connection: Connection,
    /// When something was last written, or the client came. What the client sends
    /// doesn't count, or it could stay for ever with a byte now and then.
    written: u64,
    /// Whether the client was told that nothing more comes.
    is_shut: bool,
    is_gone: bool,
}

pub struct Server {
    listener: TcpListener,
    clients: Vec<Client>,
    buffer: Vec<u8>,
}

impl Server {
    pub fn listen(address: &str) -> Result<Server, String> {
        let listener = TcpListener::bind(address).map_err(|e| format!("{address}: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("{address}: {e}"))?;
        Ok(Server {
            listener,
            clients: Vec::new(),
            buffer: vec![0; 1 << 16],
        })
    }

    pub fn publish(&mut self, event: &Event) {
        for client in &mut self.clients {
            client.connection.publish(event);
        }
    }

    /// Does what can be done without waiting, and says whether that was anything.
    pub fn round<N: Node + Validating + Exploring>(&mut self, node: &mut N, now: u64) -> bool {
        let mut is_busy = false;
        if self.clients.len() < MOST_CLIENTS {
            if let Ok((stream, _)) = self.listener.accept() {
                if stream.set_nonblocking(true).is_ok() {
                    let _ = stream.set_nodelay(true);
                    self.clients.push(Client {
                        stream,
                        connection: Connection::new(),
                        written: now,
                        is_shut: false,
                        is_gone: false,
                    });
                }
                is_busy = true;
            }
        }
        for client in &mut self.clients {
            is_busy |= client.round(node, now, &mut self.buffer);
        }
        self.clients.retain(|client| !client.is_gone);
        is_busy
    }
}

impl Client {
    fn round<N: Node + Validating + Exploring>(
        &mut self,
        node: &mut N,
        now: u64,
        buffer: &mut [u8],
    ) -> bool {
        let mut is_busy = false;
        if self.is_shut || self.connection.wants_input() {
            match self.stream.read(buffer) {
                Ok(0) => {
                    self.is_gone = true;
                    return true;
                }
                Ok(count) => {
                    // After the last answer, this drops what still comes.
                    self.connection.receive(buffer.get(..count).unwrap_or(&[]));
                    is_busy = true;
                }
                Err(error) => self.is_gone |= !is_only_early(error.kind()),
            }
        }
        self.connection.serve(node);
        let waiting = self.connection.to_send();
        if !waiting.is_empty() {
            match self.stream.write(waiting) {
                Ok(count) => {
                    self.connection.sent(count);
                    self.written = now;
                    is_busy = true;
                }
                Err(error) => self.is_gone |= !is_only_early(error.kind()),
            }
        }
        if self.connection.is_over() && !self.is_shut {
            // Closing at once could throw away what the client hasn't read yet.
            self.is_shut = true;
            self.written = now;
            self.is_gone |= self.stream.shutdown(Shutdown::Write).is_err();
            return true;
        }
        let silence = now.saturating_sub(self.written);
        if self.is_shut {
            self.is_gone |= silence > LAST_SECONDS;
        } else if self.connection.has_events() && self.connection.to_send().is_empty() {
            if silence >= COMMENT_SECONDS {
                self.connection.keep_alive();
            }
        } else {
            self.is_gone |= silence > MOST_SECONDS;
        }
        is_busy
    }
}

/// Whether an error only says to come back later.
fn is_only_early(kind: ErrorKind) -> bool {
    kind == ErrorKind::WouldBlock || kind == ErrorKind::Interrupted
}

pub fn main() -> ExitCode {
    let mut arguments = Vec::new();
    for argument in env::args_os() {
        arguments.push(argument.to_str().unwrap_or("").to_string());
    }
    let address = match arguments.get(2) {
        Some(address) => address.as_str(),
        None => "127.0.0.1:5052",
    };
    let result = match arguments.get(1) {
        Some(folder) => run(folder, address),
        None => Err("usage: folder FOLDER [ADDRESS]".to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Unlike `eprintln!`, this doesn't panic if nobody reads it.
            let _ = stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::FAILURE
        }
    }
}

fn run(folder: &str, address: &str) -> Result<(), String> {
    let mut chain = Chain::read(folder)?;
    let mut server = Server::listen(address)?;
    let (blocks, states) = chain.counts();
    let start = format!("{blocks} blocks and {states} states at http://{address}\n");
    let _ = stdout().write_all(start.as_bytes());
    let mut count = 0usize;
    let mut last = 0;
    loop {
        let now = crate::clock::seconds();
        if !server.round(&mut chain, now) {
            crate::clock::pause();
        }
        // Tells of the blocks in their order, as if they came now.
        if now != last {
            last = now;
            for _ in 0..BLOCKS_IN_SECOND {
                for event in chain.events(count) {
                    server.publish(&event);
                }
                count = count.wrapping_add(1);
            }
        }
    }
}
