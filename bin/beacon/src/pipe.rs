// TCP sockets that threads of their own read and write, so that the thread that owns one
// sleeps until something comes over it, as it does for its queues, instead of looking at it
// from time to time. A large answer is handed over as a plan, and the writing thread makes one
// part after the other, and seals it if the connection has TLS. A `Pipe` stands for a connection
// and a `Door` for a listener, and both ring their owner's bell when something comes. Rust's
// library can't wait for several sockets at once, so the threads block in `read`, `write` and
// `accept`, and look whether their owner is still there at least every `LOOK` milliseconds. To the
// owner, a pipe reads and writes like a socket that never blocks.

use crate::clock::pause;
use crate::locks::Mutex;
use crate::queue::{Bell, Queue};
use crate::threads::detach;
use crate::turns::Turns;
use beacon_api::Parts;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;
use tls::Session;

/// How long a thread of a socket blocks at most before it looks whether its owner is still
/// there, in milliseconds. An owner that goes wakes its threads sooner.
const LOOK: u64 = 250;

/// How many bytes the reading thread takes from the socket at once.
const CHUNK: usize = 1 << 16;

/// How many chunks wait for the owner at most. Then the reading thread waits for room, and
/// TCP has the other side wait, as when the owner reads late from a socket.
const MOST_CHUNKS: usize = 64;

/// How long a door waits after a failed `accept` that may pass, such as with too many open
/// files, in milliseconds.
const AFTER_ERROR: u64 = 50;

/// What comes from the reading thread.
enum Piece {
    Bytes(Vec<u8>),
    /// The other side closed, without an error or with one. Nothing comes after.
    End(Option<String>),
}

/// What goes to the writing thread.
enum Going {
    Bytes(Vec<u8>),
    /// An answer in parts, each of which needs a turn to be made. With TLS, each is sealed in the same
    /// turn, with the session.
    Parts(Parts, Turns, Option<Box<Session>>),
    /// Shut the socket for writing, after what came before.
    Shut,
}

/// What the writing thread tells the owner.
struct Sending {
    /// How many bytes the owner handed over that aren't written yet.
    waiting: usize,
    /// How many bytes of an answer in parts aren't written yet. `None` once it is gone.
    left: Option<usize>,
    /// The session that came with an answer in parts, once all is sealed and written.
    session: Option<Box<Session>>,
    /// Whether the owner found no room, and waits to be rung once there is.
    is_full: bool,
    trouble: Option<String>,
}

pub struct Pipe {
    socket: TcpStream,
    came: Queue<Piece>,
    going: Queue<Going>,
    sending: Arc<Mutex<Sending>>,
    /// A chunk that the owner hasn't read all of yet, and how much of it was read.
    rest: Vec<u8>,
    read: usize,
    /// How the reading ended, once the owner has read up to there.
    end: Option<Option<String>>,
    /// How many bytes may wait for the writing thread.
    most: usize,
}

/// Whether a socket's error only says that nothing came or went in time.
fn is_early(kind: ErrorKind) -> bool {
    kind == ErrorKind::WouldBlock || kind == ErrorKind::TimedOut || kind == ErrorKind::Interrupted
}

impl Pipe {
    /// Takes over a connection. What comes over it rings `bell`, and at most `most` bytes wait
    /// to be written.
    pub fn open(socket: TcpStream, bell: &Bell, most: usize) -> Option<Pipe> {
        let look = Some(Duration::from_millis(LOOK));
        socket.set_nonblocking(false).ok()?;
        socket.set_read_timeout(look).ok()?;
        socket.set_write_timeout(look).ok()?;
        let reading = socket.try_clone().ok()?;
        let writing = socket.try_clone().ok()?;
        let came = Queue::new();
        came.ring(bell);
        let going = Queue::new();
        let sending = Arc::new(Mutex::new(Sending {
            waiting: 0,
            left: None,
            session: None,
            is_full: false,
            trouble: None,
        }));
        let reader = Reader {
            socket: reading,
            came: came.other_end(),
        };
        let writer = Writer {
            socket: writing,
            going: going.other_end(),
            sending: Arc::clone(&sending),
            bell: bell.clone(),
            most,
        };
        detach(move || reader.run());
        detach(move || writer.run());
        Some(Pipe {
            socket,
            came,
            going,
            sending,
            rest: Vec::new(),
            read: 0,
            end: None,
            most,
        })
    }

    /// Reads what has come, as a socket that doesn't block: as much as fits of all that is
    /// there, `WouldBlock` while nothing is, and 0 at the end.
    pub fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut count = 0usize;
        while count < buffer.len() {
            if self.read >= self.rest.len() {
                if self.end.is_some() {
                    break;
                }
                match self.came.take_one() {
                    Some(Piece::Bytes(bytes)) => {
                        self.rest = bytes;
                        self.read = 0;
                        continue;
                    }
                    Some(Piece::End(error)) => {
                        self.end = Some(error);
                        break;
                    }
                    None => break,
                }
            }
            let left = self.rest.get(self.read..).unwrap_or(&[]);
            let room = buffer.get_mut(count..).unwrap_or(&mut []);
            let length = left.len().min(room.len());
            if let (Some(to), Some(from)) = (room.get_mut(..length), left.get(..length)) {
                to.copy_from_slice(from);
            }
            self.read = self.read.saturating_add(length);
            count = count.saturating_add(length);
            if length == 0 {
                break;
            }
        }
        if self.read >= self.rest.len() {
            self.rest = Vec::new();
            self.read = 0;
        }
        if count > 0 {
            return Ok(count);
        }
        match &self.end {
            None => Err(io::Error::from(ErrorKind::WouldBlock)),
            Some(None) => Ok(0),
            Some(Some(reason)) => Err(io::Error::other(reason.clone())),
        }
    }

    /// Whether something that has come isn't read yet.
    pub fn has_more(&self) -> bool {
        self.read < self.rest.len() || !self.came.is_empty()
    }

    /// Hands bytes to the writing thread, as many as there is room for, as a socket that
    /// doesn't block: `WouldBlock` while there is none.
    pub fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = {
            let mut sending = self.sending.lock();
            if let Some(reason) = &sending.trouble {
                return Err(io::Error::other(reason.clone()));
            }
            let count = self.most.saturating_sub(sending.waiting).min(bytes.len());
            sending.waiting = sending.waiting.saturating_add(count);
            sending.is_full = count < bytes.len();
            count
        };
        if count == 0 && !bytes.is_empty() {
            return Err(io::Error::from(ErrorKind::WouldBlock));
        }
        if count > 0 {
            self.going
                .put(Going::Bytes(bytes.get(..count).unwrap_or(&[]).to_vec()));
        }
        Ok(count)
    }

    /// Hands over an answer in parts, which the writing thread makes and sends one by one, after
    /// `first`. It rings the bell once all is sent. Only one can be on its way. With TLS, `first` is
    /// sealed already, and `session` seals the parts. Until `take_session` gives it back, nobody
    /// else can write to the client.
    pub fn write_parts(
        &mut self,
        first: Vec<u8>,
        parts: Parts,
        turns: &Turns,
        session: Option<Box<Session>>,
    ) -> io::Result<()> {
        {
            let mut sending = self.sending.lock();
            if let Some(reason) = &sending.trouble {
                return Err(io::Error::other(reason.clone()));
            }
            sending.waiting = sending.waiting.saturating_add(first.len());
            sending.left = Some(parts.length());
        }
        self.going.put(Going::Bytes(first));
        self.going.put(Going::Parts(parts, turns.clone(), session));
        Ok(())
    }

    /// How many bytes of an answer in parts aren't written yet, or `None` if there is none.
    pub fn left(&self) -> io::Result<Option<usize>> {
        let sending = self.sending.lock();
        match &sending.trouble {
            Some(reason) => Err(io::Error::other(reason.clone())),
            None => Ok(sending.left),
        }
    }

    /// The session that `write_parts` got, once all parts are written.
    pub fn take_session(&mut self) -> Option<Box<Session>> {
        self.sending.lock().session.take()
    }

    /// How many bytes that were handed over aren't written yet.
    pub fn waiting(&self) -> usize {
        self.sending.lock().waiting
    }

    /// Shuts the socket for writing once all that was handed over is written.
    pub fn shut(&mut self) -> io::Result<()> {
        if let Some(reason) = &self.sending.lock().trouble {
            return Err(io::Error::other(reason.clone()));
        }
        self.going.put(Going::Shut);
        Ok(())
    }
}

/// The owner is gone: the reading thread stops at once, and the writing thread once it has
/// written what waits, or once the other side takes nothing for `LOOK` milliseconds.
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Read);
    }
}

struct Reader {
    socket: TcpStream,
    came: Queue<Piece>,
}

impl Reader {
    fn run(mut self) {
        let mut buffer = vec![0; CHUNK];
        while !self.came.is_alone() {
            if self.came.len() >= MOST_CHUNKS {
                self.came.wait_for_room(MOST_CHUNKS, LOOK);
                continue;
            }
            match self.socket.read(&mut buffer) {
                Ok(0) => {
                    self.came.put(Piece::End(None));
                    return;
                }
                Ok(count) => {
                    let bytes = buffer.get(..count).unwrap_or(&[]).to_vec();
                    self.came.put(Piece::Bytes(bytes));
                }
                Err(error) if is_early(error.kind()) => {}
                Err(error) => {
                    self.came.put(Piece::End(Some(error.to_string())));
                    return;
                }
            }
        }
    }
}

/// What a part is on the socket with TLS.
fn seal(session: &mut Session, part: &[u8]) -> Result<Vec<u8>, String> {
    match session.write(part) {
        Ok(()) => Ok(session.take_output()),
        Err(_) => Err("a part can't be sealed".to_string()),
    }
}

struct Writer {
    socket: TcpStream,
    going: Queue<Going>,
    sending: Arc<Mutex<Sending>>,
    /// The owner's bell, for when there is room again.
    bell: Bell,
    most: usize,
}

impl Writer {
    fn run(mut self) {
        loop {
            let Some(piece) = self.going.take_one() else {
                if self.going.is_alone() {
                    return;
                }
                self.going.wait(LOOK);
                continue;
            };
            let result = match piece {
                Going::Shut => self
                    .socket
                    .shutdown(Shutdown::Write)
                    .map_err(|e| e.to_string()),
                Going::Bytes(bytes) => self.write_all(&bytes),
                Going::Parts(parts, turns, session) => self.write_parts(parts, &turns, session),
            };
            if let Err(reason) = result {
                self.sending.lock().trouble = Some(reason);
                // The reading thread ends too, if it hasn't yet.
                let _ = self.socket.shutdown(Shutdown::Both);
                self.bell.ring();
                return;
            }
        }
    }

    /// Makes, seals and writes an answer part by part. All parts use the same memory. Once the owner
    /// is gone, it goes no further.
    fn write_parts(
        &mut self,
        parts: Parts,
        turns: &Turns,
        mut session: Option<Box<Session>>,
    ) -> Result<(), String> {
        let mut part = Vec::with_capacity(parts.longest());
        let mut number = 0usize;
        loop {
            if self.going.is_alone() {
                return Err("nobody waits for the answer".to_string());
            }
            let Some(turn) = turns.wait(LOOK) else {
                continue;
            };
            part.clear();
            let made = parts.put(number, &mut part);
            let sealed = match &mut session {
                Some(session) if made == Some(true) => Some(seal(session, &part)?),
                _ => None,
            };
            drop(turn);
            match made {
                Some(true) => {}
                Some(false) => return Err("a part has another length than planned".to_string()),
                None => break,
            }
            self.write_out(sealed.as_deref().unwrap_or(&part))?;
            let mut sending = self.sending.lock();
            sending.left = sending.left.map(|left| left.saturating_sub(part.len()));
            number = number.saturating_add(1);
        }
        // What it was made from goes here, and not on the owner's thread.
        drop(parts);
        {
            let mut sending = self.sending.lock();
            sending.session = session;
            sending.left = None;
        }
        self.bell.ring();
        Ok(())
    }

    /// Writes all of `bytes`, unless the owner is gone and the other side takes nothing.
    fn write_out(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut written = 0usize;
        while let Some(rest) = bytes.get(written..)
            && !rest.is_empty()
        {
            match self.socket.write(rest) {
                Ok(0) => return Err("nothing can be sent".to_string()),
                Ok(count) => written = written.saturating_add(count),
                Err(error) if is_early(error.kind()) => {
                    if self.going.is_alone() {
                        return Err("it takes nothing".to_string());
                    }
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(())
    }

    /// Writes bytes that waited, and rings the bell if the owner waits for room.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.write_out(bytes)?;
        let has_room = {
            let mut sending = self.sending.lock();
            sending.waiting = sending.waiting.saturating_sub(bytes.len());
            // Half full, so that the owner hands over much at once.
            let has_room = sending.is_full && sending.waiting <= self.most / 2;
            if has_room {
                sending.is_full = false;
            }
            has_room
        };
        if has_room {
            self.bell.ring();
        }
        Ok(())
    }
}

/// A listener whose connections a thread of its own takes in.
pub struct Door {
    came: Queue<TcpStream>,
    /// Where the listener listens, for the wake-up when the door goes.
    address: Option<SocketAddr>,
}

/// Sets how long `accept` blocks at most, through a socket of TCP, whose option it is. Linux
/// keeps to it, and other systems may not.
fn with_timeout(listener: TcpListener, ms: u64) -> TcpListener {
    let socket = TcpStream::from(OwnedFd::from(listener));
    let _ = socket.set_read_timeout(Some(Duration::from_millis(ms)));
    TcpListener::from(OwnedFd::from(socket))
}

/// The address at which this machine reaches a listener.
fn reachable(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, address.port())
}

impl Door {
    /// Takes over a listener. A connection that comes rings `bell`, and at most `most` wait to
    /// be taken.
    pub fn open(listener: TcpListener, bell: &Bell, most: usize) -> io::Result<Door> {
        listener.set_nonblocking(false)?;
        let address = listener.local_addr().ok();
        let came = Queue::new();
        came.ring(bell);
        let keeper = Keeper {
            listener: with_timeout(listener, LOOK),
            came: came.other_end(),
        };
        detach(move || keeper.run(most));
        Ok(Door { came, address })
    }

    /// The oldest connection that came and isn't taken yet.
    pub fn take(&self) -> Option<TcpStream> {
        self.came.take_one()
    }

    /// Whether a connection that came isn't taken yet.
    pub fn has_more(&self) -> bool {
        !self.came.is_empty()
    }
}

/// Wakes the thread from `accept` with a connection of its own, as other systems than Linux
/// may not let `accept` end in time.
impl Drop for Door {
    fn drop(&mut self) {
        drop(std::mem::replace(&mut self.came, Queue::new()));
        if let Some(address) = self.address {
            let _ = TcpStream::connect_timeout(&reachable(address), Duration::from_millis(LOOK));
        }
    }
}

struct Keeper {
    listener: TcpListener,
    came: Queue<TcpStream>,
}

impl Keeper {
    fn run(self, most: usize) {
        while !self.came.is_alone() {
            if self.came.len() >= most {
                self.came.wait_for_room(most, LOOK);
                continue;
            }
            match self.listener.accept() {
                Ok((socket, _)) => self.came.put(socket),
                Err(error) if is_early(error.kind()) => {}
                Err(_) => pause(AFTER_ERROR),
            }
        }
    }
}
