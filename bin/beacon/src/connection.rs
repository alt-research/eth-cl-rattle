// A connection to an HTTP server. An `https://` address has TLS (secure.rs).

use crate::clock::milliseconds;
use crate::secure::{Stream, Trust, trust};
use builder::{is_public_v4, is_public_v6};
use http::{Address, Response};
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// How long the other side may be silent by default, in milliseconds. Executing a full block
/// takes far less, and so does the next part of a long answer.
pub const LONG_MS: u64 = 30_000;

/// Which addresses a connection may go to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    Any,
    /// Only those of the internet, for addresses that others name.
    Public,
}

/// Whether an address is of the internet.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip.octets()),
        IpAddr::V6(ip) => is_public_v6(ip.segments()),
    }
}

/// Opens a connection to a server. The name is looked up once, and only the addresses that
/// were found and may be reached are tried, so that the name can't point elsewhere later.
fn connect(host: &str, wait: Duration, reach: Reach) -> Result<TcpStream, String> {
    let found = host.to_socket_addrs().map_err(|error| error.to_string())?;
    let mut places: Vec<SocketAddr> = found.collect();
    let count = places.len();
    if reach == Reach::Public {
        places.retain(|place| is_public(&place.ip()));
        if places.is_empty() && count > 0 {
            return Err(
                "it is in a private network, which only --allow-private-builder-urls allows"
                    .to_string(),
            );
        }
    }
    let mut last = "nobody knows this name".to_string();
    for place in &places {
        match TcpStream::connect_timeout(place, wait) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error.to_string(),
        }
    }
    Err(last)
}

enum Failure {
    /// Nothing came for as long as the other side may be silent.
    Silent,
    Other(String),
}

/// Unix has other words for a time that is over.
fn failure(error: &Error) -> Failure {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => Failure::Silent,
        _ => Failure::Other(error.to_string()),
    }
}

pub struct Connection {
    pub address: Address,
    /// It stays open between requests.
    stream: Option<Stream>,
    most_body: usize,
    /// For TLS: the roots, read from their file at the first connection.
    trust: Option<Trust>,
    reach: Reach,
    /// In milliseconds since 1970: when the answer has to be there, if it has to be by then.
    deadline: Option<u64>,
}

impl Connection {
    /// Doesn't open it yet. Longer answers than `most_body` are refused.
    pub fn new(address: Address, most_body: usize) -> Connection {
        Connection {
            address,
            stream: None,
            most_body,
            trust: None,
            reach: Reach::Any,
            deadline: None,
        }
    }

    /// The same, for a server that may only be at some addresses.
    pub fn reaching(address: Address, most_body: usize, reach: Reach) -> Connection {
        Connection {
            reach,
            ..Connection::new(address, most_body)
        }
    }

    /// How long is left until the deadline, if there is one. Nothing is left once it has
    /// passed.
    fn left(&self, wait: Duration) -> Result<Duration, Failure> {
        let Some(deadline) = self.deadline else {
            return Ok(wait);
        };
        let left = deadline.saturating_sub(milliseconds());
        if left == 0 {
            return Err(Failure::Silent);
        }
        Ok(wait.min(Duration::from_millis(left)))
    }

    /// Sends a request and gives the answer, which has to be all there by `deadline`, in
    /// milliseconds since 1970, however the server sends it: in time, slowly or not at all.
    pub fn ask_by(&mut self, request: &[u8], deadline: u64) -> Result<(u16, Vec<u8>), String> {
        self.deadline = Some(deadline);
        let wait = deadline.saturating_sub(milliseconds());
        let answer = if wait == 0 {
            Err("it was too late to ask".to_string())
        } else {
            self.ask(request, wait)
        };
        self.deadline = None;
        answer
    }

    /// Opens the connection, with TLS if the address asks for it.
    fn open(&mut self, wait: Duration) -> Result<Stream, String> {
        let wait = self
            .left(wait)
            .map_err(|_| "it took too long".to_string())?;
        let tcp = connect(&self.address.host, wait, self.reach)?;
        let _ = tcp.set_nodelay(true);
        let Some(tls) = &self.address.tls else {
            return Ok(Stream::Plain(tcp));
        };
        if self.trust.is_none() {
            self.trust = Some(trust(tls)?);
        }
        let wait = self
            .left(wait)
            .map_err(|_| "it took too long".to_string())?;
        match &self.trust {
            Some(trust) => Stream::secure(tcp, trust, wait, self.deadline),
            None => Err("TLS: no roots".to_string()),
        }
    }

    /// Sends a request and gives the status and the body of the answer. A connection that
    /// the other side closed in the meantime is opened again, once. The other side may be
    /// silent for `wait_ms`, which is more than zero.
    pub fn ask(&mut self, request: &[u8], wait_ms: u64) -> Result<(u16, Vec<u8>), String> {
        let wait = Duration::from_millis(wait_ms.max(1));
        if let Some(stream) = self.stream.take() {
            match self.exchange(stream, request, wait) {
                Ok(answer) => return Ok(answer),
                // Asking once more would only take as long again.
                Err(Failure::Silent) => {
                    return Err(format!("{}: it took too long", self.address.host));
                }
                Err(Failure::Other(_)) => {}
            }
        }
        let stream = self
            .open(wait)
            .map_err(|error| format!("{}: {error}", self.address.host))?;
        self.exchange(stream, request, wait)
            .map_err(|failure| match failure {
                Failure::Silent => "it took too long".to_string(),
                Failure::Other(reason) => reason,
            })
            .map_err(|error| format!("{}: {error}", self.address.host))
    }

    /// Writes a request and reads its answer.
    fn exchange(
        &mut self,
        mut stream: Stream,
        request: &[u8],
        wait: Duration,
    ) -> Result<(u16, Vec<u8>), Failure> {
        stream.set_until(self.deadline);
        let _ = stream.set_read_timeout(Some(self.left(wait)?));
        let _ = stream.set_write_timeout(Some(self.left(wait)?));
        stream.write_all(request).map_err(|error| failure(&error))?;
        let mut response = Response::new(self.most_body);
        let mut buffer = vec![0; 1 << 16];
        loop {
            // A server that sends a byte now and then still has to be done by the deadline.
            if self.deadline.is_some() {
                let _ = stream.set_read_timeout(Some(self.left(wait)?));
            }
            let count = match stream.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(failure(&error)),
            };
            let is_done = if count == 0 {
                if !response.close() {
                    return Err(Failure::Other("the connection was closed".to_string()));
                }
                true
            } else {
                response
                    .take(buffer.get(..count).unwrap_or(&[]))
                    .map_err(|reason| Failure::Other(format!("its answer is bad: {reason}")))?
            };
            if is_done {
                if response.is_reusable() {
                    self.stream = Some(stream);
                }
                return Ok((response.status, std::mem::take(&mut response.body)));
            }
        }
    }
}
