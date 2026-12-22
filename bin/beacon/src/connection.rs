// A connection to an HTTP server. An `https://` address has TLS (secure.rs).

use crate::secure::{Stream, Trust, trust};
use http::{Address, Response};
use std::io::{Error, ErrorKind};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// How long the other side may be silent by default, in milliseconds. Executing a full block
/// takes far less, and so does the next part of a long answer.
pub const LONG_MS: u64 = 30_000;

/// Opens a connection to a server.
fn connect(host: &str, wait: Duration) -> Result<TcpStream, String> {
    let found = host.to_socket_addrs().map_err(|error| error.to_string())?;
    let places: Vec<SocketAddr> = found.collect();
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
}

impl Connection {
    /// Doesn't open it yet. Longer answers than `most_body` are refused.
    pub fn new(address: Address, most_body: usize) -> Connection {
        Connection {
            address,
            stream: None,
            most_body,
            trust: None,
        }
    }

    /// Opens the connection, with TLS if the address asks for it.
    fn open(&mut self, wait: Duration) -> Result<Stream, String> {
        let tcp = connect(&self.address.host, wait)?;
        let _ = tcp.set_nodelay(true);
        let Some(tls) = &self.address.tls else {
            return Ok(Stream::Plain(tcp));
        };
        if self.trust.is_none() {
            self.trust = Some(trust(tls)?);
        }
        match &self.trust {
            Some(trust) => Stream::secure(tcp, trust, wait),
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
        let _ = stream.set_read_timeout(Some(wait));
        let _ = stream.set_write_timeout(Some(wait));
        stream.write_all(request).map_err(|error| failure(&error))?;
        let mut response = Response::new(self.most_body);
        let mut buffer = vec![0; 1 << 16];
        loop {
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
