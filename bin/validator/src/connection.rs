// A connection to a node, on which each request has an end. An `https://` address has
// TLS (secure.rs).

use crate::clock::now;
use crate::secure::{Stream, Trust, trust};
use http::{Address, Response};
use std::io::{Error, ErrorKind};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub struct Connection {
    pub address: Address,
    /// It stays open between requests.
    stream: Option<Stream>,
    /// For TLS: the roots and certificate, read from their files at the first connection.
    trust: Option<Trust>,
}

const TOO_LONG: &str = "it took too long";

/// The time until a moment. Linux takes zero for no limit.
fn until(end: u64) -> Result<Duration, String> {
    match end.checked_sub(now()) {
        Some(left) if left > 0 => Ok(Duration::from_millis(left)),
        _ => Err(TOO_LONG.to_string()),
    }
}

/// Unix has other words for a time that is over.
fn reason(error: &Error) -> String {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => TOO_LONG.to_string(),
        _ => error.to_string(),
    }
}

/// Opens a connection to a server.
fn connect(address: &Address, end: u64) -> Result<TcpStream, String> {
    let host = address.host.as_str();
    let found = host.to_socket_addrs().map_err(|error| error.to_string())?;
    let places: Vec<SocketAddr> = found.collect();
    let mut last = "nobody knows this name".to_string();
    for place in &places {
        match TcpStream::connect_timeout(place, until(end)?) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last = reason(&error),
        }
    }
    Err(last)
}

impl Connection {
    /// Doesn't open it yet.
    pub fn new(address: Address) -> Connection {
        Connection {
            address,
            stream: None,
            trust: None,
        }
    }

    /// Opens the connection, with TLS if the address asks for it.
    pub fn open(&mut self, end: u64) -> Result<Stream, String> {
        let tcp = connect(&self.address, end)?;
        let Some(tls) = &self.address.tls else {
            return Ok(Stream::Plain(tcp));
        };
        if self.trust.is_none() {
            self.trust = Some(trust(tls)?);
        }
        match &self.trust {
            Some(trust) => Stream::secure(tcp, trust, until(end)?),
            None => Err("TLS: no roots".to_string()),
        }
    }

    /// Sends a request and gives the answer, or gives up at a time. A connection that the
    /// other side closed in the meantime is opened again, once.
    pub fn ask(&mut self, request: &[u8], most_body: usize, end: u64) -> Result<Response, String> {
        if let Some(stream) = self.stream.take()
            && let Ok(answer) = self.exchange(stream, request, most_body, end)
        {
            return Ok(answer);
        }
        let stream = self.open(end)?;
        self.exchange(stream, request, most_body, end)
    }

    fn exchange(
        &mut self,
        mut stream: Stream,
        request: &[u8],
        most_body: usize,
        end: u64,
    ) -> Result<Response, String> {
        let _ = stream.set_write_timeout(Some(until(end)?));
        stream.write_all(request).map_err(|error| reason(&error))?;
        let mut response = Response::new(most_body);
        let mut buffer = vec![0; 1 << 16];
        loop {
            let _ = stream.set_read_timeout(Some(until(end)?));
            let count = match stream.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(reason(&error)),
            };
            let is_done = if count == 0 {
                if !response.close() {
                    return Err("the connection was closed".to_string());
                }
                true
            } else {
                response
                    .take(buffer.get(..count).unwrap_or(&[]))
                    .map_err(|reason| format!("its answer is bad: {reason}"))?
            };
            if is_done {
                if response.is_reusable() {
                    self.stream = Some(stream);
                }
                return Ok(response);
            }
        }
    }
}
