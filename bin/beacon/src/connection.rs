// A connection to an HTTP server.

use http::{Address, Response};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// How many seconds the other side may be silent. Executing a full block takes far less,
/// and so does the next part of a long answer.
const WAIT_SECONDS: u64 = 30;

pub struct Connection {
    pub address: Address,
    /// It stays open between requests.
    stream: Option<TcpStream>,
    most_body: usize,
}

impl Connection {
    /// Doesn't open it yet. Longer answers than `most_body` are refused.
    pub fn new(address: Address, most_body: usize) -> Connection {
        Connection {
            address,
            stream: None,
            most_body,
        }
    }

    /// Sends a request and gives the status and the body of the answer. A connection that
    /// the other side closed in the meantime is opened again, once.
    pub fn ask(&mut self, request: &[u8]) -> Result<(u16, Vec<u8>), String> {
        if let Some(stream) = self.stream.take()
            && let Ok(answer) = self.exchange(stream, request)
        {
            return Ok(answer);
        }
        let host = self.address.host.as_str();
        let stream = TcpStream::connect(host).map_err(|error| format!("{host}: {error}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(WAIT_SECONDS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(WAIT_SECONDS)));
        let _ = stream.set_nodelay(true);
        self.exchange(stream, request)
            .map_err(|error| format!("{}: {error}", self.address.host))
    }

    /// Writes a request and reads its answer.
    fn exchange(
        &mut self,
        mut stream: TcpStream,
        request: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        stream
            .write_all(request)
            .map_err(|error| error.to_string())?;
        let mut response = Response::new(self.most_body);
        let mut buffer = vec![0; 1 << 16];
        loop {
            let count = stream
                .read(&mut buffer)
                .map_err(|error| error.to_string())?;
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
                return Ok((response.status, std::mem::take(&mut response.body)));
            }
        }
    }
}
