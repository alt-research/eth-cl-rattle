// Asking a server over HTTP.

use http::{Address, Response};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct Connection {
    pub address: Address,
}

impl Connection {
    pub fn new(url: &str) -> Result<Connection, String> {
        match Address::parse(url, 80) {
            // This tool speaks only HTTP, and a TLS server would get plain text.
            Some(address) if address.tls.is_some() => {
                Err(format!("{url}: only http:// works here"))
            }
            Some(address) => Ok(Connection { address }),
            None => Err(format!("{url} isn't an address")),
        }
    }

    /// Sends a request on a new connection, and gives the status and body of the answer.
    pub fn ask(&self, request: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let host = self.address.host.as_str();
        let failed = |error: std::io::Error| format!("{host}: {error}");
        let mut stream = TcpStream::connect(host).map_err(failed)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_nodelay(true);
        stream.write_all(request).map_err(failed)?;
        let mut response = Response::new(1 << 30);
        let mut buffer = vec![0; 1 << 16];
        loop {
            let count = stream.read(&mut buffer).map_err(failed)?;
            let is_done = if count == 0 {
                if !response.close() {
                    return Err(format!("{host} closed the connection"));
                }
                true
            } else {
                let taken = response.take(&buffer[..count]);
                taken.map_err(|reason| format!("{host}: {reason}"))?
            };
            if is_done {
                return Ok((response.status, std::mem::take(&mut response.body)));
            }
        }
    }

    /// What is at a path, if there is something.
    pub fn get(&self, path: &str, format: &str) -> Result<Option<Vec<u8>>, String> {
        let (status, body) = self.ask(&http::get(&self.address, path, format))?;
        match status {
            200 => Ok(Some(body)),
            404 => Ok(None),
            _ => {
                let text = String::from_utf8_lossy(&body).to_string();
                Err(format!("{path} gives {status}: {text}"))
            }
        }
    }
}
