// Asking the nodes, the best one first.

use crate::board::Board;
use crate::clock::{now, pause};
use crate::connection::Connection;
use http::{Address, Response, get, post_to};
use validator_core::answers::read_error;

pub const JSON: &str = "application/json";
pub const SSZ: &str = "application/octet-stream";

/// The longest answer that is read: a block with all its blobs, or the duties of very many
/// validators.
const MOST_BODY: usize = 64 << 20;

/// How long to wait before all nodes are asked once more.
const PAUSE_MS: u64 = 200;

/// Why a node didn't give what it was asked for.
struct Failure {
    reason: String,
    /// It makes no sense to ask this node again for the same.
    is_final: bool,
}

/// One thread's connections with all nodes.
pub struct Nodes<'a> {
    board: &'a Board,
    connections: Vec<Connection>,
}

impl<'a> Nodes<'a> {
    pub fn new(board: &'a Board) -> Nodes<'a> {
        let mut connections = Vec::with_capacity(board.nodes.len());
        for address in &board.nodes {
            connections.push(Connection::new(address.clone()));
        }
        Nodes { board, connections }
    }

    /// Asks one node once.
    fn ask<T>(
        &mut self,
        place: usize,
        make: &impl Fn(&Address) -> Vec<u8>,
        read: &impl Fn(&Response) -> Result<T, String>,
        end: u64,
    ) -> Result<T, Failure> {
        let Some(connection) = self.connections.get_mut(place) else {
            return Err(Failure {
                reason: "there is no such node".to_string(),
                is_final: true,
            });
        };
        let host = connection.address.host.clone();
        let request = make(&connection.address);
        let response = match connection.ask(&request, MOST_BODY, end) {
            Ok(response) => response,
            Err(reason) => {
                self.board.is_gone(place);
                return Err(Failure {
                    reason: format!("{host}: {reason}"),
                    is_final: false,
                });
            }
        };
        let status = response.status;
        if status < 200 || status > 299 {
            let said = read_error(&response.body);
            return Err(Failure {
                reason: format!("{host} answered {status}: {said}"),
                is_final: status >= 400 && status < 500,
            });
        }
        read(&response).map_err(|reason| Failure {
            reason: format!("{host}: {reason}"),
            is_final: true,
        })
    }

    /// Asks one node after the other until one gives something good, and then all of them
    /// again until `end`. Each but the last gets a quarter of a slot.
    fn ask_any<T>(
        &mut self,
        make: impl Fn(&Address) -> Vec<u8>,
        read: impl Fn(&Response) -> Result<T, String>,
        end: u64,
    ) -> Result<T, String> {
        loop {
            let order = self.board.order();
            // Just after the start, no node was looked at yet, which soon changes.
            let mut has_hope = order.is_empty();
            let mut left = order.len();
            let mut last = "there is no node".to_string();
            for place in order {
                left = left.saturating_sub(1);
                let short = now().saturating_add(self.board.clock.slot_length / 4);
                let limit = if left == 0 { end } else { end.min(short) };
                match self.ask(place, &make, &read, limit) {
                    Ok(value) => return Ok(value),
                    Err(failure) => {
                        has_hope = has_hope || !failure.is_final;
                        last = failure.reason;
                    }
                }
            }
            if !has_hope || now().saturating_add(PAUSE_MS) >= end || self.board.is_over() {
                return Err(last);
            }
            pause(PAUSE_MS);
        }
    }

    /// Gets what is at a path, and reads it.
    pub fn get<T>(
        &mut self,
        path: &str,
        format: &str,
        read: impl Fn(&Response) -> Result<T, String>,
        end: u64,
    ) -> Result<T, String> {
        self.ask_any(|address| get(address, path, format), read, end)
    }

    /// Gets something in JSON. `what` names it for the error.
    pub fn get_json<T>(
        &mut self,
        path: &str,
        read: impl Fn(&[u8]) -> Option<T>,
        what: &str,
        end: u64,
    ) -> Result<T, String> {
        let read = |response: &Response| {
            read(&response.body).ok_or_else(|| format!("{what} can't be read"))
        };
        self.get(path, JSON, read, end)
    }

    /// Asks with a body in JSON.
    pub fn post_json<T>(
        &mut self,
        path: &str,
        body: &[u8],
        read: impl Fn(&[u8]) -> Option<T>,
        what: &str,
        end: u64,
    ) -> Result<T, String> {
        let fields = [("Content-Type", JSON), ("Accept", JSON)];
        let read = |response: &Response| {
            read(&response.body).ok_or_else(|| format!("{what} can't be read"))
        };
        self.post(path, &fields, body, read, end)
    }

    /// Asks with a body and fields in the head of the request.
    pub fn post<T>(
        &mut self,
        path: &str,
        fields: &[(&str, &str)],
        body: &[u8],
        read: impl Fn(&Response) -> Result<T, String>,
        end: u64,
    ) -> Result<T, String> {
        self.ask_any(|address| post_to(address, path, fields, body), read, end)
    }

    /// Hands something over, and gives the status of the first node that takes it. The same
    /// may reach a node twice, which does no harm.
    pub fn publish(
        &mut self,
        path: &str,
        format: &str,
        fork: &str,
        body: &[u8],
        end: u64,
    ) -> Result<u16, String> {
        let fields = [
            ("Content-Type", format),
            ("Accept", JSON),
            ("Eth-Consensus-Version", fork),
        ];
        self.post(path, &fields, body, |response| Ok(response.status), end)
    }

    /// Tells all nodes that answer something that each has to know. Gives the last error.
    pub fn tell_all(&mut self, path: &str, body: &[u8], wait_ms: u64) -> Result<(), String> {
        let fields = [("Content-Type", JSON), ("Accept", JSON)];
        let mut result = Ok(());
        for place in self.board.present() {
            let told = self.ask(
                place,
                &|address: &Address| post_to(address, path, &fields, body),
                &|_: &Response| Ok(()),
                now().saturating_add(wait_ms),
            );
            if let Err(failure) = told {
                result = Err(failure.reason);
            }
        }
        result
    }

    /// Asks one certain node for something in JSON.
    pub fn get_from<T>(
        &mut self,
        place: usize,
        path: &str,
        read: impl Fn(&[u8]) -> Option<T>,
        wait_ms: u64,
    ) -> Result<T, String> {
        self.ask(
            place,
            &|address: &Address| get(address, path, JSON),
            &|response: &Response| {
                read(&response.body).ok_or_else(|| "its answer can't be read".to_string())
            },
            now().saturating_add(wait_ms),
        )
        .map_err(|failure| failure.reason)
    }
}
