// The node whose chain `follow` follows, through its Beacon API.

use crate::connection::{Connection, LONG_MS};
use crate::files::{parse_block, parse_state};
use crate::secure::check;
use follow::{Block, Genesis, Place, read_genesis, read_head};
use http::{Address, get};
use json::to_hex;
use types::{BeaconState, Root, Spec, Ssz};

/// Where most nodes serve the Beacon API, if the address doesn't say.
const PORT: u16 = 5052;

/// The longest answer that is read. A state of mainnet has about a third of this.
const MOST_BODY: usize = 1 << 30;

const JSON: &str = "application/json";
const SSZ: &str = "application/octet-stream";

pub struct Source {
    connection: Connection,
}

impl Source {
    /// For a node at `url`, with the roots of TLS in the file `roots` instead of the
    /// system's.
    pub fn new(url: &str, roots: Option<&str>) -> Result<Source, String> {
        let address = Address::parse(url, PORT)
            .ok_or_else(|| format!("{url} isn't http://HOST:PORT or https://HOST"))?
            .with_roots(roots);
        check(&address).map_err(|error| format!("{url}: {error}"))?;
        Ok(Source {
            connection: Connection::new(address, MOST_BODY),
        })
    }

    /// What is at a path, or nothing if the node doesn't have it.
    fn get(&mut self, path: &str, format: &str) -> Result<Option<Vec<u8>>, String> {
        let request = get(&self.connection.address, path, format);
        let (status, answer) = self.connection.ask(&request, LONG_MS)?;
        match status {
            200 => Ok(Some(answer)),
            404 => Ok(None),
            _ => Err(format!(
                "{path}: the node answered {status}: {}",
                beginning(&answer)
            )),
        }
    }

    pub fn genesis(&mut self) -> Result<Genesis, String> {
        let answer = self.get("/eth/v1/beacon/genesis", JSON)?;
        match read_genesis(&answer.unwrap_or_default()) {
            Some(genesis) => Ok(genesis),
            None => Err("the node doesn't know its genesis yet".to_string()),
        }
    }

    pub fn head(&mut self) -> Result<Place, String> {
        let answer = self.get("/eth/v1/beacon/headers/head", JSON)?;
        match read_head(&answer.unwrap_or_default()) {
            Some(head) => Ok(head),
            None => Err("the node doesn't say what its head is".to_string()),
        }
    }

    /// A state by its name, such as `finalized`, also as it came. Its lists' trees are made on
    /// `threads` threads, as `parse_state` says.
    pub fn state(
        &mut self,
        spec: &Spec,
        name: &str,
        threads: usize,
    ) -> Result<(Spec, BeaconState, Vec<u8>), String> {
        let path = format!("/eth/v2/debug/beacon/states/{name}");
        let Some(bytes) = self.get(&path, SSZ)? else {
            return Err(format!("the node doesn't have the state {name}"));
        };
        let (s, state) = parse_state(spec, &bytes, "the node's state", threads)?;
        Ok((s, state, bytes))
    }

    /// The block of a slot, if there is one in the chain of the node's head.
    pub fn block_at(&mut self, spec: &Spec, slot: u64) -> Result<Option<Block>, String> {
        self.block(spec, &format!("{slot}"))
    }

    pub fn block_of(&mut self, spec: &Spec, root: &Root) -> Result<Option<Block>, String> {
        self.block(spec, &to_hex(root))
    }

    /// The envelope with the payload of a block, in SSZ, if the node has it.
    pub fn envelope_of(&mut self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        let name = to_hex(root);
        let path = format!("/eth/v1/beacon/execution_payload_envelopes/{name}");
        self.get(&path, SSZ)
    }

    fn block(&mut self, spec: &Spec, name: &str) -> Result<Option<Block>, String> {
        let path = format!("/eth/v2/beacon/blocks/{name}");
        let Some(ssz) = self.get(&path, SSZ)? else {
            return Ok(None);
        };
        let (s, signed) = parse_block(spec, &ssz, "the node's block")?;
        let place = Place {
            slot: signed.message.slot,
            root: signed.message.root(&s),
        };
        Ok(Some(Block { place, signed, ssz }))
    }
}

/// The beginning of an answer, for the log. It can be anything.
fn beginning(answer: &[u8]) -> String {
    let mut text = String::new();
    for byte in answer.get(..answer.len().min(200)).unwrap_or(answer) {
        if byte.is_ascii_graphic() || *byte == b' ' {
            text.push(char::from(*byte));
        }
    }
    text
}
