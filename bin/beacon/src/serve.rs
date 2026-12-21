// Answers other nodes' requests for blocks and columns from the database.

use crate::files::parse_block;
use crate::node::Node;
use reqresp::{Answer, Code, Request, write_answer, write_error};
use store::Place;
use types::network::DataColumnSidecar;
use types::shape::Columns;
use types::{Fork, Root, Seq, Ssz};

/// `MAX_REQUEST_BLOCKS_DENEB` of the consensus specs.
const MOST_BLOCKS: u64 = 128;

/// An answer ends after so many bytes. The other node asks for the rest again.
const MOST_BYTES: usize = 16 * 1024 * 1024;

pub struct Library<'n, 'a> {
    pub node: &'n Node<'a>,
    /// The columns that are kept.
    pub columns: &'n [u64],
    pub earliest: u64,
}

/// The chunks of an answer.
#[derive(Default)]
struct Chunks {
    all: Vec<Vec<u8>>,
    length: usize,
}

impl Chunks {
    fn is_full(&self) -> bool {
        self.length >= MOST_BYTES
    }

    fn push(&mut self, chunk: Vec<u8>) {
        self.length = self.length.saturating_add(chunk.len());
        self.all.push(chunk);
    }
}

impl Library<'_, '_> {
    /// All chunks of the answer to a request. It fails if the disk does.
    pub fn answer(&self, request: &Request) -> Result<Vec<Vec<u8>>, String> {
        let mut chunks = Chunks::default();
        match request {
            Request::BlocksByRange(range) => {
                if range.start_slot < self.first_slot() {
                    return Ok(vec![unavailable()]);
                }
                for place in self.places(range.start_slot, range.count) {
                    self.put_block(&place.root, &mut chunks)?;
                }
            }
            Request::BlocksByRoot(roots) => {
                for root in roots.iter().take(MOST_BLOCKS as usize) {
                    self.put_block(root, &mut chunks)?;
                }
            }
            Request::ColumnsByRange(range) => {
                if range.start_slot < self.first_slot() {
                    return Ok(vec![unavailable()]);
                }
                for place in self.places(range.start_slot, range.count) {
                    self.put_columns(&place.root, &range.columns, &mut chunks)?;
                }
            }
            Request::ColumnsByRoot(ids) => {
                for id in ids.iter().take(MOST_BLOCKS as usize) {
                    self.put_columns(&id.block_root, &id.columns, &mut chunks)?;
                }
            }
            _ => return Ok(vec![unavailable()]),
        }
        Ok(chunks.all)
    }

    /// The slot from which on ranges can be had. The genesis has no block to send.
    fn first_slot(&self) -> u64 {
        self.earliest
    }

    /// The blocks of the head's chain in a range of slots.
    fn places(&self, first: u64, count: u64) -> Vec<Place> {
        let count = count.min(MOST_BLOCKS);
        let mut places = Vec::new();
        if count == 0 {
            return places;
        }
        let last = first.saturating_add(count - 1);
        let store = &self.node.store;
        for place in self.node.database.index().blocks_between(first, last) {
            // Those that the fork choice has forgotten are final.
            if store.find(&place.root).is_none() || self.node.is_in_chain(&place.root) {
                places.push(place);
            }
        }
        places
    }

    fn put_block(&self, root: &Root, chunks: &mut Chunks) -> Result<(), String> {
        if chunks.is_full() {
            return Ok(());
        }
        if let Some(ssz) = self.node.database.block(root)?
            && let Ok((_, signed)) = parse_block(self.node.settings.spec, &ssz, "")
        {
            chunks.push(self.write(&Answer::Block(signed)));
        }
        Ok(())
    }

    fn put_columns(
        &self,
        root: &Root,
        wanted: &Seq<u64, Columns>,
        chunks: &mut Chunks,
    ) -> Result<(), String> {
        for column in self.columns {
            if chunks.is_full() || !wanted.iter().any(|other| other == column) {
                continue;
            }
            // Only blocks from Fulu on have columns, and all have the same shape until Gloas.
            let s = self.node.settings.spec.at(Fork::Fulu);
            if let Some(ssz) = self.node.database.column(root, *column)?
                && let Ok(sidecar) = DataColumnSidecar::read(&s, &ssz)
            {
                chunks.push(self.write(&Answer::Column(sidecar)));
            }
        }
        Ok(())
    }

    fn write(&self, answer: &Answer) -> Vec<u8> {
        let root = self.node.genesis.validators_root;
        write_answer(self.node.settings.spec, root, answer)
    }
}

fn unavailable() -> Vec<u8> {
    write_error(Code::ResourceUnavailable, b"not kept here")
}
