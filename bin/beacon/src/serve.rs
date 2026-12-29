// Answers other nodes' requests for blocks, payloads, blobs and columns from the database,
// and those of light clients. Old blocks and payloads that are kept blinded are filled again by
// `blinding.rs` before the answer goes.

use crate::backfill::Backfiller;
use crate::files::{parse_block, parse_envelope};
use crate::node::Node;
use reqresp::{Answer, BlocksByHead, Code, Request, write_answer, write_error};
use store::{Place, blinded_block_parts, blinded_parts, block_place};
use types::network::{BlobSidecar, DataColumnSidecar};
use types::shape::Columns;
use types::{Fork, Root, Seq, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Ssz};

/// `MAX_REQUEST_BLOCKS_DENEB` and `MAX_REQUEST_PAYLOADS` of the consensus specs.
const MOST_BLOCKS: u64 = 128;

/// An answer ends after so many bytes at the latest. The other node asks for the rest again.
pub const MOST_BYTES: usize = 16 * 1024 * 1024;

pub struct Library<'n, 'a> {
    pub node: &'n Node<'a>,
    /// The columns that are kept.
    pub columns: &'n [u64],
    pub earliest: u64,
    /// With so many bytes an answer ends.
    pub most: usize,
}

/// A chunk of an answer, or a blinded envelope or block that has to be filled first.
pub enum Piece {
    Ready(Vec<u8>),
    /// The content of the blinded envelope's record, and its slot.
    Blinded {
        slot: u64,
        content: Vec<u8>,
    },
    /// The same for a blinded block, and whether the answer is for blocks that follow on each other.
    /// Then no other one may come after one that can't be had.
    BlindedBlock {
        slot: u64,
        content: Vec<u8>,
        is_in_range: bool,
    },
}

impl Piece {
    /// The slot of what has to be filled.
    pub fn slot(&self) -> u64 {
        match self {
            Piece::Ready(_) => 0,
            Piece::Blinded { slot, .. } => *slot,
            Piece::BlindedBlock { slot, .. } => *slot,
        }
    }

    pub fn is_in_range(&self) -> bool {
        match self {
            Piece::BlindedBlock { is_in_range, .. } => *is_in_range,
            _ => false,
        }
    }
}

/// The chunks of an answer.
struct Chunks {
    all: Vec<Piece>,
    length: usize,
    most: usize,
}

impl Chunks {
    fn is_full(&self) -> bool {
        self.length >= self.most
    }

    fn push(&mut self, chunk: Vec<u8>) {
        self.length = self.length.saturating_add(chunk.len());
        self.all.push(Piece::Ready(chunk));
    }

    /// The bytes of a whole one aren't known yet, so the thread that fills it ends the answer
    /// in time.
    fn push_blinded(&mut self, slot: u64, content: Vec<u8>) {
        self.length = self.length.saturating_add(content.len());
        self.all.push(Piece::Blinded { slot, content });
    }

    /// A block. A blinded one says how large the whole one is.
    fn push_block(&mut self, piece: Piece) {
        let size = match &piece {
            Piece::Ready(chunk) => chunk.len(),
            Piece::Blinded { content, .. } => content.len(),
            Piece::BlindedBlock { content, .. } => {
                blinded_block_parts(content).map_or(0, |parts| parts.size as usize)
            }
        };
        self.length = self.length.saturating_add(size);
        self.all.push(piece);
    }
}

/// A block for an answer, whole or blinded.
struct Found {
    slot: u64,
    parent: Root,
    piece: Piece,
}

/// An envelope as it is kept: whole, or blinded with the content of its record.
pub struct Kept {
    pub signed: SignedExecutionPayloadEnvelope,
    pub blinded: Option<Vec<u8>>,
}

impl Library<'_, '_> {
    /// All chunks of the answer to a request. It fails if the disk does.
    pub fn answer(&self, request: &Request) -> Result<Vec<Piece>, String> {
        let mut chunks = Chunks {
            all: Vec::new(),
            length: 0,
            most: self.most,
        };
        match request {
            Request::BlocksByRange(range) => {
                if range.start_slot < self.first_slot() {
                    return Ok(vec![Piece::Ready(unavailable())]);
                }
                // The specs let a request with another step than 1 have a single block, and
                // it is charged as one.
                let count = if range.step == 1 {
                    range.count
                } else {
                    range.count.min(1)
                };
                for place in self.places(range.start_slot, count) {
                    self.put_block(&place.root, true, &mut chunks)?;
                }
            }
            Request::BlocksByRoot(roots) => {
                for root in roots.iter().take(MOST_BLOCKS as usize) {
                    self.put_block(root, false, &mut chunks)?;
                }
            }
            Request::BlocksByHead(head) => self.put_ancestors(head, &mut chunks)?,
            Request::BlobsByRange(range) => {
                if range.start_slot < self.first_slot() {
                    return Ok(vec![Piece::Ready(unavailable())]);
                }
                for place in self.places(range.start_slot, range.count) {
                    self.put_blobs(&place, None, &mut chunks)?;
                }
            }
            Request::BlobsByRoot(ids) => {
                for id in ids.iter() {
                    if let Some(slot) = self.node.database.slot_of_block(&id.block_root) {
                        let place = Place {
                            slot,
                            root: id.block_root,
                        };
                        self.put_blobs(&place, Some(id.index), &mut chunks)?;
                    }
                }
            }
            Request::ColumnsByRange(range) => {
                if range.start_slot < self.first_slot() {
                    return Ok(vec![Piece::Ready(unavailable())]);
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
            Request::PayloadsByRange(range) => {
                if range.start_slot < self.first_slot() {
                    return Ok(vec![Piece::Ready(unavailable())]);
                }
                self.put_payloads(range.start_slot, range.count, &mut chunks)?;
            }
            Request::PayloadsByRoot(roots) => {
                for root in roots.iter().take(MOST_BLOCKS as usize) {
                    if let Some(kept) = self.payload(root)? {
                        self.put_payload(kept, &mut chunks);
                    }
                }
            }
            Request::LightBootstrap(root) => {
                let light = self.node.light.as_ref();
                match light.map(|light| light.bootstrap(root, &self.node.database)) {
                    Some(Ok(Some((_, bootstrap)))) => {
                        chunks.push(self.write(&Answer::LightBootstrap(bootstrap)));
                    }
                    Some(Err(reason)) => return Err(reason),
                    _ => return Ok(vec![Piece::Ready(unavailable())]),
                }
            }
            Request::LightUpdates(range) => {
                let Some(light) = &self.node.light else {
                    return Ok(vec![Piece::Ready(unavailable())]);
                };
                for (_, update) in light.updates(range.start_period, range.count) {
                    chunks.push(self.write(&Answer::LightUpdate(update)));
                }
            }
            Request::LightFinality => {
                let light = self.node.light.as_ref();
                let Some((_, update)) = light.and_then(|light| light.finality()) else {
                    return Ok(vec![Piece::Ready(unavailable())]);
                };
                chunks.push(self.write(&Answer::LightFinality(update.clone())));
            }
            Request::LightOptimistic => {
                let light = self.node.light.as_ref();
                let Some((_, update)) = light.and_then(|light| light.optimistic()) else {
                    return Ok(vec![Piece::Ready(unavailable())]);
                };
                chunks.push(self.write(&Answer::LightOptimistic(update.clone())));
            }
            _ => return Ok(vec![Piece::Ready(unavailable())]),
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
        let chain = self.node.final_chain(first, last);
        for place in self.node.database.blocks_between(first, last) {
            // Those that the fork choice has forgotten are final, or lost.
            let is_in_chain = match store.find(&place.root) {
                Some(_) => self.node.is_in_chain(&place.root),
                None => chain.has(&place),
            };
            if is_in_chain {
                places.push(place);
            }
        }
        places
    }

    fn put_block(&self, root: &Root, is_in_range: bool, chunks: &mut Chunks) -> Result<(), String> {
        if chunks.is_full() {
            return Ok(());
        }
        if let Some(found) = self.block(root, is_in_range)? {
            chunks.push_block(found.piece);
        }
        Ok(())
    }

    /// A block as it is kept. `is_in_range` is for the piece.
    fn block(&self, root: &Root, is_in_range: bool) -> Result<Option<Found>, String> {
        let database = &self.node.database;
        if let Some(ssz) = database.block(root)?
            && let Ok((_, signed)) = parse_block(self.node.settings.spec, &ssz, "")
        {
            return Ok(Some(self.found(signed)));
        }
        if let Some(content) = database.blinded_block(root)?
            && let Some(parts) = blinded_block_parts(&content)
            && let Some((slot, parent)) = block_place(parts.ssz)
        {
            let piece = Piece::BlindedBlock {
                slot,
                content,
                is_in_range,
            };
            return Ok(Some(Found {
                slot,
                parent,
                piece,
            }));
        }
        if let Some(first) = &self.node.first_block
            && first.root == *root
        {
            // The genesis block isn't on the disk, but others need it to end at the genesis.
            return Ok(Some(self.found(first.signed.clone())));
        }
        Ok(None)
    }

    fn found(&self, signed: SignedBeaconBlock) -> Found {
        Found {
            slot: signed.message.slot,
            parent: signed.message.parent_root,
            piece: Piece::Ready(self.write(&Answer::Block(signed))),
        }
    }

    /// A block and those before it, the newest first, whichever chain they are in. It ends at
    /// the first one that is missing, or that is older than those which the specs want kept.
    fn put_ancestors(&self, wanted: &BlocksByHead, chunks: &mut Chunks) -> Result<(), String> {
        let first = Backfiller::target(self.node);
        let mut root = wanted.beacon_root;
        for i in 0..wanted.count.min(MOST_BLOCKS) {
            if chunks.is_full() {
                return Ok(());
            }
            let found = self.block(&root, true)?;
            let Some(found) = found.filter(|found| found.slot >= first) else {
                if i == 0 {
                    chunks.push(unavailable());
                }
                return Ok(());
            };
            root = found.parent;
            chunks.push_block(found.piece);
        }
        Ok(())
    }

    fn payload(&self, root: &Root) -> Result<Option<Kept>, String> {
        kept_envelope(self.node, root)
    }

    fn put_payload(&self, kept: Kept, chunks: &mut Chunks) {
        if chunks.is_full() {
            return;
        }
        match kept.blinded {
            Some(content) => chunks.push_blinded(kept.signed.message.payload.slot_number, content),
            None => chunks.push(self.write(&Answer::Payload(kept.signed))),
        }
    }

    /// The payloads of a range of slots that are a part of the head's chain: those that the
    /// next block builds on, and that of the head if it counts.
    fn put_payloads(&self, first: u64, count: u64, chunks: &mut Chunks) -> Result<(), String> {
        let places = self.places(first, count);
        let Some(last) = places.last() else {
            return Ok(());
        };
        let mut nexts = Vec::new();
        nexts.extend_from_slice(places.get(1..).unwrap_or(&[]));
        nexts.extend(self.place_after(last.slot));
        for (i, place) in places.iter().enumerate() {
            if chunks.is_full() {
                return Ok(());
            }
            let Some(kept) = self.payload(&place.root)? else {
                continue;
            };
            let is_in_chain = match nexts.get(i) {
                Some(next) => {
                    let hash = kept.signed.message.payload.block_hash;
                    self.payload_before(&next.root)? == Some(hash)
                }
                None => place.root == self.node.head && self.node.is_full,
            };
            if is_in_chain {
                self.put_payload(kept, chunks);
            }
        }
        Ok(())
    }

    /// The next block of the head's chain after a slot.
    fn place_after(&self, slot: u64) -> Option<Place> {
        let mut first = slot.saturating_add(1);
        let newest = self.node.newest_slot();
        // Longer gaps are rare.
        for _ in 0..64 {
            if first > newest {
                return None;
            }
            if let Some(place) = self.places(first, MOST_BLOCKS).first() {
                return Some(*place);
            }
            first = first.saturating_add(MOST_BLOCKS);
        }
        None
    }

    /// The hash of the payload that a block builds on.
    fn payload_before(&self, root: &Root) -> Result<Option<Root>, String> {
        let Some(ssz) = self.node.database.block(root)? else {
            return Ok(None);
        };
        Ok(match parse_block(self.node.settings.spec, &ssz, "") {
            Ok((_, signed)) => Some(
                signed
                    .message
                    .body
                    .signed_execution_payload_bid
                    .message
                    .parent_block_hash,
            ),
            Err(_) => None,
        })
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
            let Some(slot) = self.node.database.slot_of_column(root, *column) else {
                continue;
            };
            let s = self.node.spec_at(slot);
            if s.has(Fork::Fulu)
                && let Some(ssz) = self.node.database.column(root, *column)?
                && let Ok(sidecar) = DataColumnSidecar::read(&s, &ssz)
            {
                chunks.push(self.write(&Answer::Column(sidecar)));
            }
        }
        Ok(())
    }

    /// The blobs of a block from before Fulu, in the order of their indices, or one of them.
    fn put_blobs(
        &self,
        place: &Place,
        only: Option<u64>,
        chunks: &mut Chunks,
    ) -> Result<(), String> {
        let s = self.node.spec_at(place.slot);
        if !s.has(Fork::Deneb) || s.has(Fork::Fulu) {
            return Ok(());
        }
        let epoch = place.slot.checked_div(s.slots_per_epoch).unwrap_or(0);
        for index in 0..s.max_blobs(epoch) {
            if chunks.is_full() {
                return Ok(());
            }
            if only.is_some_and(|only| only != index) {
                continue;
            }
            if let Some(ssz) = self.node.database.blob(&place.root, index)?
                && let Ok(sidecar) = BlobSidecar::read(&s, &ssz)
            {
                chunks.push(self.write(&Answer::Blob(sidecar)));
            }
        }
        Ok(())
    }

    fn write(&self, answer: &Answer) -> Vec<u8> {
        let root = self.node.genesis.validators_root;
        write_answer(self.node.settings.spec, root, answer)
    }
}

/// The envelope of a block, whole or blinded. A blinded one has its payload's block hash,
/// but not its transactions, withdrawals and block access list.
pub fn kept_envelope(node: &Node, root: &Root) -> Result<Option<Kept>, String> {
    let Some(slot) = node.database.slot_of_envelope(root) else {
        return Ok(None);
    };
    let s = node.spec_at(slot);
    if let Some(ssz) = node.database.envelope(root)? {
        let signed = parse_envelope(&s, &ssz, "").ok();
        return Ok(signed.map(|signed| Kept {
            signed,
            blinded: None,
        }));
    }
    let Some(content) = node.database.blinded(root)? else {
        return Ok(None);
    };
    let signed = match blinded_parts(&content) {
        Some((_, ssz)) => parse_envelope(&s, ssz, "").ok(),
        None => None,
    };
    Ok(signed.map(|signed| Kept {
        signed,
        blinded: Some(content),
    }))
}

/// The answer if what is asked for isn't kept, or can't be had.
pub fn unavailable() -> Vec<u8> {
    write_error(Code::ResourceUnavailable, b"not kept here")
}
