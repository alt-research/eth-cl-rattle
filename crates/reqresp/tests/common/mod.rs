// What the tests of this crate share.
#![allow(dead_code)]

use reqresp::{Answer, AnswerReader, Chunk, Malformed, Protocol, Request, RequestReader};
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate, LightClientUpdate,
};
use types::network::{BlobIdentifier, BlobSidecar, DataColumnSidecar, DataColumnsByRootIdentifier};
use types::{Fork, Root, Seq, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz};

/// The one of mainnet, in the same order as it is printed.
pub const GENESIS_ROOT: Root = [
    0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd, 0x4e,
    0x54, 0xbf, 0xe9, 0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b, 0xfe, 0x95,
];

/// Numbers that look random, from Knuth's generator.
pub struct Noise(pub u64);

impl Noise {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0 >> 33
    }

    pub fn below(&mut self, limit: usize) -> usize {
        self.next() as usize % limit.max(1)
    }

    pub fn root(&mut self) -> Root {
        let mut root = [0; 32];
        for byte in &mut root {
            *byte = self.next() as u8;
        }
        root
    }
}

/// Mainnet with epochs for Heze and Izar, too, under the rules of one fork.
pub fn network(fork: Fork) -> Spec {
    let mut s = Spec::mainnet(fork);
    s.epochs[Fork::Heze as usize] = s.epochs[Fork::Gloas as usize] + 10_000;
    s.epochs[Fork::Izar as usize] = s.epochs[Fork::Heze as usize] + 10_000;
    s
}

pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

/// A request of some kind with random numbers and up to `most` elements in its lists.
pub fn request(s: &Spec, protocol: Protocol, most: usize, noise: &mut Noise) -> Request {
    let count = noise.below(most + 1);
    let roots = |noise: &mut Noise| (0..count).map(|_| noise.root()).collect::<Vec<_>>();
    let columns = |noise: &mut Noise| {
        let count = 1 + noise.below(128);
        Seq::new((0..count).map(|_| noise.next() % 128).collect())
    };
    // For those that only have numbers, any bytes will do.
    let mut plain = |size: usize| {
        let bytes: Vec<u8> = (0..size).map(|_| noise.next() as u8).collect();
        Request::read(s, protocol, &bytes).unwrap()
    };
    match protocol {
        Protocol::StatusV1 => plain(84),
        Protocol::StatusV2 => plain(92),
        Protocol::Goodbye | Protocol::Ping => plain(8),
        Protocol::MetaDataV2 | Protocol::MetaDataV3 | Protocol::MetaDataV4 => plain(0),
        Protocol::BlocksByRange => plain(24),
        Protocol::BlocksByHead => plain(40),
        Protocol::BlobsByRange | Protocol::PayloadsByRange => plain(16),
        Protocol::BlocksByRoot => Request::BlocksByRoot(Seq::new(roots(noise))),
        Protocol::PayloadsByRoot => Request::PayloadsByRoot(Seq::new(roots(noise))),
        Protocol::BlobsByRoot => Request::BlobsByRoot(Seq::new(
            (0..count)
                .map(|_| BlobIdentifier {
                    block_root: noise.root(),
                    index: noise.next() % 6,
                })
                .collect(),
        )),
        Protocol::ColumnsByRange => {
            let mut bytes = Vec::new();
            for _ in 0..16 {
                bytes.push(noise.next() as u8);
            }
            bytes.extend_from_slice(&20u32.to_le_bytes());
            columns(noise).write(s, &mut bytes);
            Request::read(s, protocol, &bytes).unwrap()
        }
        Protocol::ColumnsByRoot => Request::ColumnsByRoot(Seq::new(
            (0..count)
                .map(|_| DataColumnsByRootIdentifier {
                    block_root: noise.root(),
                    columns: columns(noise),
                })
                .collect(),
        )),
        Protocol::LightBootstrap => Request::LightBootstrap(noise.root()),
        Protocol::LightUpdates => plain(16),
        Protocol::LightFinality | Protocol::LightOptimistic => plain(0),
    }
}

/// An answer from `fork`, or `None` if that fork has none.
pub fn answer(s: &Spec, protocol: Protocol, fork: Fork, noise: &mut Noise) -> Option<Answer> {
    let at = s.at(fork);
    let slot = s.epochs[fork as usize] * s.slots_per_epoch + noise.next() % 1000;
    reqresp::answer_limits(&at, protocol)?;
    let mut plain = |size: usize| {
        let bytes: Vec<u8> = (0..size).map(|_| noise.next() as u8).collect();
        Answer::read(s, protocol, &bytes).unwrap()
    };
    Some(match protocol {
        Protocol::StatusV1 => plain(84),
        Protocol::StatusV2 => plain(92),
        Protocol::Goodbye | Protocol::Ping => plain(8),
        Protocol::MetaDataV4 => plain(24),
        Protocol::MetaDataV2 | Protocol::MetaDataV3 => {
            // Only four bits of the last byte are there.
            let size = if protocol == Protocol::MetaDataV2 {
                17
            } else {
                25
            };
            let mut bytes: Vec<u8> = (0..size).map(|_| noise.next() as u8).collect();
            bytes[16] &= 0x0f;
            Answer::read(s, protocol, &bytes).unwrap()
        }
        Protocol::BlocksByRange | Protocol::BlocksByRoot | Protocol::BlocksByHead => {
            let mut block = SignedBeaconBlock::zero(&at);
            block.message.slot = slot;
            block.message.parent_root = noise.root();
            Answer::Block(block)
        }
        Protocol::BlobsByRange | Protocol::BlobsByRoot => {
            let mut blob = BlobSidecar::zero(&at);
            blob.signed_block_header.message.slot = slot;
            for i in 0..2000 {
                blob.blob[i] = noise.next() as u8;
            }
            Answer::Blob(blob)
        }
        Protocol::ColumnsByRange | Protocol::ColumnsByRoot => {
            let mut column = DataColumnSidecar::zero(&at);
            if fork >= Fork::Gloas {
                column.slot = slot;
            } else {
                column.signed_block_header.message.slot = slot;
            }
            for _ in 0..noise.below(4) {
                column.column.push(Ssz::zero(&at));
                column.kzg_proofs.push([noise.next() as u8; 48]);
            }
            Answer::Column(column)
        }
        Protocol::PayloadsByRange | Protocol::PayloadsByRoot => {
            let mut payload = SignedExecutionPayloadEnvelope::zero(&at);
            payload.message.payload.slot_number = slot;
            payload.message.payload.block_hash = noise.root();
            Answer::Payload(payload)
        }
        Protocol::LightBootstrap => {
            let mut bootstrap = LightClientBootstrap::zero(&at);
            bootstrap.header.beacon.slot = slot;
            bootstrap.header.beacon.state_root = noise.root();
            bootstrap.current_sync_committee.aggregate_pubkey = [noise.next() as u8; 48];
            Answer::LightBootstrap(bootstrap)
        }
        Protocol::LightUpdates => {
            let mut update = LightClientUpdate::zero(&at);
            update.attested_header.beacon.slot = slot;
            update.finalized_header.beacon.body_root = noise.root();
            update.signature_slot = slot + 1;
            Answer::LightUpdate(update)
        }
        Protocol::LightFinality => {
            let mut update = LightClientFinalityUpdate::zero(&at);
            update.attested_header.beacon.slot = slot;
            update.finalized_header.beacon.parent_root = noise.root();
            update.signature_slot = slot + 1;
            Answer::LightFinality(update)
        }
        Protocol::LightOptimistic => {
            let mut update = LightClientOptimisticUpdate::zero(&at);
            update.attested_header.beacon.slot = slot;
            update.signature_slot = slot + noise.next() % 3;
            Answer::LightOptimistic(update)
        }
    })
}

/// Reads a request in pieces of the sizes that `cut` gives.
pub fn read_request(
    s: &Spec,
    protocol: Protocol,
    input: &[u8],
    mut cut: impl FnMut() -> usize,
) -> Result<Request, Malformed> {
    let mut reader = RequestReader::new(s, protocol);
    let mut rest = input;
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(cut().clamp(1, rest.len()));
        reader.feed(piece)?;
        rest = after;
    }
    reader.finish(s)
}

/// Reads an answer in the same way. Gives what came before a fault as well.
pub fn read_answer(
    s: &Spec,
    request: &Request,
    input: &[u8],
    mut cut: impl FnMut() -> usize,
) -> (Vec<Chunk>, Option<Malformed>) {
    let mut reader = AnswerReader::new(s, request);
    let mut chunks = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(cut().clamp(1, rest.len()));
        if let Err(error) = reader.feed(s, GENESIS_ROOT, piece, &mut chunks) {
            return (chunks, Some(error));
        }
        rest = after;
    }
    match reader.finish() {
        Ok(last) => {
            chunks.extend(last);
            (chunks, None)
        }
        Err(error) => (chunks, Some(error)),
    }
}
