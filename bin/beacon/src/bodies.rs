// Takes the transactions and withdrawals out of old blocks on their way into a pack, since the
// execution client keeps them, too. They are more than nine tenths of a block from before Gloas,
// which has its whole payload in it. `blinding.rs` puts them back when somebody asks for the
// block, and does all this for the payloads since Gloas, which come beside their blocks.
//
// A block is only blinded once the execution client gave its body, and that body made the same
// bytes again. If the client is away, blocks are packed whole, and blinded in their pack later.
//
// This learns from Lighthouse, Prysm and Grandine, which keep old blocks so. They store the header
// of the payload with the blocks and compare it with that of the payload that comes back. Here it
// is the SHA-256 of the whole block, which the signature is a part of, too.

use crate::execution::{Engine, Trouble};
use crate::node::log;
use crate::serve::Piece;
use database::Blind;
use engine::{Body, GET_BODIES, GET_OLD_BODIES, MOST_BODIES};
use reqresp::Answer;
use store::{Kind, Record, blinded_block_parts, blinded_parts};
use types::{
    ExecutionPayload, Fork, Root, Seq, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec,
    Ssz, encode,
};

/// An execution client that didn't answer isn't asked for so long, in milliseconds.
pub const AWAY_MS: u64 = 60_000;

/// After so many answers, the client is asked for twice as many bodies at once again.
const GROW_AFTER: u32 = 8;

/// A block or an envelope whose payload may lack its body.
pub enum Old {
    Block(SignedBeaconBlock),
    Envelope(SignedExecutionPayloadEnvelope),
}

impl Old {
    /// Reads one that has to be filled, and gives the SHA-256 that it has to have after that.
    pub fn read(s: &Spec, piece: &Piece) -> Option<(Root, Old)> {
        match piece {
            Piece::Ready(_) => None,
            Piece::Blinded { content, .. } => {
                let (sum, ssz) = blinded_parts(content)?;
                let signed = SignedExecutionPayloadEnvelope::read(s, ssz).ok()?;
                Some((sum, Old::Envelope(signed)))
            }
            Piece::BlindedBlock { content, .. } => {
                let parts = blinded_block_parts(content)?;
                let signed = SignedBeaconBlock::read(s, parts.ssz).ok()?;
                Some((parts.sum, Old::Block(signed)))
            }
        }
    }

    /// The method of the Engine API that gives its body.
    pub fn method(&self) -> &'static str {
        match self {
            Old::Block(_) => GET_OLD_BODIES,
            Old::Envelope(_) => GET_BODIES,
        }
    }

    pub fn payload(&mut self) -> &mut ExecutionPayload {
        match self {
            Old::Block(signed) => &mut signed.message.body.execution_payload,
            Old::Envelope(signed) => &mut signed.message.payload,
        }
    }

    pub fn ssz(&self, s: &Spec) -> Vec<u8> {
        match self {
            Old::Block(signed) => encode(s, signed),
            Old::Envelope(signed) => encode(s, signed),
        }
    }

    /// The answer to another node that has it.
    pub fn answer(self) -> Answer {
        match self {
            Old::Block(signed) => Answer::Block(signed),
            Old::Envelope(signed) => Answer::Payload(signed),
        }
    }
}

/// Takes out what the execution client keeps too. The block access list stays, which is a small
/// part: an execution client only has those of blocks that it ran itself, so not of those from
/// before its start, and may drop them after some weeks (EIP-7928).
pub fn empty(payload: &mut ExecutionPayload) {
    payload.transactions = Seq::new(Vec::new());
    payload.withdrawals = Seq::new(Vec::new());
}

/// The rules of the fork of a slot.
pub fn spec_at(spec: &Spec, slot: u64) -> Spec {
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    spec.at(spec.fork_at(epoch))
}

/// What came of the blocks of a pack.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Outcome {
    /// How many bodies the execution client was asked for.
    pub asked: usize,
    /// How many of these blocks are blinded now.
    pub blinded: usize,
    /// How many weren't asked for, since the client didn't answer.
    pub waiting: usize,
}

/// Blinds blocks for the thread that packs them.
pub struct BlockBlinder {
    engine: Engine,
    /// The rules of the network, of which those of each fork follow.
    spec: Spec,
    /// Whether the client has the method, once it said so.
    is_able: Option<bool>,
    /// The time, and when the client may be asked again.
    now: u64,
    next_ms: u64,
    /// How many bodies it is asked for at once: fewer after it was too slow for so many, and more
    /// again once it answers.
    most: usize,
    /// The answers since `most` changed.
    good: u32,
    /// Whether the log has said that the client doesn't give any, since it last did.
    is_told: bool,
    outcome: Outcome,
}

/// A block that can be blinded.
struct Asked {
    /// Its place among those that came.
    place: usize,
    s: Spec,
    signed: SignedBeaconBlock,
}

impl BlockBlinder {
    pub fn new(engine: Engine, spec: Spec) -> BlockBlinder {
        BlockBlinder {
            engine,
            spec,
            is_able: None,
            now: 0,
            next_ms: 0,
            most: MOST_BODIES,
            good: 0,
            is_told: false,
            outcome: Outcome::default(),
        }
    }

    /// Goes on at this time.
    pub fn begin(&mut self, now: u64) {
        self.now = now;
    }

    /// What came of the blocks since the last time.
    pub fn take_outcome(&mut self) -> Outcome {
        std::mem::take(&mut self.outcome)
    }

    /// Whether the client doesn't have the method, so that no block can be blinded.
    pub fn is_unable(&self) -> bool {
        self.is_able == Some(false)
    }

    /// Whether the client can be asked now.
    fn is_ready(&mut self) -> bool {
        if self.is_able == Some(false) || self.now < self.next_ms {
            return false;
        }
        if self.is_able.is_none() {
            match self.engine.has(GET_OLD_BODIES) {
                Ok(is_able) => self.is_able = Some(is_able),
                Err(trouble) => self.is_away(&trouble.reason()),
            }
        }
        self.is_able == Some(true)
    }

    /// Notes that the client doesn't answer.
    fn is_away(&mut self, reason: &str) {
        self.most = MOST_BODIES;
        self.good = 0;
        self.next_ms = self.now.saturating_add(AWAY_MS);
        self.tell(reason);
    }

    /// Says once in the log that it gives none.
    fn tell(&mut self, reason: &str) {
        if !self.is_told {
            self.is_told = true;
            log(&format!(
                "The execution client doesn't give the bodies of old blocks: {reason}"
            ));
        }
    }

    /// The bodies of some payloads, in their order. If the client stops answering, those that are
    /// left are missing at the end.
    fn bodies(&mut self, s: &Spec, hashes: &[Root]) -> Vec<Option<Body>> {
        let mut bodies = Vec::with_capacity(hashes.len());
        while bodies.len() < hashes.len() {
            let rest = hashes.get(bodies.len()..).unwrap_or(&[]);
            let some = rest.get(..self.most).unwrap_or(rest);
            match self.engine.bodies(s, GET_OLD_BODIES, some) {
                Ok(more) => {
                    for body in more {
                        bodies.push(body);
                    }
                    self.is_told = false;
                    self.good = self.good.saturating_add(1);
                    if self.good >= GROW_AFTER {
                        self.good = 0;
                        self.most = self.most.saturating_mul(2).min(MOST_BODIES);
                    }
                }
                Err(Trouble::Away(reason)) => {
                    // It may only have been too slow, or its answer too large.
                    if self.most <= 1 {
                        self.is_away(&reason);
                        break;
                    }
                    self.most /= 2;
                    self.good = 0;
                }
                Err(Trouble::Call(reason)) => {
                    self.tell(&reason);
                    for _ in some {
                        bodies.push(None);
                    }
                }
            }
        }
        bodies
    }
}

/// Reads the blocks that have something to take out.
fn readable(spec: &Spec, blocks: &[Record]) -> Vec<Asked> {
    let mut asked = Vec::new();
    for (place, block) in blocks.iter().enumerate() {
        let s = spec_at(spec, block.name.slot);
        // The payload was in the block only then.
        if block.name.kind == Kind::Block
            && s.has(Fork::Bellatrix)
            && !s.has(Fork::Gloas)
            && let Ok(signed) = SignedBeaconBlock::read(&s, &block.content)
        {
            let payload = &signed.message.body.execution_payload;
            if !payload.transactions.is_empty() || !payload.withdrawals.is_empty() {
                asked.push(Asked { place, s, signed });
            }
        }
    }
    asked
}

/// The blinded block, if this body makes the whole one again.
fn blinded(whole: &Record, s: &Spec, mut signed: SignedBeaconBlock, body: Body) -> Option<Record> {
    empty(&mut signed.message.body.execution_payload);
    let ssz = encode(s, &signed);
    body.fill(&mut signed.message.body.execution_payload);
    if encode(s, &signed) != whole.content {
        return None;
    }
    Record::blinded_block(whole.name.root, &whole.content, &ssz)
}

impl Blind for BlockBlinder {
    fn blind(&mut self, blocks: &[Record]) -> Vec<Option<Record>> {
        let asked = readable(&self.spec, blocks);
        if asked.is_empty() {
            return Vec::new();
        }
        if !self.is_ready() {
            self.outcome.waiting = self.outcome.waiting.saturating_add(asked.len());
            return Vec::new();
        }
        let mut hashes = Vec::with_capacity(asked.len());
        let mut newest = 0;
        for one in &asked {
            hashes.push(one.signed.message.body.execution_payload.block_hash);
            newest = newest.max(one.signed.message.slot);
        }
        // The rules of the newest one know all that a body from before may have.
        let bodies = self.bodies(&spec_at(&self.spec, newest), &hashes);
        self.outcome.asked = self.outcome.asked.saturating_add(bodies.len());
        let missing = asked.len().saturating_sub(bodies.len());
        self.outcome.waiting = self.outcome.waiting.saturating_add(missing);
        let mut records = Vec::with_capacity(blocks.len());
        for (one, body) in asked.into_iter().zip(bodies) {
            let (Some(whole), Some(body)) = (blocks.get(one.place), body) else {
                continue;
            };
            let Some(record) = blinded(whole, &one.s, one.signed, body) else {
                continue;
            };
            while records.len() < one.place {
                records.push(None);
            }
            records.push(Some(record));
            self.outcome.blinded = self.outcome.blinded.saturating_add(1);
        }
        records
    }
}
