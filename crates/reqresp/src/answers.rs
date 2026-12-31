// Answers as bytes. Each is a row of chunks, and an error is always the last.

use crate::limits::{Limits, answer_limits};
use crate::messages::{Answer, Request};
use crate::payload::{Malformed, PayloadReader, write_number, write_payload};
use crate::protocol::Protocol;
use transition::signing::{fork_digest, fork_of_digest};
use types::{Fork, Root, Spec};

/// The most bytes in the message of an error.
const LONGEST_MESSAGE: usize = 256;

/// Why there is no answer, or no more of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    InvalidRequest,
    ServerError,
    /// The node doesn't have it, although it might be expected to.
    ResourceUnavailable,
    /// These two are not in the specification, but other clients send them.
    RateLimited,
    BlobsNotFound,
    Other(u8),
}

impl Code {
    /// Zero stands for no error.
    pub fn from_byte(byte: u8) -> Option<Code> {
        Some(match byte {
            0 => return None,
            1 => Code::InvalidRequest,
            2 => Code::ServerError,
            3 => Code::ResourceUnavailable,
            139 => Code::RateLimited,
            140 => Code::BlobsNotFound,
            other => Code::Other(other),
        })
    }

    pub fn byte(self) -> u8 {
        match self {
            Code::InvalidRequest => 1,
            Code::ServerError => 2,
            Code::ResourceUnavailable => 3,
            Code::RateLimited => 139,
            Code::BlobsNotFound => 140,
            // Zero would say that all is well.
            Code::Other(byte) => byte.max(1),
        }
    }
}

/// One part of an answer.
#[derive(Clone, PartialEq)]
pub enum Chunk {
    /// Data, and the fork that it is from. For what is the same in all forks, that is the
    /// one whose rules apply now.
    Data(Fork, Answer),
    /// An error with its message, which is meant to be text but may be anything.
    Error(Code, Vec<u8>),
}

/// A chunk with some data.
pub fn write_answer(s: &Spec, genesis_validators_root: Root, answer: &Answer) -> Vec<u8> {
    let mut out = vec![0];
    let mut data = Vec::new();
    if let Some(slot) = answer.slot() {
        let epoch = slot.checked_div(s.slots_per_epoch).unwrap_or(0);
        out.extend_from_slice(&fork_digest(s, epoch, genesis_validators_root));
        answer.write(&s.at(s.fork_at(epoch)), &mut data);
    } else {
        answer.write(s, &mut data);
    }
    write_payload(&data, &mut out);
    out
}

/// A chunk with `length` bytes of SSZ that are already in Snappy's frames, as a store may
/// have them. `digest` is that of their fork.
pub fn write_framed(digest: [u8; 4], length: usize, framed: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&digest);
    write_number(length as u64, &mut out);
    out.extend_from_slice(framed);
    out
}

/// The chunk that ends an answer with an error. The message may get cut.
pub fn write_error(code: Code, message: &[u8]) -> Vec<u8> {
    let mut out = vec![code.byte()];
    let message = match message.split_at_checked(LONGEST_MESSAGE) {
        Some((start, _)) => start,
        None => message,
    };
    write_payload(message, &mut out);
    out
}

/// Where in a chunk an answer is.
enum Stage {
    /// Before a chunk.
    Start,
    /// In the digest of a fork.
    Digest(Vec<u8>),
    Data(Fork, PayloadReader),
    Error(Code, PayloadReader),
    /// After an error.
    End,
}

/// Reads an answer as it comes in. It holds at most one chunk that isn't complete.
pub struct AnswerReader {
    protocol: Protocol,
    /// How many chunks may still come.
    left: u64,
    stage: Stage,
}

impl AnswerReader {
    /// For the answer to a request. `s` has the fork whose rules apply now.
    pub fn new(s: &Spec, request: &Request) -> AnswerReader {
        AnswerReader {
            protocol: request.protocol(),
            left: request.most_chunks(s),
            stage: Stage::Start,
        }
    }

    /// Decoded bytes in the unfinished response chunk. A new chunk starts at zero.
    pub fn decoded(&self) -> usize {
        match &self.stage {
            Stage::Data(_, payload) => payload.decoded(),
            _ => 0,
        }
    }

    /// Whether nothing more may come, so that the stream can be closed.
    pub fn is_over(&self) -> bool {
        match self.stage {
            Stage::Start => self.left == 0,
            Stage::End => true,
            _ => false,
        }
    }

    /// Goes on with the next bytes, and adds the chunks that end in them to `chunks`. After
    /// a fault there is no way to go on.
    pub fn feed(
        &mut self,
        s: &Spec,
        genesis_validators_root: Root,
        input: &[u8],
        chunks: &mut Vec<Chunk>,
    ) -> Result<(), Malformed> {
        let mut rest = input;
        while let Some((first, after)) = rest.split_first() {
            // Each stage uses at least one byte.
            match std::mem::replace(&mut self.stage, Stage::End) {
                Stage::Start => {
                    self.stage = self.start(s, *first)?;
                    rest = after;
                }
                Stage::Digest(mut digest) => {
                    digest.push(*first);
                    rest = after;
                    self.stage = match digest.first_chunk::<4>() {
                        Some(digest) => self.data(s, genesis_validators_root, *digest)?,
                        None => Stage::Digest(digest),
                    };
                }
                Stage::Data(fork, mut payload) => {
                    let used = payload.feed(rest)?.max(1);
                    rest = rest.get(used..).unwrap_or(&[]);
                    if payload.is_done() {
                        let data = payload.finish()?;
                        match Answer::read(&s.at(fork), self.protocol, &data) {
                            Ok(answer) => chunks.push(Chunk::Data(fork, answer)),
                            Err(fault) => return Err(Malformed::BadData(fault)),
                        }
                        self.left = self.left.saturating_sub(1);
                        self.stage = Stage::Start;
                    } else {
                        self.stage = Stage::Data(fork, payload);
                    }
                }
                Stage::Error(code, mut payload) => {
                    // The code says what matters, also if its message can't be read.
                    match payload.feed(rest) {
                        Ok(_) if !payload.is_done() => self.stage = Stage::Error(code, payload),
                        Ok(_) => chunks.push(Chunk::Error(code, payload.finish()?)),
                        Err(_) => chunks.push(Chunk::Error(code, Vec::new())),
                    }
                    return Ok(());
                }
                Stage::End => return Ok(()),
            }
        }
        Ok(())
    }

    /// What follows a chunk's first byte.
    fn start(&self, s: &Spec, byte: u8) -> Result<Stage, Malformed> {
        if let Some(code) = Code::from_byte(byte) {
            let limits = Limits {
                least: 0,
                most: LONGEST_MESSAGE as u64,
            };
            return Ok(Stage::Error(code, PayloadReader::new(limits)));
        }
        if self.left == 0 {
            return Err(Malformed::TooManyChunks);
        }
        if self.protocol.has_context() {
            return Ok(Stage::Digest(Vec::new()));
        }
        match answer_limits(s, self.protocol) {
            Some(limits) => Ok(Stage::Data(s.fork, PayloadReader::new(limits))),
            None => Err(Malformed::TooMuchData),
        }
    }

    /// What follows the digest of a fork.
    fn data(&self, s: &Spec, root: Root, digest: [u8; 4]) -> Result<Stage, Malformed> {
        let Some(fork) = fork_of_digest(s, digest, root) else {
            return Err(Malformed::UnknownFork(digest));
        };
        match answer_limits(&s.at(fork), self.protocol) {
            Some(limits) => Ok(Stage::Data(fork, PayloadReader::new(limits))),
            None => Err(Malformed::UnknownFork(digest)),
        }
    }

    /// To call when the other side has closed the stream. Gives an error whose message
    /// never came, if there is one.
    pub fn finish(self) -> Result<Option<Chunk>, Malformed> {
        match self.stage {
            Stage::Start | Stage::End => Ok(None),
            Stage::Error(code, _) => Ok(Some(Chunk::Error(code, Vec::new()))),
            Stage::Digest(_) | Stage::Data(_, _) => Err(Malformed::Truncated),
        }
    }
}
