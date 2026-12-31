// What requests and answers have in common: a length and that much data, in a stream of
// Snappy's frames.

use crate::limits::Limits;
use snappy::{FrameError, Unframer, frame};
use types::Fault;

/// Why something that came in can't be read. Whoever sent it broke the rules.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Malformed {
    /// The length isn't a number of 64 bits.
    BadLength,
    /// Nothing of that length is allowed here.
    WrongLength(u64),
    BadFrame(FrameError),
    BadData(Fault),
    /// It ends in the middle.
    Truncated,
    /// Something follows after the end.
    TooMuchData,
    /// More answers than were asked for.
    TooManyChunks,
    /// The digest is of no fork that has what was asked for.
    UnknownFork([u8; 4]),
}

/// Writes a number as a varint: seven bits in each byte, the lowest first.
pub(crate) fn write_number(number: u64, out: &mut Vec<u8>) {
    let mut rest = number;
    while rest >= 0x80 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Writes data with its length.
pub(crate) fn write_payload(data: &[u8], out: &mut Vec<u8>) {
    write_number(data.len() as u64, out);
    if !data.is_empty() {
        out.extend_from_slice(&frame(data));
    }
}

/// Reads one length and its data, piece by piece.
pub(crate) struct PayloadReader {
    limits: Limits,
    length: u64,
    /// How many bits of the length there are, for as long as it isn't all there.
    bits: u32,
    stream: Option<Unframer>,
}

impl PayloadReader {
    pub fn new(limits: Limits) -> PayloadReader {
        PayloadReader {
            limits,
            length: 0,
            bits: 0,
            stream: None,
        }
    }

    pub fn decoded(&self) -> usize {
        self.stream.as_ref().map_or(0, Unframer::decoded)
    }

    pub fn is_done(&self) -> bool {
        match &self.stream {
            Some(stream) => stream.is_done(),
            None => false,
        }
    }

    /// Uses what it needs of `input`, and says how many bytes that is.
    pub fn feed(&mut self, input: &[u8]) -> Result<usize, Malformed> {
        let mut rest = input;
        while !rest.is_empty() && !self.is_done() {
            let size = match &self.stream {
                Some(stream) => stream.missing().max(1).min(rest.len()),
                None => 1,
            };
            let Some((bytes, after)) = rest.split_at_checked(size) else {
                return Err(Malformed::Truncated);
            };
            rest = after;
            if let Some(stream) = &mut self.stream {
                if let Err(error) = stream.take(bytes) {
                    return Err(Malformed::BadFrame(error));
                }
            } else if let Some(byte) = bytes.first() {
                self.add_to_length(*byte)?;
            }
        }
        Ok(input.len().saturating_sub(rest.len()))
    }

    fn add_to_length(&mut self, byte: u8) -> Result<(), Malformed> {
        // The tenth byte has room for one bit.
        if self.bits > 63 || self.bits == 63 && byte > 1 {
            return Err(Malformed::BadLength);
        }
        self.length |= u64::from(byte & 0x7f) << self.bits;
        self.bits += 7;
        if byte < 0x80 {
            if !self.limits.allow(self.length) {
                return Err(Malformed::WrongLength(self.length));
            }
            self.stream = Some(Unframer::new(self.length as usize));
        }
        Ok(())
    }

    /// The data, once it is all there.
    pub fn finish(self) -> Result<Vec<u8>, Malformed> {
        match self.stream {
            Some(stream) => stream.finish().map_err(|_| Malformed::Truncated),
            None => Err(Malformed::Truncated),
        }
    }
}
