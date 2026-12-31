// Snappy's framing format, after google/snappy's `framing_format.txt`. A stream is a row
// of chunks: first one that only names the format, and then up to 64 KiB of data in each,
// compressed or not, with a checksum. The answers and requests between nodes use it.

use crate::compress::compress;
use crate::crc::masked_crc32c;
use crate::decompress::{SnappyError, decompress};

/// The chunk that a stream starts with.
pub const STREAM_IDENTIFIER: [u8; 10] = [0xff, 6, 0, 0, b's', b'N', b'a', b'P', b'p', b'Y'];

/// The most data in a chunk.
const MOST_DATA: usize = 1 << 16;

/// A chunk's kind and the length of what follows.
const HEADER: usize = 4;

const CHECKSUM: usize = 4;

const COMPRESSED: u8 = 0;
const UNCOMPRESSED: u8 = 1;
/// Kinds from here on may be skipped, except for the last.
const FIRST_SKIPPABLE: u8 = 0x80;
const IDENTIFIER: u8 = 0xff;

/// Why a stream can't be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameError {
    /// It doesn't start as every stream does, or says so wrongly later on.
    BadIdentifier,
    /// A chunk is of a kind that may not be skipped, and that nobody knows.
    UnknownChunk,
    /// A chunk is too short or too long for its kind.
    BadSize,
    /// A chunk can't be decompressed.
    BadData(SnappyError),
    /// The data isn't what the checksum is of.
    BadChecksum,
    /// There is more data than there should be.
    TooMuchData,
    /// The stream takes more bytes than it needs to for its data.
    TooLong,
    /// The stream ends too early.
    Truncated,
}

/// The most bytes that data of some length may take in a stream, by the consensus specs'
/// `max_compressed_len`.
pub fn max_compressed_len(length: usize) -> usize {
    (length / 6).saturating_add(length).saturating_add(32)
}

fn put_chunk(out: &mut Vec<u8>, kind: u8, checksum: u32, body: &[u8]) {
    let size = body.len().saturating_add(CHECKSUM);
    out.push(kind);
    out.push(size as u8);
    out.push((size >> 8) as u8);
    out.push((size >> 16) as u8);
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(body);
}

/// Writes a stream with all of `input`. Data that hardly gets shorter stays as it is.
pub fn frame(input: &[u8]) -> Vec<u8> {
    let mut out = STREAM_IDENTIFIER.to_vec();
    let mut rest = input;
    while !rest.is_empty() {
        let size = rest.len().min(MOST_DATA);
        let Some((data, after)) = rest.split_at_checked(size) else {
            return out;
        };
        let checksum = masked_crc32c(data);
        let packed = compress(data);
        if packed.len() < size - size / 8 {
            put_chunk(&mut out, COMPRESSED, checksum, &packed);
        } else {
            put_chunk(&mut out, UNCOMPRESSED, checksum, data);
        }
        rest = after;
    }
    out
}

/// Reads a stream piece by piece, as it comes in, up to the end of the data that it should
/// have. It holds at most one chunk beside that data, and believes no length before the
/// bytes are there.
pub struct Unframer {
    /// How much data there should be.
    length: usize,
    /// How many more bytes the stream may take.
    allowance: usize,
    /// Whether the stream has said what it is.
    is_known: bool,
    /// What there is of the current chunk, with its header.
    chunk: Vec<u8>,
    /// The size of its body, once its header is there.
    size: Option<usize>,
    /// What is left of a chunk that doesn't matter.
    skipping: usize,
    data: Vec<u8>,
}

impl Unframer {
    /// For a stream with `length` bytes of data.
    pub fn new(length: usize) -> Unframer {
        Unframer {
            length,
            allowance: max_compressed_len(length),
            is_known: false,
            chunk: Vec::new(),
            size: None,
            skipping: 0,
            data: Vec::new(),
        }
    }

    /// Bytes decoded from complete data frames, excluding skipped frames.
    pub fn decoded(&self) -> usize {
        self.data.len()
    }

    /// Whether all data is there.
    pub fn is_done(&self) -> bool {
        self.data.len() >= self.length
    }

    /// How many bytes `take` can use next, which is at least one until all data is there.
    pub fn missing(&self) -> usize {
        if self.is_done() {
            return 0;
        }
        if self.skipping > 0 {
            return self.skipping;
        }
        let whole = match self.size {
            Some(size) => size.saturating_add(HEADER),
            None => HEADER,
        };
        whole.saturating_sub(self.chunk.len())
    }

    /// Goes on with the next bytes, which have to be at most as many as are missing.
    pub fn take(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if bytes.len() > self.missing() {
            return Err(FrameError::TooMuchData);
        }
        match self.allowance.checked_sub(bytes.len()) {
            Some(left) => self.allowance = left,
            None => return Err(FrameError::TooLong),
        }
        if self.skipping > 0 {
            self.skipping = self.skipping.saturating_sub(bytes.len());
            return Ok(());
        }
        self.chunk.extend_from_slice(bytes);
        if self.size.is_none() && self.chunk.len() >= HEADER {
            self.read_header()?;
        }
        if let Some(size) = self.size {
            if self.chunk.len() >= size.saturating_add(HEADER) {
                self.read_body()?;
                self.chunk.clear();
                self.size = None;
            }
        }
        Ok(())
    }

    /// Checks what can be known of a chunk before its body is there.
    fn read_header(&mut self) -> Result<(), FrameError> {
        let Some((header, _)) = self.chunk.split_first_chunk::<HEADER>() else {
            return Err(FrameError::Truncated);
        };
        let [kind, low, middle, high] = *header;
        let size = u32::from_le_bytes([low, middle, high, 0]) as usize;
        if kind == IDENTIFIER {
            if size.saturating_add(HEADER) != STREAM_IDENTIFIER.len() {
                return Err(FrameError::BadIdentifier);
            }
        } else if !self.is_known {
            return Err(FrameError::BadIdentifier);
        } else if kind == COMPRESSED || kind == UNCOMPRESSED {
            let most = if kind == COMPRESSED {
                max_compressed_len(MOST_DATA)
            } else {
                MOST_DATA
            };
            if size < CHECKSUM || size - CHECKSUM > most {
                return Err(FrameError::BadSize);
            }
        } else if kind < FIRST_SKIPPABLE {
            return Err(FrameError::UnknownChunk);
        }
        // Waiting for the rest would be in vain.
        if size > self.allowance {
            return Err(FrameError::TooLong);
        }
        if kind >= FIRST_SKIPPABLE && kind != IDENTIFIER {
            self.skipping = size;
            self.chunk.clear();
        } else {
            self.size = Some(size);
        }
        Ok(())
    }

    /// Uses a chunk that is all there.
    fn read_body(&mut self) -> Result<(), FrameError> {
        let Some((header, body)) = self.chunk.split_first_chunk::<HEADER>() else {
            return Err(FrameError::Truncated);
        };
        let kind = header[0];
        if kind == IDENTIFIER {
            if self.chunk[..] != STREAM_IDENTIFIER[..] {
                return Err(FrameError::BadIdentifier);
            }
            self.is_known = true;
            return Ok(());
        }
        let Some((checksum, body)) = body.split_first_chunk::<CHECKSUM>() else {
            return Err(FrameError::BadSize);
        };
        let checksum = u32::from_le_bytes(*checksum);
        let room = self.length.saturating_sub(self.data.len());
        if kind == UNCOMPRESSED {
            if body.len() > room {
                return Err(FrameError::TooMuchData);
            }
            if masked_crc32c(body) != checksum {
                return Err(FrameError::BadChecksum);
            }
            self.data.extend_from_slice(body);
            return Ok(());
        }
        let data = match decompress(body, room.min(MOST_DATA)) {
            Ok(data) => data,
            Err(SnappyError::TooLong) => return Err(FrameError::TooMuchData),
            Err(error) => return Err(FrameError::BadData(error)),
        };
        if masked_crc32c(&data) != checksum {
            return Err(FrameError::BadChecksum);
        }
        self.data.extend_from_slice(&data);
        Ok(())
    }

    /// The data, once it is all there.
    pub fn finish(self) -> Result<Vec<u8>, FrameError> {
        if self.data.len() != self.length {
            return Err(FrameError::Truncated);
        }
        Ok(self.data)
    }
}

/// Reads a whole stream, which has to hold `length` bytes of data and end with them.
pub fn unframe(input: &[u8], length: usize) -> Result<Vec<u8>, FrameError> {
    let mut unframer = Unframer::new(length);
    let mut rest = input;
    while !rest.is_empty() && !unframer.is_done() {
        let size = unframer.missing().max(1).min(rest.len());
        let Some((bytes, after)) = rest.split_at_checked(size) else {
            return Err(FrameError::Truncated);
        };
        unframer.take(bytes)?;
        rest = after;
    }
    // No data at all may come with or without the first chunk.
    if !rest.is_empty() && (length > 0 || rest != &STREAM_IDENTIFIER[..]) {
        return Err(FrameError::TooMuchData);
    }
    unframer.finish()
}
