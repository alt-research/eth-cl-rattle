// Bodies that come in chunks (RFC 9112, section 7.1), as proxies send them that pass a body
// on while it comes, such as the middleware of distributed validators.

use crate::request::Bad;

/// The longest line before a chunk's data: its length, and extensions, which mean nothing here.
const MOST_LINE: usize = 4 << 10;
/// The most bytes of the trailers, the headers after the last chunk.
const MOST_TRAILERS: usize = 16 << 10;

/// How far a body in chunks has come.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Chunked {
    /// More bytes are needed.
    More,
    /// The body, and how many bytes its chunks and trailers took.
    Done { body: Vec<u8>, used: usize },
}

/// Where the line that begins at a place ends, before its CRLF. A line may be no longer than so.
fn line_end(bytes: &[u8], from: usize, most: usize) -> Result<Option<usize>, Bad> {
    let last = bytes.len().min(from.saturating_add(most));
    for at in from..last {
        if bytes.get(at..at.saturating_add(2)) == Some(b"\r\n") {
            return Ok(Some(at));
        }
    }
    if bytes.len().saturating_sub(from) > most {
        return Err((400, "a line of the chunks is too long"));
    }
    Ok(None)
}

/// The length of a chunk, from the hexadecimal digits that begin its line. Readers that took
/// other digits could disagree about where a chunk ends, so only these count.
fn chunk_length(line: &[u8]) -> Option<usize> {
    let mut digits = line;
    for (at, byte) in line.iter().enumerate() {
        if *byte == b';' || *byte == b' ' || *byte == b'\t' {
            digits = line.get(..at)?;
            break;
        }
    }
    if digits.is_empty() || digits.len() > 15 {
        return None;
    }
    let mut length: u64 = 0;
    for byte in digits {
        let digit = (*byte as char).to_digit(16)?;
        length = length.checked_mul(16)?.checked_add(digit as u64)?;
    }
    usize::try_from(length).ok()
}

/// Where the trailers that begin at a place end, after their empty line.
fn trailers_end(bytes: &[u8], from: usize) -> Result<Option<usize>, Bad> {
    let mut at = from;
    // Each line takes two bytes at least.
    for _ in 0..=bytes.len() {
        let Some(end) = line_end(bytes, at, MOST_TRAILERS)? else {
            return Ok(None);
        };
        let next = end.saturating_add(2);
        if end == at {
            return Ok(Some(next));
        }
        if next.saturating_sub(from) > MOST_TRAILERS {
            return Err((431, "the trailers are too long"));
        }
        at = next;
    }
    Ok(None)
}

/// How far a body in chunks has been read: the data of the chunks so far, and where the
/// next chunk begins. So each byte is read once, however slowly the chunks come, and what
/// they took is no longer kept.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Progress {
    body: Vec<u8>,
    at: usize,
}

impl Progress {
    /// How many bytes at the start were read, which the bytes needn't keep any more. The
    /// next ones that are handed over begin after them.
    pub(crate) fn take_read(&mut self) -> usize {
        std::mem::take(&mut self.at)
    }

    /// How long the body is so far.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.body.len()
    }
}

/// Reads a body in chunks from the bytes that have come so far, which begin with it. The body
/// may be no longer than so.
pub(crate) fn unchunk(bytes: &[u8], most: usize) -> Result<Chunked, Bad> {
    unchunk_more(bytes, most, &mut Progress::default())
}

/// The same, going on from where `progress` has come in these bytes.
pub(crate) fn unchunk_more(
    bytes: &[u8],
    most: usize,
    progress: &mut Progress,
) -> Result<Chunked, Bad> {
    // Each chunk takes three bytes at least.
    for _ in 0..=bytes.len() {
        let at = progress.at;
        let Some(end) = line_end(bytes, at, MOST_LINE)? else {
            return Ok(Chunked::More);
        };
        let Some(length) = bytes.get(at..end).and_then(chunk_length) else {
            return Err((400, "the length of a chunk isn't a number"));
        };
        let data = end.saturating_add(2);
        if length == 0 {
            let Some(used) = trailers_end(bytes, data)? else {
                return Ok(Chunked::More);
            };
            progress.at = 0;
            let body = std::mem::take(&mut progress.body);
            return Ok(Chunked::Done { body, used });
        }
        if length > most.saturating_sub(progress.body.len()) {
            return Err((413, "the body is too long"));
        }
        let data_end = data.saturating_add(length);
        match bytes.get(data_end..data_end.saturating_add(2)) {
            None => return Ok(Chunked::More),
            Some(b"\r\n") => {}
            Some(_) => return Err((400, "a chunk doesn't end where its length says")),
        }
        progress
            .body
            .extend_from_slice(bytes.get(data..data_end).unwrap_or(&[]));
        progress.at = data_end.saturating_add(2);
    }
    Ok(Chunked::More)
}
