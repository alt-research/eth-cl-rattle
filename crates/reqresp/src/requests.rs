// Requests as bytes. Each takes up a whole stream in its direction.

use crate::limits::request_limits;
use crate::messages::Request;
use crate::payload::{Malformed, PayloadReader, write_payload};
use crate::protocol::Protocol;
use snappy::STREAM_IDENTIFIER;
use types::Spec;

/// All that a request sends. Then the stream has to be closed for writing.
pub fn write_request(s: &Spec, request: &Request) -> Vec<u8> {
    let mut out = Vec::new();
    if has_payload(request.protocol()) {
        let mut data = Vec::new();
        request.write(s, &mut data);
        write_payload(&data, &mut out);
    }
    out
}

/// Asking for metadata or the latest updates of light clients sends nothing, not even a
/// length.
fn has_payload(protocol: Protocol) -> bool {
    !matches!(
        protocol,
        Protocol::MetaDataV2
            | Protocol::MetaDataV3
            | Protocol::MetaDataV4
            | Protocol::LightFinality
            | Protocol::LightOptimistic
    )
}

/// Reads a request as it comes in.
pub struct RequestReader {
    protocol: Protocol,
    /// Nothing for requests that send nothing.
    payload: Option<PayloadReader>,
    /// How many bytes came after the end.
    extra: usize,
}

impl RequestReader {
    /// `s` has the fork whose rules apply now.
    pub fn new(s: &Spec, protocol: Protocol) -> RequestReader {
        let payload = if has_payload(protocol) {
            Some(PayloadReader::new(request_limits(s, protocol)))
        } else {
            None
        };
        RequestReader {
            protocol,
            payload,
            extra: 0,
        }
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<(), Malformed> {
        let used = match &mut self.payload {
            Some(payload) => payload.feed(input)?,
            None => 0,
        };
        let rest = input.get(used..).unwrap_or(&[]);
        // An empty list may come with or without the start of a stream of frames, since
        // the specification doesn't say which.
        for byte in rest {
            if STREAM_IDENTIFIER.get(self.extra) != Some(byte) {
                return Err(Malformed::TooMuchData);
            }
            self.extra = self.extra.saturating_add(1);
        }
        Ok(())
    }

    /// Whether all of the request is there, so that `finish` can already be called.
    pub fn is_complete(&self) -> bool {
        match &self.payload {
            Some(payload) => payload.is_done(),
            None => true,
        }
    }

    /// The request, once the other side has closed the stream or all of it is there.
    pub fn finish(self, s: &Spec) -> Result<Request, Malformed> {
        let data = match self.payload {
            Some(payload) => payload.finish()?,
            None => Vec::new(),
        };
        if self.extra > 0 && !(data.is_empty() && has_payload(self.protocol)) {
            return Err(Malformed::TooMuchData);
        }
        Request::read(s, self.protocol, &data).map_err(Malformed::BadData)
    }
}
