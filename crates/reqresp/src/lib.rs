// Requests to other nodes and their answers, as the bytes on a libp2p stream. Whoever
// owns the streams passes on what comes in, and sends what this crate writes.
//
// A request is a length and the data in Snappy's frames. An answer is a row of chunks:
// each has a byte that says whether it went well, mostly the digest of the fork that its
// data is from, and then the same as a request.

mod answers;
mod limiter;
mod limits;
mod messages;
mod payload;
mod protocol;
mod requests;

pub use answers::{AnswerReader, Chunk, Code, write_answer, write_error, write_framed};
pub use limiter::{Limiter, quota};
pub use limits::{Limits, answer_limits, request_limits};
pub use messages::{
    Answer, BlobIds, BlocksByHead, BlocksByRange, BlocksByRoot, ColumnIds, ColumnsByRange,
    LightUpdatesByRange, MOST_LIGHT_UPDATES, MetaDataV2, MetaDataV3, MetaDataV4, PayloadsByRoot,
    Request, SlotRange, StatusV1, StatusV2, goodbye,
};
pub use payload::Malformed;
pub use protocol::{PROTOCOLS, Protocol};
pub use requests::{RequestReader, write_request};
