// The consensus layer's side of the Engine API: what it sends to an execution
// client, and how it reads the answers. Nothing here opens a connection: the
// program that uses this crate does that.

mod answers;
mod calls;
mod http;
mod payloads;
mod token;

pub use answers::{
    EngineError, PayloadStatus, Status, read_forkchoice_status, read_payload_status,
};
pub use calls::{exchange_capabilities, forkchoice_updated, new_payload, new_payload_version};
pub use http::{Address, Reading, post, read_response};
pub use payloads::{read_new_payload, read_payload, read_requests};
pub use token::token;

#[cfg(test)]
mod tests;
