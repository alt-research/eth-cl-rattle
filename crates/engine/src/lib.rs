// The consensus layer's side of the Engine API: what it sends to an execution
// client, and how it reads the answers. Nothing here opens a connection: the
// program that uses this crate does that.

mod answers;
mod blobs;
mod bodies;
mod built;
mod calls;
mod payloads;
mod token;
mod version;

pub use answers::{
    EngineError, ForkchoiceAnswer, PayloadStatus, Status, read_forkchoice_answer,
    read_forkchoice_status, read_payload_status,
};
pub use blobs::{GET_BLOBS, get_blobs, read_blobs};
pub use bodies::{
    Body, GET_BODIES, GET_BODIES_V3, GET_RANGE_V3, MOST_BODIES, bodies_method, get_bodies,
    get_bodies_by_range, get_bodies_for, read_bodies, read_bodies_by_range,
};
pub use built::{BlobsBundle, BuiltPayload, read_built_payload};
pub use calls::{
    CustodyColumns, Forkchoice, PayloadAttributes, PayloadId, custody_columns,
    exchange_capabilities, forkchoice_call, forkchoice_updated, forkchoice_updated_with,
    get_payload, get_payload_version, get_payload_version_for, new_payload, new_payload_version,
    new_payload_version_for,
};
pub use payloads::{read_new_payload, read_payload, read_requests};
pub use token::token;
pub use version::{ClientVersion, get_client_version, read_client_version};

#[cfg(test)]
mod tests;
