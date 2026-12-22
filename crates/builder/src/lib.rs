// Payloads from builders up to Fulu, through the builder API that MEV-Boost speaks: the
// registrations of validators, the requests and their answers as bytes, the checks of a bid,
// the choice between a builder's payload and the node's own, and when to stop asking
// builders. Blinded blocks are made in `produce`.
//
// Nothing here has a clock or opens a connection. The program that uses this crate does that.

mod bids;
mod breaker;
mod registry;
mod relay;
mod wei;

pub use bids::{
    Choice, DOMAIN_APPLICATION_BUILDER, Expected, builder_root, check_bid, choose,
    gas_limit_towards, is_registration_signed,
};
pub use breaker::{Breaker, Slot};
pub use registry::{MOST_REGISTRATIONS, Registry};
pub use relay::{
    Answer, PORT, Relay, Revealed, read_accepted, read_bid, read_registered, read_revealed,
    read_status,
};
pub use wei::{Wei, prefers_local};

#[cfg(test)]
mod tests;
