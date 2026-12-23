// Payloads from builders up to Fulu, through the builder API that MEV-Boost speaks: the
// registrations of validators, the requests and their answers as bytes, the checks of a bid,
// the choice between a builder's payload and the node's own, and when to stop asking
// builders. Blinded blocks are made in `produce`. From Gloas on, a proposer asks builders
// for bids of the chain's kind, as `direct` says.
//
// Nothing here has a clock or opens a connection. The program that uses this crate does that.

mod bids;
mod breaker;
mod direct;
mod registry;
mod relay;
mod wei;

pub use bids::{
    Choice, DOMAIN_APPLICATION_BUILDER, Expected, builder_root, check_bid, choose,
    gas_limit_towards, is_registration_signed,
};
pub use breaker::{Breaker, Slot};
pub use direct::{
    BID_MS, BuilderUrl, auth_data_of, auth_root, beats_local, bid_total, ipv6_groups, ipv6_text,
    is_public_v4, is_public_v6, read_direct_bid, read_taken, weight,
};
pub use registry::{MOST_REGISTRATIONS, Registry};
pub use relay::{
    Answer, PORT, Relay, Revealed, read_accepted, read_bid, read_registered, read_revealed,
    read_status,
};
pub use wei::{Wei, prefers_local};

#[cfg(test)]
mod tests;
