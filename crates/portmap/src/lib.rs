// Port mapping: asks the router of a home network to pass connections from outside on to
// this node, with UPnP IGD or with NAT-PMP (RFC 6886). Here are the messages and what the
// answers say. The sockets and the times are in `bin/beacon`.
//
// The router is trusted no more than another node. Answers are read with limits on their
// sizes, and only `http://` addresses with the router's own IPv4 address are followed, so
// that nothing is looked up and no other host is asked.

mod address;
pub mod igd;
mod lease;
pub mod pmp;
mod route;
pub mod ssdp;
pub mod xml;

pub use address::{Place, ipv4_text, is_local, is_public, read_ipv4};
pub use igd::{Protocol, Service};
pub use lease::{renewal, retry};
pub use route::default_gateway;

#[cfg(test)]
mod tests;
