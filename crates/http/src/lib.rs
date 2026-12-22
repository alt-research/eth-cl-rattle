// The client's side of HTTP/1.1, as far as the Engine API and the Beacon API need it.
// Nothing here opens a connection: the program that uses this crate does that.

mod request;
mod response;

pub use request::{Address, HTTPS_PORT, Tls, get, host_name, post, post_to};
pub use response::Response;

#[cfg(test)]
mod tests;
