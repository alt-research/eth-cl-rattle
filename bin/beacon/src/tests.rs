// The program's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

mod answers;
mod archive;
mod arrival;
mod backfill;
mod beside;
mod bids;
mod blinding;
mod bodies;
mod builders;
mod calls;
mod desk;
mod direct;
mod epochs;
mod events;
mod execution;
mod explorer;
mod fill;
mod gloas;
mod join;
mod keys;
mod late;
mod light;
mod mapping;
mod network;
mod news;
mod older;
mod older_columns;
mod others;
mod packing;
mod pause;
mod payloads;
mod pipe;
mod prover;
mod proving;
mod prune;
mod queue;
mod reception;
mod restart;
mod resting;
mod room;
mod secure;
mod serve;
mod slashing;
mod state_diff;
mod states;
mod trusted;
mod turns;
mod version;
mod waiting;

use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};

/// A port of 127.0.0.1 on which nothing listens. The system gives ports from 32768 on to
/// connections, and could give one of those away before the test listens on it. So this one is
/// below them, and no other test of this program gets the same.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        // Programs that run at the same time start at different places.
        let start = (std::process::id() as u16).wrapping_mul(331);
        let port = 10_000 + start.wrapping_add(step) % 22_000;
        let at = ("127.0.0.1", port);
        if TcpListener::bind(at).is_ok() && UdpSocket::bind(at).is_ok() {
            return port;
        }
    }
}
