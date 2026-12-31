// Looks at states of the beacon chain, and applies blocks to them.

mod apart;
mod api;
mod archive;
mod backfill;
mod beside;
mod blinding;
mod bodies;
mod builders;
mod chain;
mod commands;
mod connection;
mod desk;
mod direct;
mod execution;
mod executor;
mod explorer;
mod fetcher;
mod files;
mod follow;
mod genesis;
mod join;
mod keys;
mod light;
mod network;
mod news;
mod node;
mod older;
mod packing;
mod pipe;
mod prover;
mod proving;
mod queue;
mod reception;
mod reviving;
mod saver;
mod secure;
mod serve;
mod server;
mod slashing;
mod source;
mod splitter;
mod state_diff;
mod states;
mod telling;
mod trusted;
mod turns;
mod validating;
mod votes;
mod writer;

#[cfg(test)]
mod tests;

#[path = "../../version.rs"]
mod version;
use version::version;

/// The time. `never_panics.rt` has this with calls that Rust's library doesn't
/// have.
mod clock {
    use std::time::{Duration, UNIX_EPOCH};

    pub fn pause(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    /// Milliseconds since 1970, or zero if Linux doesn't say.
    pub fn milliseconds() -> u64 {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time.as_millis() as u64,
            Err(_) => 0,
        }
    }

    /// Microseconds since 1970, or zero if Linux doesn't say.
    pub fn microseconds() -> u64 {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time.as_micros() as u64,
            Err(_) => 0,
        }
    }

    /// Seconds since 1970, or zero if Linux doesn't say.
    pub fn seconds() -> u64 {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time.as_secs(),
            Err(_) => 0,
        }
    }
}

/// Rattle's library has these functions, with contracts. Rust's doesn't, so these
/// stand in for them in Cargo's builds.
mod threads {
    use std::panic::resume_unwind;
    use std::thread::{Builder, scope};

    /// Runs `first` on a new thread and `second` on this one, and waits for
    /// both.
    pub fn both<A: Send, B>(
        first: impl FnOnce() -> A + Send,
        second: impl FnOnce() -> B,
    ) -> (A, B) {
        scope(|scope| {
            let first = scope.spawn(first);
            let b = second();
            match first.join() {
                Ok(a) => (a, b),
                Err(panic) => resume_unwind(panic),
            }
        })
    }

    /// Runs `work` on a new thread that nobody waits for. Rattle's library ends the program
    /// if no thread can be started, and this drops the work then.
    pub fn detach(work: impl FnOnce() + Send + 'static) {
        let _ = Builder::new().spawn(work);
    }
}

/// Rattle's allocator can be told to give freed memory back. Rust's library can't tell that to
/// the allocator of the system.
mod memory {
    pub fn release_kept() {}
}

/// Rattle's library can wait for signals, and Rust's can't. So Cargo's builds never wait
/// for one, and end at once on SIGINT or SIGTERM, as they always did.
mod signals {
    #[allow(dead_code)]
    pub struct Watch;

    pub fn watch() -> Option<Watch> {
        None
    }

    impl Watch {
        pub fn wait(&self) -> Option<&'static str> {
            None
        }
    }
}

/// The options of sockets of `never_panics.rt`, for Cargo's builds. Rust's library can't
/// read IPV6_V6ONLY of a socket of UDP, so this is Linux's default for sockets that don't
/// set it, as no socket here does. Other systems take both families by default.
mod sockets {
    use std::net::{TcpListener, UdpSocket};

    fn is_v6_only() -> Option<bool> {
        match std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only") {
            Ok(text) => Some(text.trim() != "0"),
            Err(_) => Some(false),
        }
    }

    pub fn udp_is_v6_only(_: &UdpSocket) -> Option<bool> {
        is_v6_only()
    }

    pub fn tcp_is_v6_only(_: &TcpListener) -> Option<bool> {
        is_v6_only()
    }

    /// Rust's library can't set SO_RCVBUF, so Cargo's builds keep Linux's default.
    pub fn enlarge(_: &UdpSocket, _: u32) -> Option<u32> {
        None
    }
}

/// The lock of Rattle's library, for Cargo's builds: it can't fail.
mod locks {
    use std::sync::{self, MutexGuard};

    pub struct Mutex<T>(sync::Mutex<T>);

    impl<T> Mutex<T> {
        pub fn new(value: T) -> Mutex<T> {
            Mutex(sync::Mutex::new(value))
        }

        pub fn lock(&self) -> MutexGuard<'_, T> {
            match self.0.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            }
        }
    }
}

use std::process::ExitCode;

fn main() -> ExitCode {
    commands::main()
}
