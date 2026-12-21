// Looks at states of the beacon chain, and applies blocks to them.

mod commands;
mod connection;
mod execution;
mod files;
mod node;
mod source;

/// The time. `never_panics.rt` has this with calls that Rust's library doesn't
/// have.
mod clock {
    use std::time::{Duration, UNIX_EPOCH};

    pub fn pause(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    /// Seconds since 1970, or zero if Linux doesn't say.
    pub fn seconds() -> u64 {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time.as_secs(),
            Err(_) => 0,
        }
    }
}

/// Rattle's library has this function, with a contract. Rust's doesn't, so this
/// stands in for it in Cargo's builds.
mod threads {
    use std::panic::resume_unwind;
    use std::thread::scope;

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
}

use std::process::ExitCode;

fn main() -> ExitCode {
    commands::main()
}
