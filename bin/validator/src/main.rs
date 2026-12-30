// A validator client. It has the keys, and does what they have to do through the Beacon API
// of any node.

// First, since others use its macro.
#[macro_use]
mod keys;
mod aggregating;
mod board;
mod commands;
mod connection;
mod counter;
mod distributed;
mod exits;
mod files;
mod keeper;
mod keymanager;
mod listening;
mod making;
mod nodes;
mod payload_committee;
mod planning;
mod proposing;
mod registering;
mod running;
mod secure;
mod sync_committee;
mod voting;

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
    pub fn now() -> u64 {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time.as_millis() as u64,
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

/// Rust's library has this as a method of `File`, and Rattle's doesn't.
mod disk {
    use std::fs::File;
    use std::io;

    /// Waits until all of a file, or the names in a folder, are on the disk.
    pub fn sync(file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

use std::process::ExitCode;

fn main() -> ExitCode {
    commands::main()
}
