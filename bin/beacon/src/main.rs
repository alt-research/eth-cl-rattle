// Looks at states of the beacon chain, and applies blocks to them.

mod commands;
mod files;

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
