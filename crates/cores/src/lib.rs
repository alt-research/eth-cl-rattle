// Work that is shared out among the machine's cores: for now the hash trees of a state's
// long lists, the first time that its root is taken.

mod trees;

pub use trees::{FEWEST_CHUNKS, refresh_state};

/// Rattle's library has this function, with a contract. Rust's doesn't, so this stands in
/// for it in Cargo's builds, as in `bin/beacon`.
mod threads {
    use std::panic::resume_unwind;
    use std::thread::scope;

    /// Runs `first` on a new thread and `second` on this one, and waits for both.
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

#[cfg(test)]
mod tests;
