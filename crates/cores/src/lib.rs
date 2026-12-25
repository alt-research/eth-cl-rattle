// Work that is shared out among the machine's cores: the hash trees of a state's long lists,
// the first time that its root is taken, and the checks of a block's signatures.

mod checks;
mod epochs;
mod trees;

pub use checks::{FEWEST_KEYS, FEWEST_SETS, are_signed, check_block, find_places, sums_of};
pub use epochs::start_epoch;
pub use trees::{HASHES_TO_START, refresh_state};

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

/// The lock of Rattle's library, for Cargo's builds, as in `bin/beacon`: it can't fail.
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

#[cfg(test)]
mod tests;
