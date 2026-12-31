// A node's database: a folder in which each record is a file. `store` says what is in it
// and in which order it is written. This does the reading and the writing.

mod database;
mod folder;
mod whole;

pub use database::{Database, Restart};
pub use folder::{Blind, Files, Folder, Whole};
pub use whole::{sync_above, sync_folder, write_whole};

/// Rust's library has this as a method of `File`, and Rattle's doesn't. So
/// `never_panics.rt` has another one.
mod disk {
    use std::fs::File;
    use std::io;

    /// Waits until all of a file, or the names in a folder, are on the disk.
    pub fn sync(file: &File) -> io::Result<()> {
        #[cfg(test)]
        crate::tests::note(file);
        file.sync_all()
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
