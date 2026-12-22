// A node's database: a folder in which each record is a file. `store` says what is in it
// and in which order it is written. This does the reading and the writing.

mod database;
mod folder;

pub use database::{Database, Restart};
pub use folder::{Files, Folder};

/// Rust's library has this as a method of `File`, and Rattle's doesn't. So
/// `never_panics.rt` has another one.
mod disk {
    use std::fs::File;
    use std::io;

    /// Waits until all of a file, or the names in a folder, are on the disk.
    pub fn sync(file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

#[cfg(test)]
mod tests;
