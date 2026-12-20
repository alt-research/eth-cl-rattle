// Keeps a validator from signing two messages that contradict each other, for
// which it would be slashed, and reads and writes the file in which clients
// hand over what has been signed (EIP-3076).
//
// For each validator, only the newest slot and epochs are kept, and whatever
// isn't newer gets refused. That refuses a few messages which would be safe,
// but nobody signs those in practice.

mod file;
mod record;

pub use file::BadFile;
pub use record::{Danger, Protection, Pubkey, Root};

#[cfg(test)]
mod tests;
