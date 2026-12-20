// A map from keys to values that never panics.

mod map;

pub use map::{Key, Set, Table};

#[cfg(test)]
mod tests;
