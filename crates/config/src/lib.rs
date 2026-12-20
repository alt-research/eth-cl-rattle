// Reading a network's configuration file, `config.yaml`.

mod file;

pub use file::{configure, fixed, member, number, read, wide_number};

#[cfg(test)]
mod tests;
