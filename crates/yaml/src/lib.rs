// Reading the part of YAML that network configurations and the official test
// vectors use: blocks, flows, quotes and comments. There are no anchors, tags,
// or multi-line literals.

mod read;

pub use read::{YamlError, parse};

#[cfg(test)]
mod tests;
