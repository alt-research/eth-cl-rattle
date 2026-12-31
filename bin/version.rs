// Cargo builds can target a different system from the build host. The proof builds
// declare their only target in never_panics.rt.
use std::env::consts::{ARCH, OS};
use std::sync::LazyLock;

pub fn version() -> &'static str {
    static NAME: LazyLock<String> =
        LazyLock::new(|| format!("eth-cl-rattle/v{}/{ARCH}-{OS}", env!("CARGO_PKG_VERSION")));
    &NAME
}
