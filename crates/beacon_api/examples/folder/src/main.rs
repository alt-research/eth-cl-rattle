// A node that knows only what is in a folder, to try the Beacon API with.
//
//     folder FOLDER [ADDRESS]
//
// FOLDER has the network's `config.yaml`, and in `blocks`, `states` and
// `envelopes` any SSZ files, such as another node gives them. With
// `identity.json`, the answer of another node to `node/identity`, this one says
// the same. ADDRESS is 127.0.0.1:5052 if there is none.

mod chain;
mod samples;
mod server;

/// The time. `never_panics.rt` has this with calls that Rust's library doesn't
/// have.
mod clock {
    use std::time::{Duration, UNIX_EPOCH};

    /// Waits a moment for something to do.
    pub fn pause() {
        std::thread::sleep(Duration::from_millis(5));
    }

    /// Seconds since 1970, or zero if Linux doesn't say.
    pub fn seconds() -> u64 {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time.as_secs(),
            Err(_) => 0,
        }
    }
}

use std::process::ExitCode;

fn main() -> ExitCode {
    server::main()
}
