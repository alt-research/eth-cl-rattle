// Looks at states of the beacon chain, and applies blocks to them.

mod commands;
mod files;

use std::process::ExitCode;

fn main() -> ExitCode {
    commands::main()
}
