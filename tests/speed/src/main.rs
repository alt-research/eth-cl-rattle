// Measures the state transition on a made-up state as large as mainnet's:
//
//     speed [VALIDATORS [FOLDER]]
//
// With a folder, it also writes there the state, the block, and the states one
// slot before the end of the epoch and after it, as SSZ files, so that other
// programs can be measured on the same input and their results compared.
//
// The validator with index i has the secret key i + 1, so that everyone's
// signatures can be made quickly. The block is as full as a block can be.

mod chain;

use std::env;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;
use transition::{Shared, Step};
use types::{BeaconState, Ssz, encode};

fn time<T>(name: &str, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = work();
    println!("{name:<52} {:>9} ms", start.elapsed().as_millis());
    result
}

fn write(folder: Option<&str>, name: &str, bytes: &[u8]) -> Result<(), String> {
    match folder {
        None => Ok(()),
        Some(folder) => {
            let path = format!("{folder}/{name}");
            fs::write(&path, bytes).map_err(|error| format!("{path}: {error}"))
        }
    }
}

fn run(count: u64, folder: Option<&str>) -> Result<(), String> {
    let fault = |invalid: transition::Invalid| invalid.0.to_string();
    let s = chain::spec();
    let mut shared = Shared::new();
    let start = time("(making a state)", || chain::state(&s, count, &mut shared))?;
    let signed = time("(making a block)", || chain::block(&s, &start, &mut shared))?;

    let bytes = time("writing the state", || encode(&s, &start));
    println!("{:<52} {:>9} MB", "  its size", bytes.len() / 1_000_000);
    write(folder, "state.ssz", &bytes)?;
    write(folder, "block.ssz", &encode(&s, &signed))?;
    let state = time("reading the state", || BeaconState::read(&s, &bytes))
        .map_err(|fault| fault.name().to_string())?;
    drop(bytes);
    let mut state = state;

    // Nothing is known about this state yet.
    let mut shared = Shared::new();
    time("the root of the whole state", || {
        Step::new(&s, &mut state, &mut shared).state_root()
    });
    for name in [
        "the first block, with all keys to decompress",
        "another block",
    ] {
        let mut after = state.clone();
        let mut step = Step::new(&s, &mut after, &mut shared);
        time(name, || step.apply(&signed)).map_err(fault)?;
    }
    let mut step = Step::new(&s, &mut state, &mut shared);
    let slot = step.state.slot;
    let end = slot - slot % s.slots_per_epoch + s.slots_per_epoch;
    time("a slot without a block", || step.process_slots(slot + 1)).map_err(fault)?;
    step.process_slots(end - 1).map_err(fault)?;
    if folder.is_some() {
        write(folder, "before_epoch.ssz", &encode(&s, &*step.state))?;
    }
    time("the last slot of an epoch", || step.process_slots(end)).map_err(fault)?;
    time("the state's root after that", || step.state_root());
    if folder.is_some() {
        write(folder, "after_epoch.ssz", &encode(&s, &*step.state))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let count = match env::args().nth(1) {
        None => Ok(1_000_000),
        Some(text) => text.parse(),
    };
    let folder = env::args().nth(2);
    let outcome = match count {
        Ok(count) if count >= 1000 => run(count, folder.as_deref()),
        _ => {
            Err("usage: speed [VALIDATORS [FOLDER]], of which there are at least 1000".to_string())
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
