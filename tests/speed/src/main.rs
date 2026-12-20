// Measures the state transition on a made-up state as large as mainnet's:
//
//     speed [VALIDATORS]
//
// The validator with index i has the secret key i + 1, so that everyone's
// signatures can be made quickly. The block is as full as a block can be.

mod chain;

use std::env;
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

fn run(count: u64) -> Result<(), String> {
    let fault = |invalid: transition::Invalid| invalid.0.to_string();
    let s = chain::spec();
    let mut shared = Shared::new();
    let start = time("(making a state)", || chain::state(&s, count, &mut shared))?;
    let signed = time("(making a block)", || chain::block(&s, &start, &mut shared))?;

    let bytes = time("writing the state", || encode(&s, &start));
    println!("{:<52} {:>9} MB", "  its size", bytes.len() / 1_000_000);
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
    time("the last slot of an epoch", || step.process_slots(end)).map_err(fault)?;
    time("the state's root after that", || step.state_root());
    Ok(())
}

fn main() -> ExitCode {
    let count = match env::args().nth(1) {
        None => Ok(1_000_000),
        Some(text) => text.parse(),
    };
    let outcome = match count {
        Ok(count) if count >= 1000 => run(count),
        _ => Err("usage: speed [VALIDATORS], of which there are at least 1000".to_string()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
