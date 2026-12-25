// Measures the state transition on a made-up state as large as mainnet's:
//
//     speed [VALIDATORS [FOLDER]]
//     speed keep CONFIG STATE BLOCK...
//     speed apart THREADS CONFIG STATE BLOCK...
//     speed root CONFIG STATE
//     speed light CONFIG STATE BLOCK...
//     speed client CONFIG FOLDER
//     speed xmss [SIGNATURES]
//     speed vrf
//
// With a folder, it also writes these there as SSZ files, so that other programs
// can be measured on the same input and their results compared: the state, the
// state one slot before it, the two blocks, and the states one slot before the
// end of the epoch and after it.
//
// With `keep`, it applies saved blocks of a network instead and keeps all states, which
// shows how much memory each takes. With `apart`, it applies them one after the other as a node
// does, and measures the checks of their signatures and of the state's root, on so many threads,
// apart from the rest. With `root`, it takes the root of a saved state that it
// knows nothing about yet, on one thread and then on all, three times each. With `light`, it applies them one after the other and
// measures what a full node does for light clients after each. With `client`, the light
// client follows what a node said, as `client.rs` explains. With `xmss`, it measures the keys and
// signatures of validators from Izar on, and `vrf` their trees of secrets, as `post_quantum.rs`
// explains.
//
// The validator with index i has the secret key i + 1, so that everyone's
// signatures can be made quickly. The block is as full as a block can be.

mod chain;
mod client;
mod keep;
mod light;
mod post_quantum;

use std::env;
use std::fs;
use std::process::ExitCode;
use std::thread::available_parallelism;
use std::time::Instant;
use transition::{Shared, Step};
use types::{BeaconState, Ssz, encode};

fn time<T>(name: &str, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = work();
    let hundredths = start.elapsed().as_micros() / 10;
    let taken = format!("{}.{:02}", hundredths / 100, hundredths % 100);
    println!("{name:<52} {taken:>9} ms");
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
    let before = time("(making a state)", || chain::state(&s, count, &mut shared))?;
    write(folder, "state_before.ssz", &encode(&s, &before))?;
    let start = chain::next_slot(&s, &before, &mut shared)?;
    drop(before);
    let signed = time("(making a block)", || {
        chain::block(&s, &start, &mut shared, 0)
    })?;
    let partial = time("(making a block that some didn't sign)", || {
        chain::block(&s, &start, &mut shared, 100)
    })?;

    let bytes = time("writing the state", || encode(&s, &start));
    println!("{:<52} {:>9} MB", "  its size", bytes.len() / 1_000_000);
    write(folder, "state.ssz", &bytes)?;
    write(folder, "block.ssz", &encode(&s, &signed))?;
    write(folder, "block_partial.ssz", &encode(&s, &partial))?;
    let state = time("reading the state", || BeaconState::read(&s, &bytes))
        .map_err(|fault| fault.name().to_string())?;
    drop(bytes);
    let mut state = state;

    // Nothing is known about this state yet. Its lists' trees are made on all threads that
    // this program may use, as `beacon` does with a state that it read.
    let mut shared = Shared::new();
    let threads = match available_parallelism() {
        Ok(threads) => threads.get(),
        Err(_) => 1,
    };
    println!("{:<52} {threads:>9}", "  (threads for it)");
    time("the root of the whole state", || {
        cores::refresh_state(&s, &mut state, threads);
        Step::new(&s, &mut state, &mut shared).state_root()
    });
    let blocks = [
        ("the first block, with all keys to decompress", &signed),
        ("a block with committees that are new", &signed),
        ("a block with committees seen before", &signed),
        ("the same, where one in a hundred didn't sign", &partial),
    ];
    for (i, (name, block)) in blocks.into_iter().enumerate() {
        if i == 1 {
            shared.forget_key_sums();
        }
        let mut after = state.clone();
        let mut step = Step::new(&s, &mut after, &mut shared);
        time(name, || step.apply(block)).map_err(fault)?;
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

/// The root of a saved state, as `beacon` takes it for a state that it read: first on one
/// thread, then on all that this program may use. Each time, it starts from a copy of the
/// state with no trees.
fn root(arguments: &[String]) -> Result<(), String> {
    let [config, path] = arguments else {
        return Err("root needs a config.yaml and a state".to_string());
    };
    let text = fs::read(config).map_err(|error| format!("{config}: {error}"))?;
    let spec = config::read(&text).map_err(|error| format!("{config}: {error}"))?;
    let (s, state): (types::Spec, BeaconState) = keep::read(&spec, path, 8 + 32)?;
    let all = match available_parallelism() {
        Ok(threads) => threads.get(),
        Err(_) => 1,
    };
    println!("{:<52} {:>9}", "  (fork)", format!("{:?}", s.fork));
    println!("{:<52} {:>9}", "  (validators)", state.validators.len());
    for (name, threads) in [
        ("its root on one thread", 1),
        ("its root on all threads", all),
    ] {
        println!("{:<52} {threads:>9}", "  (threads for it)");
        for _ in 0..3 {
            let mut copy = state.clone();
            let mut shared = Shared::new();
            let found = time(name, || {
                cores::refresh_state(&s, &mut copy, threads);
                Step::new(&s, &mut copy, &mut shared).state_root()
            });
            let mut text = String::from("  0x");
            for byte in found {
                text.push_str(&format!("{byte:02x}"));
            }
            println!("{text}");
        }
    }
    Ok(())
}

const USAGE: &str = "usage: speed [VALIDATORS [FOLDER]], of which there are at least 1000
       speed keep CONFIG STATE BLOCK...
       speed root CONFIG STATE
       speed light CONFIG STATE BLOCK...
       speed client CONFIG FOLDER
       speed xmss [SIGNATURES]
       speed vrf";

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let count = match arguments.first() {
        None => Ok(1_000_000),
        Some(text) => text.parse(),
    };
    let outcome = match count {
        Ok(count) if count >= 1000 => run(count, arguments.get(1).map(String::as_str)),
        Err(_) if arguments[0] == "keep" => keep::run(&arguments[1..]),
        Err(_) if arguments[0] == "apart" => keep::run_apart(&arguments[1..]),
        Err(_) if arguments[0] == "root" => root(&arguments[1..]),
        Err(_) if arguments[0] == "light" => light::run(&arguments[1..]),
        Err(_) if arguments[0] == "client" => client::run(&arguments[1..]),
        Err(_) if arguments[0] == "xmss" => post_quantum::run(&arguments[1..]),
        Err(_) if arguments[0] == "vrf" => post_quantum::run_vrf(),
        _ => Err(USAGE.to_string()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
