// The commands of `beacon`.

use crate::files::{self, read_block, read_state};
use json::to_hex;
use payload_hash::block_hash;
use std::env;
use std::io::{Write, stderr, stdout};
use std::process::ExitCode;
use transition::{Shared, Step};
use types::{BeaconState, Fork, SignedBeaconBlock, Spec, Ssz, encode};

const USAGE: &str = "usage: beacon state [--config FILE] STATE
       beacon blocks [--config FILE] [--out FILE] STATE BLOCK...
       beacon diff [--config FILE] STATE STATE

`state` says what a state holds. `blocks` applies blocks in order to the state
before them, and checks each one, but not what its transactions do. It stops at
the first that isn't valid. --out gets the state after the last one. `diff` says
where two states differ.

States and blocks are SSZ files, as the Beacon API gives them. Files that end in
.ssz_snappy are compressed. Without --config, they are of mainnet.";

/// How many slots in a row can be without a block: about two weeks on mainnet.
const MOST_SLOTS: u64 = 100_000;

struct Options {
    command: String,
    spec: Spec,
    out: Option<String>,
    paths: Vec<String>,
}

/// Prints a text. Unlike `println!`, this doesn't panic if nobody reads it.
fn print(text: &str) -> Result<(), String> {
    match stdout().write_all(text.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) => Err(format!("can't print: {error}")),
    }
}

fn arguments() -> Result<Vec<String>, String> {
    let mut texts = Vec::new();
    for argument in env::args_os().skip(1) {
        match argument.into_string() {
            Ok(text) => texts.push(text),
            Err(_) => return Err("an argument isn't Unicode".to_string()),
        }
    }
    Ok(texts)
}

fn options() -> Result<Options, String> {
    let mut options = Options {
        command: String::new(),
        spec: Spec::mainnet(Fork::Phase0),
        out: None,
        paths: Vec::new(),
    };
    let mut arguments = arguments()?.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == "--config" || argument == "--out" {
            let Some(path) = arguments.next() else {
                return Err(format!("{argument} needs a file"));
            };
            if argument == "--out" {
                options.out = Some(path);
            } else {
                let text = files::read(&path)?;
                options.spec = config::read(&text).map_err(|error| format!("{path}: {error}"))?;
            }
        } else if argument.starts_with("--") {
            return Err(format!("there is no option {argument}"));
        } else if options.command.is_empty() {
            options.command = argument;
        } else {
            options.paths.push(argument);
        }
    }
    Ok(options)
}

fn run() -> Result<bool, String> {
    let options = options()?;
    match options.command.as_str() {
        "state" => state(&options),
        "blocks" => blocks(&options),
        "diff" => diff(&options),
        "" => Err(USAGE.to_string()),
        other => Err(format!("there is no command {other}\n\n{USAGE}")),
    }
}

/// Does what the arguments say.
pub fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            // If this fails as well, there is nobody to tell.
            let _ = stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::FAILURE
        }
    }
}

fn state(options: &Options) -> Result<bool, String> {
    if options.paths.is_empty() {
        return Err("no state is given".to_string());
    }
    for path in &options.paths {
        let (s, mut state) = read_state(&options.spec, path)?;
        print(&describe(&s, &mut state))?;
    }
    Ok(true)
}

fn describe(s: &Spec, state: &mut BeaconState) -> String {
    let mut shared = Shared::new();
    let mut step = Step::new(s, state, &mut shared);
    let root = to_hex(&step.state_root());
    let epoch = step.current_epoch();
    let active = step.active_indices(epoch).len();
    let ether = step.total_active_balance() / 1_000_000_000;
    let state = &*step.state;
    let fork = s.fork.name();
    let mut text = format!("root        {root}\n");
    text += &format!("slot        {} (epoch {epoch}, {fork})\n", state.slot);
    text += &format!(
        "validators  {} ({active} active, with {ether} ETH)\n",
        state.validators.len()
    );
    if s.has(Fork::Gloas) {
        text += &format!("builders    {}\n", state.builders.len());
    }
    for (name, checkpoint) in [
        ("justified  ", &state.current_justified_checkpoint),
        ("finalized  ", &state.finalized_checkpoint),
    ] {
        let root = to_hex(&checkpoint.root);
        text += &format!("{name} epoch {}, {root}\n", checkpoint.epoch);
    }
    text
}

fn diff(options: &Options) -> Result<bool, String> {
    let [left, right] = options.paths.as_slice() else {
        return Err("two states are needed".to_string());
    };
    let (s, left) = read_state(&options.spec, left)?;
    let (other, right) = read_state(&options.spec, right)?;
    if s.fork != other.fork {
        return Err(format!(
            "one is of {}, and one of {}",
            s.fork.name(),
            other.fork.name()
        ));
    }
    let mut found = Vec::new();
    left.compare(&right, &s, "", &mut found);
    for difference in &found {
        print(&format!(
            "{}\n    {}\n    {}\n",
            difference.place, difference.left, difference.right
        ))?;
    }
    Ok(found.is_empty())
}

fn blocks(options: &Options) -> Result<bool, String> {
    let [first, paths @ ..] = options.paths.as_slice() else {
        return Err("no state is given".to_string());
    };
    if paths.is_empty() {
        return Err("no blocks are given".to_string());
    }
    let (s, mut state) = read_state(&options.spec, first)?;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let mut is_valid = true;
    for path in paths {
        let (at, signed) = read_block(&options.spec, path)?;
        let root = to_hex(&signed.message.root(&at));
        let slot = signed.message.slot;
        // Without a clock, nothing else stops a slot that is far ahead.
        if slot > step.state.slot.saturating_add(MOST_SLOTS) {
            return Err(format!("{path}: slot {slot} is too far ahead"));
        }
        let outcome = match step.apply(&signed) {
            Ok(()) => check_payload_hash(&at, &signed),
            Err(invalid) => Err(invalid.0),
        };
        match outcome {
            Ok(()) => print(&format!("{slot} {root} is valid\n"))?,
            Err(reason) => {
                // The state may be half changed, so nothing can come after this.
                print(&format!("{slot} {root} isn't valid: {reason}\n"))?;
                is_valid = false;
                break;
            }
        }
    }
    let s = step.s.clone();
    if let Some(path) = &options.out {
        files::write(path, &encode(&s, &state))?;
    }
    Ok(is_valid)
}

/// Checks that a payload has the hash that the block says. Only an execution
/// client can check the rest of it.
fn check_payload_hash(s: &Spec, signed: &SignedBeaconBlock) -> Result<(), &'static str> {
    let body = &signed.message.body;
    let payload = &body.execution_payload;
    // Payloads come apart from their blocks from Gloas on.
    if !s.has(Fork::Bellatrix) || s.has(Fork::Gloas) || payload.block_hash == [0; 32] {
        return Ok(());
    }
    let parent = &signed.message.parent_root;
    if block_hash(s, payload, parent, &body.execution_requests) == payload.block_hash {
        Ok(())
    } else {
        Err("its payload has another hash")
    }
}
