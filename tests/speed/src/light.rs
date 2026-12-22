// Applies saved blocks, and measures what a full node does for light clients after each:
// the light client's part of the block and the state, and the best update so far. Prints
// both times of each block, and in the end their medians and ranges.

use crate::keep::read;
use light::Collector;
use std::fs;
use std::time::Instant;
use transition::{Shared, Step};
use types::{BeaconState, SignedBeaconBlock, Spec, Ssz};

/// The median, the least and the most of some times.
fn spread(mut times: Vec<u128>) -> String {
    times.sort_unstable();
    let (Some(least), Some(most)) = (times.first(), times.last()) else {
        return "none".to_string();
    };
    let median = times[times.len() / 2];
    format!(
        "median {median} us, from {least} to {most} us, {} blocks",
        times.len()
    )
}

pub fn run(arguments: &[String]) -> Result<(), String> {
    let [config, state, blocks @ ..] = arguments else {
        return Err("light needs a config.yaml, a state and blocks".to_string());
    };
    let text = fs::read(config).map_err(|error| format!("{config}: {error}"))?;
    let spec = config::read(&text).map_err(|error| format!("{config}: {error}"))?;
    let (s, mut state): (Spec, BeaconState) = read(&spec, state, 8 + 32)?;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.state_root();
    let pubkeys = step
        .shared
        .new_keys(&step.state.validators, step.current_epoch());
    step.shared.learn_keys(&pubkeys);
    let mut fork = s.fork;
    let mut collector: Option<Collector> = None;
    let (mut applying, mut collecting) = (Vec::new(), Vec::new());
    for path in blocks {
        let (_, signed): (Spec, SignedBeaconBlock) = read(&spec, path, 4 + 96)?;
        let start = Instant::now();
        let mut step = Step::new(&spec.at(fork), &mut state, &mut shared);
        step.apply(&signed)
            .map_err(|invalid| format!("{path}: {}", invalid.0))?;
        fork = step.s.fork;
        let applied = start.elapsed().as_micros();
        let s = spec.at(fork);
        let block = &signed.message;
        let start = Instant::now();
        match &mut collector {
            None => {
                let first = Collector::new(&s, block, &state).map_err(|invalid| invalid.0)?;
                collector = Some(first);
            }
            Some(collector) => {
                collector.on_block(block, &state);
                let root = signed.message.root(&s);
                // The first block isn't final, so what is final later isn't known.
                let _ = collector.on_head(&root);
                collecting.push(start.elapsed().as_micros());
                applying.push(applied);
            }
        }
        println!(
            "{} {applied} us to apply, {} us for light clients",
            block.slot,
            start.elapsed().as_micros()
        );
    }
    println!("applying: {}", spread(applying));
    println!("for light clients: {}", spread(collecting));
    if let Some(collector) = &collector {
        println!(
            "updates of {} periods, finality update: {}",
            collector.best_updates.len(),
            collector.finality_update().is_some()
        );
    }
    Ok(())
}
