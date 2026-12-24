// Applies saved blocks and keeps the state after each of them, as fork choice does
// while nothing is final. Prints how long each block took and how much memory the
// process has after it.

use std::fs;
use std::time::Instant;
use transition::{Shared, Step};
use types::{BeaconState, Fork, SignedBeaconBlock, Spec, Ssz};

/// The memory in use, in kilobytes, or 0 where the system doesn't say it like Linux.
fn memory() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.trim().trim_end_matches(" kB").parse().unwrap_or(0);
        }
    }
    0
}

/// Reads something whose slot is at a place in it.
pub fn read<T: Ssz>(spec: &Spec, path: &str, place: usize) -> Result<(Spec, T), String> {
    let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let slot = bytes
        .get(place..)
        .and_then(|rest| rest.first_chunk::<8>())
        .map(|slot| u64::from_le_bytes(*slot))
        .ok_or(format!("{path} is too short"))?;
    let s = spec.at(spec.fork_at(slot / spec.slots_per_epoch));
    let value = T::read(&s, &bytes).map_err(|fault| format!("{path}: {}", fault.name()))?;
    Ok((s, value))
}

/// How often `apart` checks each block in each way. The fastest time counts.
const ROUNDS: usize = 5;

/// Applies saved blocks one after the other, and prints for each how long the parts take, in
/// microseconds: applying it without its last checks, its signatures alone and the state's
/// root alone on this thread, and both on several.
pub fn run_apart(arguments: &[String]) -> Result<(), String> {
    let [config, state, blocks @ ..] = arguments else {
        return Err("apart needs a config.yaml, a state and blocks".to_string());
    };
    let text = fs::read(config).map_err(|error| format!("{config}: {error}"))?;
    let spec = config::read(&text).map_err(|error| format!("{config}: {error}"))?;
    let (mut s, mut state): (Spec, BeaconState) = read(&spec, state, 8 + 32)?;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.state_root();
    let pubkeys = step
        .shared
        .new_keys(&step.state.validators, step.current_epoch());
    step.shared.learn_keys(&pubkeys);
    println!("slot signatures applying signing root both-on-2 on-3 on-4 on-6 on-8");
    for path in blocks {
        let (_, signed): (Spec, SignedBeaconBlock) = read(&spec, path, 4 + 96)?;
        let start = Instant::now();
        let mut step = Step::new(&s, &mut state, &mut shared);
        let unchecked = step
            .apply_unchecked(&signed)
            .map_err(|invalid| format!("{path}: {}", invalid.0))?;
        s = step.s.clone();
        let applying = start.elapsed().as_micros();
        let mut line = format!(
            "{} {} {applying}",
            signed.message.slot,
            unchecked.signatures.len()
        );
        for way in [0, 1, 2, 3, 4, 6, 8] {
            let mut least = u128::MAX;
            for _ in 0..ROUNDS {
                let mut after = state.clone();
                let start = Instant::now();
                let outcome = match way {
                    0 => unchecked.check_signatures(),
                    1 => unchecked.check_root(&s, &mut after),
                    threads => cores::check_block(&s, &mut after, &unchecked, threads),
                };
                least = least.min(start.elapsed().as_micros());
                outcome.map_err(|invalid| format!("{path}: {}", invalid.0))?;
            }
            line.push_str(&format!(" {least}"));
        }
        println!("{line}");
        state.refresh(&s);
    }
    Ok(())
}

pub fn run(arguments: &[String]) -> Result<(), String> {
    let [config, state, blocks @ ..] = arguments else {
        return Err("keep needs a config.yaml, a state and blocks".to_string());
    };
    let text = fs::read(config).map_err(|error| format!("{config}: {error}"))?;
    let spec = config::read(&text).map_err(|error| format!("{config}: {error}"))?;
    let (s, mut state): (Spec, BeaconState) = read(&spec, state, 8 + 32)?;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.state_root();
    // All keys now, so that they don't count for a block.
    let pubkeys = step
        .shared
        .new_keys(&step.state.validators, step.current_epoch());
    step.shared.learn_keys(&pubkeys);
    println!("at the start: {} MB", memory() / 1000);
    let mut kept: Vec<(Fork, BeaconState)> = vec![(s.fork, state)];
    for path in blocks {
        let (_, signed): (Spec, SignedBeaconBlock) = read(&spec, path, 4 + 96)?;
        let Some((fork, before)) = kept.last() else {
            return Err("there is no state".to_string());
        };
        let start = Instant::now();
        let mut state = before.clone();
        let copied = start.elapsed().as_micros();
        let mut step = Step::new(&spec.at(*fork), &mut state, &mut shared);
        step.apply(&signed)
            .map_err(|invalid| format!("{path}: {}", invalid.0))?;
        let fork = step.s.fork;
        kept.push((fork, state));
        println!(
            "{} {} us, of which {copied} for the copy, {} kB, {} states",
            signed.message.slot,
            start.elapsed().as_micros(),
            memory(),
            kept.len()
        );
    }
    let start = Instant::now();
    drop(kept);
    println!("dropping them: {} us", start.elapsed().as_micros());
    Ok(())
}
