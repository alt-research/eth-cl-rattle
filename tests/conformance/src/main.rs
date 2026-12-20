// Runs the official test vectors.

mod blobs;
mod cases;
mod chains;
mod custody;
mod files;
mod gossips;
mod inputs;
mod light_clients;
mod multiproof;
mod noise;
mod resources;
mod schema;
mod signatures;
mod ssz_vectors;
mod states;
mod static_types;
mod tally;
mod validators;

use cases::{Case, number_of};
use noise::Noise;
use resources::Resources;
use std::env;
use std::process::ExitCode;
use std::time::Instant;
use tally::Tally;

const USAGE: &str = "usage: conformance ssz FOLDER
       conformance consensus FOLDER [PRESET/FORK/RUNNER/HANDLER/SUITE/CASE]
       conformance fuzz FOLDER [FILTER [ROUNDS [SEED [FIRST]]]]
       conformance bls FOLDER
       conformance kzg FOLDER
       conformance slashing FOLDER
       conformance deposits FILE";

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().collect();
    if arguments.len() < 3 {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    }
    let mut tally = Tally::new();
    match arguments[1].as_str() {
        "ssz" => ssz_vectors::run(&arguments[2], &mut tally),
        "consensus" => {
            let filter = match arguments.get(3) {
                Some(filter) => filter.as_str(),
                None => "",
            };
            consensus(&arguments[2], filter, &mut tally);
        }
        "fuzz" => {
            if let Err(reason) = fuzz(&arguments[2..]) {
                eprintln!("{reason}");
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        "bls" => signatures::run(&arguments[2], &mut tally),
        "kzg" => {
            if let Err(reason) = blobs::run(&arguments[2], &mut Resources::new(), &mut tally) {
                eprintln!("{reason}");
                return ExitCode::FAILURE;
            }
        }
        "slashing" => validators::run_slashing(&arguments[2], &mut tally),
        "deposits" => validators::run_deposits(&arguments[2], &mut tally),
        other => {
            eprintln!("no suite {other}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    }
    tally.print();
    if tally.failed() == 0 && tally.passed() > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn consensus(folder: &str, filter: &str, tally: &mut Tally) {
    let mut resources = Resources::new();
    for case in cases::find(folder, filter) {
        let group = format!("{} {}", case.fork.name(), case.runner);
        match run(&case, &mut resources) {
            Some(outcome) => tally.count(&group, &case.title(), outcome),
            None => tally.skip(&group),
        }
    }
}

/// Runs cases many times with changes to their files. Whatever comes of that is
/// fine, as long as the program doesn't stop or take much longer. If it stops,
/// the last line says which case it was. An odd SEED changes states, and not
/// messages.
fn fuzz(arguments: &[String]) -> Result<(), String> {
    let number = |place: usize, default: u64| match arguments.get(place) {
        Some(text) => number_of(text),
        None => Ok(default),
    };
    let filter = arguments.get(1).map_or("", String::as_str);
    let (rounds, seed, first) = (number(2, 8)?, number(3, 0)?, number(4, 0)?);
    let mut resources = Resources::new();
    let mut accepted = 0;
    let mut all = 0;
    let cases = cases::find(&arguments[0], filter);
    for (i, mut case) in cases.into_iter().enumerate().skip(first as usize) {
        println!("{i} {}", case.title());
        let start = Instant::now();
        let _ = run(&case, &mut resources);
        let usual = start.elapsed().as_millis();
        for round in 0..rounds {
            let start = Instant::now();
            case.noise = Some(Noise {
                seed: (seed << 32) + round,
                changes_states: seed % 2 == 1,
            });
            if let Some(outcome) = run(&case, &mut resources) {
                all += 1;
                accepted += outcome.is_ok() as u64;
            }
            let time = start.elapsed().as_millis();
            if time > 1000 + 4 * usual {
                println!("slow {i} {} {round}: {time} ms, not {usual}", case.title());
            }
        }
    }
    println!("{all} runs, of which {accepted} ended as without changes");
    Ok(())
}

/// The outcome of a case, if there is a suite for it.
fn run(case: &Case, resources: &mut Resources) -> Option<Result<(), String>> {
    Some(match case.runner.as_str() {
        "ssz_static" => static_types::run(case),
        "shuffling" => states::run_shuffling(case),
        "operations" => states::run_operations(case),
        "epoch_processing" => states::run_epoch(case),
        "rewards" => states::run_rewards(case),
        "sanity" => states::run_sanity(case),
        "finality" | "random" => states::run_blocks(case),
        "fork" => states::run_fork(case),
        "transition" => states::run_transition(case),
        "genesis" => states::run_genesis(case),
        // Pruning must not change any answer.
        "fork_choice" | "fork_choice_compliance" | "fast_confirmation" | "sync" => {
            chains::run(case, resources, false).and_then(|()| {
                chains::run(case, resources, true).map_err(|e| format!("pruned: {e}"))
            })
        }
        "merkle_proof" => light_clients::run_proof(case),
        "light_client" => match case.handler.as_str() {
            "single_merkle_proof" => light_clients::run_proof(case),
            "update_ranking" => light_clients::run_ranking(case),
            "sync" => light_clients::run_sync(case),
            "data_collection" => light_clients::run_collection(case),
            _ => return None,
        },
        "networking" => match case.handler.as_str() {
            "get_custody_groups" | "compute_columns_for_custody_group" => custody::run(case),
            handler if handler.starts_with("gossip_") => gossips::run(case, resources),
            _ => return None,
        },
        _ => return None,
    })
}
