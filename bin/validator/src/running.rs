// Starts everything, and ends it when there is a reason to.

use crate::board::{Board, Builders, Facts, NEWEST, log};
use crate::clock::{now, pause};
use crate::connection::Connection;
use crate::keeper::{Keeper, Start};
use crate::keys::Keys;
use crate::locks::Mutex;
use crate::threads::both;
use crate::{listening, payload_committee, planning, proposing, sync_committee, voting};
use http::{Address, get};
use types::{FAR_FUTURE, FORKS, Root, Spec};
use validator_core::answers::{Genesis, read_genesis, read_spec};
use validator_core::bodies;
use validator_core::clock::Clock;
use validator_core::doppelganger::Lookout;
use validator_core::signing::Chain;

/// The port of a Beacon API, if none is given.
const PORT: u16 = 5052;
/// How long a node has for its first answers.
const WAIT_MS: u64 = 5000;
/// How long to wait before all nodes are asked once more.
const PAUSE_MS: u64 = 2000;
/// The longest answer to the first questions.
const MOST_BODY: usize = 4 << 20;

pub struct Settings<'a> {
    pub nodes: &'a str,
    pub folder: &'a str,
    pub keystores: &'a str,
    pub passwords: &'a str,
    pub fee_recipient: types::Address,
    pub graffiti: Root,
    /// `None` takes what the node says.
    pub spec: Option<Spec>,
    pub looks_out: bool,
    pub builders: Option<Builders>,
    /// The folder may be new.
    pub may_be_new: bool,
    pub threads: usize,
}

fn addresses(nodes: &str) -> Result<Vec<Address>, String> {
    let mut addresses = Vec::new();
    for url in nodes.split(',') {
        let Some(address) = Address::parse(url.trim(), PORT) else {
            return Err(format!("{url} isn't an address like http://HOST:PORT"));
        };
        addresses.push(address);
    }
    Ok(addresses)
}

/// Asks a node which network it's of.
fn introduce(address: &Address, spec: Option<&Spec>) -> Result<(Genesis, Spec), String> {
    let mut connection = Connection::new(address.clone());
    let json = "application/json";
    let end = now().saturating_add(WAIT_MS);
    let answer = connection.ask(&get(address, bodies::GENESIS, json), MOST_BODY, end)?;
    let genesis = match read_genesis(&answer.body) {
        Some(genesis) if answer.status == 200 => genesis,
        _ => {
            return Err(format!(
                "it doesn't know the genesis, status {}",
                answer.status
            ));
        }
    };
    if let Some(spec) = spec {
        return Ok((genesis, spec.clone()));
    }
    let answer = connection.ask(&get(address, bodies::SPEC, json), MOST_BODY, end)?;
    if answer.status != 200 {
        return Err(format!(
            "it doesn't say its settings, status {}",
            answer.status
        ));
    }
    Ok((genesis, read_spec(&answer.body)?))
}

/// Waits for the first node that answers.
fn find_network(nodes: &[Address], spec: Option<&Spec>) -> (Genesis, Spec) {
    let mut last = String::new();
    loop {
        for address in nodes {
            match introduce(address, spec) {
                Ok(found) => return found,
                Err(reason) => {
                    let text = format!("waiting for {}: {reason}", address.host);
                    if text != last {
                        log(&text);
                        last = text;
                    }
                }
            }
        }
        pause(PAUSE_MS);
    }
}

/// Signs what our validators have to, until something makes that impossible. Gives the reason.
pub fn run(settings: &Settings) -> Result<String, String> {
    let nodes = addresses(settings.nodes)?;
    let keys = Keys::open(settings.keystores, settings.passwords, settings.threads)?;
    log(&format!("{} keys are open", keys.len()));
    let start = if settings.may_be_new {
        Start::OldOrNew
    } else {
        Start::Old
    };
    let (genesis, spec) = find_network(&nodes, settings.spec.as_ref());
    let network = genesis.validators_root;
    let (keeper, was_cut) = Keeper::open(settings.folder, Some(&network), start)?;
    let clock = Clock::new(&spec, genesis.time);
    let epoch = clock.slot_at(now()).map(|slot| clock.epoch_of(slot));
    let mut first_slot = 0;
    if was_cut {
        // What was cut off never left as a signature, if the disk does what it says. An epoch
        // more costs little.
        first_slot = clock.first_slot(epoch.unwrap_or(0).saturating_add(1));
        log(&format!(
            "the last words of the journal were cut off, so nothing is signed before slot \
             {first_slot}"
        ));
    }
    let lookout = if settings.looks_out {
        Lookout::new(epoch)
    } else {
        Lookout::off()
    };
    for fork in FORKS {
        let epoch = spec.start_of(fork);
        if fork > NEWEST && epoch != FAR_FUTURE {
            let name = fork.name();
            log(&format!(
                "this program ends at the fork {name}, in epoch {epoch}"
            ));
        }
    }
    let count = nodes.len();
    let board = Board {
        chain: Chain {
            spec,
            genesis_validators_root: network,
        },
        clock,
        nodes,
        fee_recipient: settings.fee_recipient,
        graffiti: settings.graffiti,
        builders: settings.builders,
        keys,
        keeper: Mutex::new(keeper),
        facts: Mutex::new(Facts::new(count, lookout)),
        first_slot,
    };
    let _ = both(
        || {
            both(
                || voting::run(&board),
                || {
                    both(
                        || sync_committee::run(&board),
                        || payload_committee::run(&board),
                    )
                },
            )
        },
        || {
            both(
                || proposing::run(&board),
                || both(|| listening::run(&board), || planning::run(&board)),
            )
        },
    );
    Ok(match board.reason() {
        Some(reason) => reason,
        None => "it has ended for no reason".to_string(),
    })
}
