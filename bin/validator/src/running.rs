// Starts everything, and ends it when there is a reason to.

use crate::board::{Board, Builders, Facts, NEWEST, log};
use crate::clock::{now, pause};
use crate::connection::Connection;
use crate::keeper::{Keeper, Start};
use crate::keymanager::{self, PER_KEY, listen, read_remote_keys, remote, signer_address, token};
use crate::keys::{Keys, Place};
use crate::locks::Mutex;
use crate::secure::{self, Files};
use crate::threads::both;
use crate::{
    distributed, listening, payload_committee, planning, proposing, sync_committee, voting,
};
use beacon_api::host_names;
use http::{Address, get};
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use types::Pubkey;
use types::{FAR_FUTURE, FORKS, Spec};
use validator_core::answers::{Genesis, read_genesis, read_spec};
use validator_core::bodies;
use validator_core::clock::Clock;
use validator_core::doppelganger::Lookout;
use validator_core::per_key::{Defaults, PerKey};
use validator_core::remote::{PUBLIC_KEYS, read_public_keys};
use validator_core::signing::Chain;

/// The port of a Beacon API, if none is given.
const PORT: u16 = 5052;
/// How long a node has for its first answers.
const WAIT_MS: u64 = 5000;
/// How long to wait before all nodes are asked once more.
const PAUSE_MS: u64 = 2000;
/// The longest answer to the first questions.
const MOST_BODY: usize = 4 << 20;
/// The file of the key manager's token in the data folder, if no other is given.
const TOKEN: &str = "api-token.txt";

/// Where the keys of a remote signer are.
pub struct Signer<'a> {
    pub url: Option<&'a str>,
    /// Its keys that we use. `None` asks the signer for all of them.
    pub keys: Option<Vec<Pubkey>>,
    /// How long it has for each signature.
    pub timeout_ms: u64,
}

/// Where the key manager listens, the file of its token, and the names that clients may call this
/// machine besides its own, with commas between them.
pub struct Manager<'a> {
    pub address: &'a str,
    pub port: u16,
    pub token_path: Option<&'a str>,
    pub hosts: Option<&'a str>,
}

pub struct Settings<'a> {
    pub nodes: &'a str,
    pub folder: &'a str,
    pub keystores: &'a str,
    pub passwords: &'a str,
    /// What a key has if nothing else was chosen for it.
    pub defaults: Defaults,
    pub signer: Signer<'a>,
    /// `None` if there is no key manager.
    pub manager: Option<Manager<'a>>,
    /// `None` takes what the node says.
    pub spec: Option<Spec>,
    pub looks_out: bool,
    pub builders: Option<Builders>,
    /// The folder may be new.
    pub may_be_new: bool,
    pub threads: usize,
    /// The files of TLS for https://
    pub tls: secure::Options,
    /// The keys are shares of distributed validators, behind middleware such as Charon.
    pub distributed: bool,
}

fn addresses(nodes: &str, tls: &Files) -> Result<Vec<Address>, String> {
    let mut addresses = Vec::new();
    for url in nodes.split(',') {
        let Some(address) = Address::parse(url.trim(), PORT) else {
            return Err(format!(
                "{url} isn't an address like http://HOST:PORT or https://HOST"
            ));
        };
        let address = tls.apply(address);
        secure::check(&address).map_err(|error| format!("{url}: {error}"))?;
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

/// Whether only this machine can reach a listener.
fn is_only_here(listener: &TcpListener) -> bool {
    match listener.local_addr() {
        Ok(address) => address.ip().is_loopback(),
        Err(_) => false,
    }
}

/// The key manager's thread, if there is one.
fn manage(board: &Board, manager: Option<(TcpListener, String)>, settings: &Settings) {
    let Some((listener, token)) = manager else {
        return;
    };
    // The key manager doesn't start without the TLS that was asked for.
    let tls = match &settings.tls.api {
        Some((cert, key)) => match secure::server_config(cert, key) {
            Ok(config) => Some(config),
            Err(reason) => {
                log(&format!("the key manager doesn't start: {reason}"));
                return;
            }
        },
        None => None,
    };
    // With TLS, the certificate has the name.
    let is_private = tls.is_none() && is_only_here(&listener);
    let given = settings.manager.as_ref().and_then(|manager| manager.hosts);
    let manager = keymanager::Manager {
        hosts: host_names(given, is_private),
        board,
        tls,
        listener,
        token,
        folder: settings.folder.to_string(),
        signer: settings.signer.url.map(str::to_string),
        signer_tls: settings.tls.signer.clone(),
        threads: settings.threads,
    };
    manager.run();
}

/// Asks a signer which keys it has.
fn signer_keys(url: &str, tls: &Files) -> Result<Vec<Pubkey>, String> {
    let address = signer_address(url, tls)?;
    let mut connection = Connection::new(address.clone());
    let end = now().saturating_add(WAIT_MS);
    let asked = get(&address, PUBLIC_KEYS, "application/json");
    let answer = connection.ask(&asked, MOST_BODY, end)?;
    match read_public_keys(&answer.body) {
        Some(keys) if answer.status == 200 => Ok(keys),
        _ => Err(format!(
            "{url} doesn't list its keys, status {}",
            answer.status
        )),
    }
}

/// Adds the keys of the signer that was given, and those that the key manager added before.
fn add_remote_keys(keys: &Keys, settings: &Settings) -> Result<(), String> {
    let mut count: usize = 0;
    let tls = &settings.tls.signer;
    if let Some(url) = settings.signer.url {
        secure::check(&signer_address(url, tls)?).map_err(|error| format!("{url}: {error}"))?;
        let pubkeys = match &settings.signer.keys {
            Some(pubkeys) => pubkeys.clone(),
            None => signer_keys(url, tls).map_err(|error| format!("the signer: {error}"))?,
        };
        for pubkey in pubkeys {
            let remote = remote(&pubkey, url, true, tls)?;
            if keys.add(pubkey, Place::Remote(remote)) {
                count = count.saturating_add(1);
            }
        }
    }
    for (pubkey, remote) in read_remote_keys(settings.folder, tls)? {
        if keys.add(pubkey, Place::Remote(remote)) {
            count = count.saturating_add(1);
        }
    }
    if count > 0 {
        log(&format!("{count} keys are in remote signers"));
    }
    Ok(())
}

/// Signs what our validators have to, until something makes that impossible. Gives the reason.
pub fn run(settings: &Settings) -> Result<String, String> {
    if settings.distributed && settings.looks_out {
        // The other operators sign with the same validators, so the lookout would see them.
        return Err(
            "--enable-doppelganger-protection can't be used with --distributed".to_string(),
        );
    }
    let nodes = addresses(settings.nodes, &settings.tls.nodes)?;
    let signer = &settings.signer;
    let mut keys = Keys::open(
        settings.keystores,
        settings.passwords,
        settings.threads,
        signer.timeout_ms,
    )?;
    let waiting = keys.waiting();
    log(&format!(
        "{} keystores are open",
        keys.len().saturating_add(waiting)
    ));
    if settings.distributed && waiting > 0 {
        return Err("post-quantum keys can't be used with --distributed".to_string());
    }
    let start = if settings.may_be_new {
        Start::OldOrNew
    } else {
        Start::Old
    };
    let (genesis, spec) = find_network(&nodes, settings.spec.as_ref());
    let network = genesis.validators_root;
    let (keeper, was_cut) = Keeper::open(settings.folder, Some(&network), start)?;
    keys.start_post_quantum(settings.folder, &network)?;
    if waiting > 0 {
        log(&format!("{waiting} of them have keys for Izar"));
    }
    add_remote_keys(&keys, settings)?;
    if start == Start::Old {
        let (_, known) = keeper.export_of(&keys.pubkeys())?;
        let mut unknown = 0usize;
        for is_known in known {
            if !is_known {
                unknown = unknown.saturating_add(1);
            }
        }
        if unknown > 0 {
            log(&format!(
                "{unknown} keys have nothing in the record of what was signed. If they have \
                 signed anywhere before, stop this and import that first"
            ));
        }
    }
    let mut per_key = PerKey::new(settings.defaults);
    let path = format!("{}/{PER_KEY}", settings.folder);
    match fs::read(&path) {
        Ok(text) => per_key.read(&text).ok_or(format!("{path} can't be read"))?,
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{path}: {error}")),
    }
    let manager = match &settings.manager {
        Some(manager) => {
            let path = match manager.token_path {
                Some(path) => path.to_string(),
                None => format!("{}/{TOKEN}", settings.folder),
            };
            let token = token(&path)?;
            let listener = listen(manager.address, manager.port)?;
            log(&format!(
                "the key manager listens on {}:{}, with the token in {path}",
                manager.address, manager.port
            ));
            Some((listener, token))
        }
        None => None,
    };
    if keys.len() == 0 && manager.is_none() {
        return Err(format!(
            "there are no keys: {} has no keystores, and no signer was given",
            settings.keystores
        ));
    }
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
        Lookout::on()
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
        builders: settings.builders.clone(),
        keys,
        per_key: Mutex::new(per_key),
        keeper: Mutex::new(keeper),
        facts: Mutex::new(Facts::new(count, lookout)),
        first_slot,
        distributed: settings.distributed,
    };
    if board.distributed {
        log("the keys are shares of distributed validators, and the nodes are middleware");
    }
    let _ = both(
        || {
            both(
                || voting::run(&board),
                || {
                    both(
                        || sync_committee::run(&board),
                        || {
                            both(
                                || payload_committee::run(&board),
                                || distributed::run(&board),
                            )
                        },
                    )
                },
            )
        },
        || {
            both(
                || proposing::run(&board),
                || {
                    both(
                        || listening::run(&board),
                        || {
                            both(
                                || planning::run(&board),
                                || manage(&board, manager, settings),
                            )
                        },
                    )
                },
            )
        },
    );
    Ok(match board.reason() {
        Some(reason) => reason,
        None => "it has ended for no reason".to_string(),
    })
}
