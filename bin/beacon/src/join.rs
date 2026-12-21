// `beacon node`: joins the network, and follows the chain that its nodes agree on.
//
// Two threads do the work. One has the connections with other nodes, and one the chain, so
// that the network goes on while the chain waits for the execution client. A few more open
// connections.

use crate::chain::Chain;
use crate::files;
use crate::network::{
    self, Clock, Dialer, Queues, Random, custody_columns, custody_name, run_with,
};
use crate::node::{Settings, insist, log, open};
use crate::queue::Queue;
use crate::source::Source;
use crate::threads::both;
use enr::Record;
use follow::Genesis;
use json::to_hex;
use kzg::Setup;
use p2p_address::SecretKey;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use types::Root;

/// How many connections can be opened at once.
const DIALERS: usize = 8;

pub struct Place<'a> {
    /// The file with the node's secret key.
    pub key: Option<&'a str>,
    /// The file with the setup for KZG proofs.
    pub setup: &'a str,
    pub tcp: u16,
    pub udp: u16,
    pub ip: Option<IpAddr>,
    pub bootnodes: Vec<Record>,
    pub target: usize,
    /// How many custody groups to keep, if that is more than what every node has to check.
    pub groups: u64,
}

/// 32 bytes in hexadecimal.
fn bytes32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let bytes = json::hex(&format!("0x{digits}"))?;
    match bytes.first_chunk::<32>() {
        Some(bytes32) if bytes.len() == 32 => Some(*bytes32),
        _ => None,
    }
}

fn read_text(path: &str) -> Option<String> {
    String::from_utf8(files::read(path).ok()?).ok()
}

/// Writes a new file that only its owner can read.
fn write_secret(path: &str, text: &str) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|error| format!("{path}: {error}"))
}

/// The node's key, which is made if there is none.
fn node_key(path: &str, random: &mut Random) -> Result<[u8; 32], String> {
    if std::path::Path::new(path).exists() {
        return read_text(path)
            .and_then(|text| bytes32(&text))
            .ok_or_else(|| format!("{path} has no key"));
    }
    let key = random.take()?;
    write_secret(path, &format!("{}\n", to_hex(&key)))?;
    Ok(key)
}

/// What a folder's chain starts with: the time of its genesis, the root of the genesis
/// validators, the first slot from which on all is here, and the columns that are kept.
struct Beginning {
    genesis: Genesis,
    earliest: u64,
    columns: Vec<u64>,
}

fn read_beginning(path: &str) -> Option<Beginning> {
    let text = read_text(path)?;
    let mut words = text.split_ascii_whitespace();
    let time = words.next()?.parse().ok()?;
    let validators_root: Root = bytes32(words.next()?)?;
    let earliest = words.next()?.parse().ok()?;
    let mut columns = Vec::new();
    for column in words {
        columns.push(column.parse().ok()?);
    }
    Some(Beginning {
        genesis: Genesis {
            time,
            validators_root,
        },
        earliest,
        columns,
    })
}

fn write_beginning(path: &str, beginning: &Beginning) -> Result<(), String> {
    let genesis = &beginning.genesis;
    let root = to_hex(&genesis.validators_root);
    let mut text = format!("{} {root} {}", genesis.time, beginning.earliest);
    for column in &beginning.columns {
        text += &format!(" {column}");
    }
    text.push('\n');
    files::write(path, text.as_bytes())
}

/// Follows the chain until something is wrong with this node.
pub fn join(settings: &Settings, url: Option<&str>, place: Place) -> Result<bool, String> {
    let text = read_text(place.setup).ok_or_else(|| format!("{} can't be read", place.setup))?;
    let setup = Setup::from_json_text(&text, true)
        .map_err(|_| format!("{} isn't a setup for KZG proofs", place.setup))?;
    let mut random = Random::new()?;
    let beginning_path = format!("{}/beginning.txt", settings.folder);
    let beginning = read_beginning(&beginning_path);
    let mut source = match (&beginning, url) {
        (None, Some(url)) => Some(Source::new(url)?),
        (None, None) => {
            return Err(format!(
                "{} is new, so --checkpoint-sync-url is needed",
                settings.folder
            ));
        }
        _ => None,
    };
    let genesis = match (&beginning, &mut source) {
        (Some(beginning), _) => Genesis {
            time: beginning.genesis.time,
            validators_root: beginning.genesis.validators_root,
        },
        (None, Some(source)) => insist(|| source.genesis()),
        (None, None) => return Err("there is no genesis".to_string()),
    };
    let clock = Clock {
        spec: settings.spec.clone(),
        genesis_time: genesis.time,
        genesis_validators_root: genesis.validators_root,
    };
    let node = open(settings, genesis, source.as_mut())?;
    let own_key = format!("{}/node.key", settings.folder);
    let secret = node_key(place.key.unwrap_or(&own_key), &mut random)?;
    let name = SecretKey::new(&secret, &random.take()?)
        .and_then(|key| custody_name(&key.public().peer_id()))
        .ok_or_else(|| "the node's key isn't in the range for keys".to_string())?;
    let spec = settings.spec;
    let groups = place
        .groups
        .max(spec.samples_per_slot)
        .min(spec.number_of_custody_groups);
    let columns = custody_columns(spec, &name, groups);
    let earliest = match &beginning {
        Some(old) if columns.iter().all(|column| old.columns.contains(column)) => old.earliest,
        // The older blocks lack some of the columns.
        Some(_) => node.newest_slot().saturating_add(1),
        None if node.anchor.slot == 0 => 0,
        None => node.anchor.slot.saturating_add(1),
    };
    let genesis = Genesis {
        time: clock.genesis_time,
        validators_root: clock.genesis_validators_root,
    };
    write_beginning(
        &beginning_path,
        &Beginning {
            genesis,
            earliest,
            columns: columns.clone(),
        },
    )?;

    let (events, orders, dialed) = (Queue::new(), Queue::new(), Queue::new());
    let mut dialers = Vec::new();
    let mut to_dialers = Vec::new();
    for _ in 0..DIALERS {
        let contacts = Queue::new();
        to_dialers.push(contacts.other_end());
        dialers.push(Dialer {
            contacts,
            done: dialed.other_end(),
        });
    }
    let network = network::Settings {
        // A record has to have a higher number than those before it.
        sequence: crate::clock::milliseconds(),
        clock,
        secret,
        tcp: place.tcp,
        udp: place.udp,
        ip: place.ip,
        bootnodes: place.bootnodes,
        target: place.target,
        groups,
    };
    let queues = Queues {
        orders: orders.other_end(),
        events: events.other_end(),
        contacts: to_dialers,
        dialed,
    };
    let chain = Chain::new(node, setup, columns, earliest, events, orders);
    let (_, outcome) = both(
        move || run_with(dialers, network, queues),
        move || {
            let outcome = chain.run();
            if let Err(reason) = &outcome {
                log(&format!("Stopping: {reason}"));
            }
            outcome
        },
    );
    outcome
}
