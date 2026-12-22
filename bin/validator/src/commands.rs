// The commands of `validator`.

use crate::board::Builders;
use crate::keeper::{Keeper, Start};
use crate::running::{self, Settings};
use json::hex;
use std::env;
use std::fs;
use std::io::{Write, stderr};
use std::process::ExitCode;
use std::thread::available_parallelism;
use types::{Root, Spec};

const USAGE: &str = "usage: validator run --beacon-nodes URL[,URL...] --data-dir FOLDER
                     --validators-dir FOLDER --secrets-dir FOLDER
                     --suggested-fee-recipient ADDRESS [--graffiti TEXT]
                     [--init-slashing-protection] [--enable-doppelganger-protection]
                     [--config FILE] [--threads N]
                     [--builder-proposals [--builder-boost-factor N] [--gas-limit N]]
       validator import --data-dir FOLDER FILE
       validator export --data-dir FOLDER FILE

`run` does what validators have to do, through the Beacon API of a node: it votes,
aggregates, signs for sync committees, and makes blocks, up to Gloas. Of several
nodes it asks the best one, and the others when that one fails.

Keystores are in --validators-dir as NAME/voting-keystore.json or NAME.json, and the
password of each in --secrets-dir as NAME or NAME.txt.

What was signed is in --data-dir, and it's on the disk before a signature leaves. If
this folder is lost, then nothing says what must not be signed any more, so `run`
wants a folder that is there, unless --init-slashing-protection is given. Never run
two programs with the same keys. To move keys from another client, stop it for good,
export its slashing protection (EIP-3076), and import that here.

With --builder-proposals, up to Fulu, the validators register with the builders of the
nodes, and a builder's payload goes into their blocks if it pays more than the node's
own, in percent of --builder-boost-factor (100 unless given). Their payloads should
come closer to a gas limit of --gas-limit (60000000 unless given). Only the builder
can publish such a block: if it doesn't, the slot is lost, since no other block may be
signed for it.

With --enable-doppelganger-protection, nothing is signed for two to three epochs, and
the program ends if it sees anyone else sign with one of its keys.

Without --config, the node says what the network's settings are. `import` and `export`
read and write the file of EIP-3076.";

struct Options {
    command: String,
    nodes: Option<String>,
    folder: Option<String>,
    keystores: Option<String>,
    passwords: Option<String>,
    fee_recipient: Option<String>,
    graffiti: Option<String>,
    config: Option<String>,
    looks_out: bool,
    may_be_new: bool,
    threads: usize,
    wants_builders: bool,
    boost_factor: Option<String>,
    gas_limit: Option<String>,
    paths: Vec<String>,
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

/// Takes `--name=value` apart, as an option can be written both ways.
pub fn parted(argument: String) -> (String, Option<String>) {
    if argument.starts_with("--")
        && let Some((name, value)) = argument.split_once('=')
    {
        return (name.to_string(), Some(value.to_string()));
    }
    (argument, None)
}

/// How many threads can run at once.
fn cores() -> usize {
    match available_parallelism() {
        Ok(cores) => cores.get(),
        Err(_) => 1,
    }
}

fn options() -> Result<Options, String> {
    let mut options = Options {
        command: String::new(),
        nodes: None,
        folder: None,
        keystores: None,
        passwords: None,
        fee_recipient: None,
        graffiti: None,
        config: None,
        looks_out: false,
        may_be_new: false,
        threads: cores(),
        wants_builders: false,
        boost_factor: None,
        gas_limit: None,
        paths: Vec::new(),
    };
    let mut arguments = arguments()?.into_iter();
    while let Some(argument) = arguments.next() {
        let (argument, joined) = parted(argument);
        if joined.is_some()
            && let "--enable-doppelganger-protection"
            | "--init-slashing-protection"
            | "--builder-proposals" = argument.as_str()
        {
            return Err(format!("{argument} takes no value"));
        }
        let place = match argument.as_str() {
            "--beacon-nodes" => &mut options.nodes,
            "--data-dir" => &mut options.folder,
            "--validators-dir" => &mut options.keystores,
            "--secrets-dir" => &mut options.passwords,
            "--suggested-fee-recipient" => &mut options.fee_recipient,
            "--graffiti" => &mut options.graffiti,
            "--config" => &mut options.config,
            "--builder-boost-factor" => &mut options.boost_factor,
            "--gas-limit" => &mut options.gas_limit,
            "--builder-proposals" => {
                options.wants_builders = true;
                continue;
            }
            "--enable-doppelganger-protection" => {
                options.looks_out = true;
                continue;
            }
            "--init-slashing-protection" => {
                options.may_be_new = true;
                continue;
            }
            "--threads" => {
                let value = joined.or_else(|| arguments.next());
                options.threads = match value.map(|text| text.parse()) {
                    Some(Ok(threads)) if threads > 0 => threads,
                    _ => return Err("--threads needs a number above zero".to_string()),
                };
                continue;
            }
            other if other.starts_with("--") => {
                return Err(format!("there is no option {other}"));
            }
            _ if options.command.is_empty() => {
                options.command = argument;
                continue;
            }
            _ => {
                options.paths.push(argument);
                continue;
            }
        };
        let Some(value) = joined.or_else(|| arguments.next()) else {
            return Err(format!("{argument} needs a value"));
        };
        *place = Some(value);
    }
    Ok(options)
}

fn needed<'a>(value: &'a Option<String>, name: &str) -> Result<&'a str, String> {
    match value {
        Some(value) => Ok(value.as_str()),
        None => Err(format!("{name} is missing\n\n{USAGE}")),
    }
}

/// Reads bytes in hexadecimal, with 0x before them.
fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    <[u8; N]>::try_from(hex(text)?.as_slice()).ok()
}

/// The text that our blocks carry.
fn graffiti(text: &str) -> Result<Root, String> {
    let mut graffiti = [0; 32];
    match graffiti.get_mut(..text.len()) {
        Some(start) => start.copy_from_slice(text.as_bytes()),
        None => return Err("--graffiti has more than 32 bytes".to_string()),
    }
    Ok(graffiti)
}

/// A whole number, or the default.
fn whole(value: &Option<String>, name: &str, default: u64) -> Result<u64, String> {
    match value {
        None => Ok(default),
        Some(text) => text
            .parse()
            .map_err(|_| format!("{name} needs a whole number")),
    }
}

/// What the validators want of builders.
fn builders(options: &Options) -> Result<Option<Builders>, String> {
    let boost_factor = whole(&options.boost_factor, "--builder-boost-factor", 100)?;
    let gas_limit = whole(&options.gas_limit, "--gas-limit", 60_000_000)?;
    if !options.wants_builders {
        return Ok(None);
    }
    Ok(Some(Builders {
        boost_factor,
        gas_limit,
    }))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{path}: {error}"))
}

fn run(options: &Options) -> Result<(), String> {
    if !options.paths.is_empty() {
        return Err("run takes only options".to_string());
    }
    let address = needed(&options.fee_recipient, "--suggested-fee-recipient")?;
    let Some(fee_recipient) = fixed(address) else {
        return Err(format!("{address} isn't an address"));
    };
    let spec: Option<Spec> = match &options.config {
        Some(path) => Some(config::read(&read(path)?).map_err(|error| format!("{path}: {error}"))?),
        None => None,
    };
    let reason = running::run(&Settings {
        nodes: needed(&options.nodes, "--beacon-nodes")?,
        folder: needed(&options.folder, "--data-dir")?,
        keystores: needed(&options.keystores, "--validators-dir")?,
        passwords: needed(&options.passwords, "--secrets-dir")?,
        fee_recipient,
        graffiti: graffiti(options.graffiti.as_deref().unwrap_or(""))?,
        spec,
        looks_out: options.looks_out,
        builders: builders(options)?,
        may_be_new: options.may_be_new,
        threads: options.threads,
    })?;
    Err(reason)
}

fn only_path(options: &Options) -> Result<&str, String> {
    match options.paths.as_slice() {
        [path] => Ok(path.as_str()),
        _ => Err(format!("one file is needed\n\n{USAGE}")),
    }
}

/// The network of a file of EIP-3076.
fn network_of(text: &[u8]) -> Option<Root> {
    let file = json::parse(text).ok()?;
    let root = file.get("metadata")?.get("genesis_validators_root")?;
    fixed(root.text()?)
}

fn import(options: &Options) -> Result<(), String> {
    let folder = needed(&options.folder, "--data-dir")?;
    let path = only_path(options)?;
    let text = read(path)?;
    let Some(network) = network_of(&text) else {
        return Err(format!("{path} doesn't say of which network it is"));
    };
    let (mut keeper, _) = Keeper::open(folder, Some(&network), Start::OldOrNew)?;
    keeper
        .import(&text)
        .map_err(|error| format!("{path}: {error}"))
}

fn export(options: &Options) -> Result<(), String> {
    let folder = needed(&options.folder, "--data-dir")?;
    let path = only_path(options)?;
    let (keeper, _) = Keeper::open(folder, None, Start::Old)?;
    fs::write(path, keeper.export()).map_err(|error| format!("{path}: {error}"))
}

/// Does what the arguments say.
pub fn main() -> ExitCode {
    let done = match options() {
        Ok(options) => match options.command.as_str() {
            "run" => run(&options),
            "import" => import(&options),
            "export" => export(&options),
            "" => Err(USAGE.to_string()),
            other => Err(format!("there is no command {other}\n\n{USAGE}")),
        },
        Err(error) => Err(error),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // If this fails as well, there is nobody to tell.
            let _ = stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::FAILURE
        }
    }
}
