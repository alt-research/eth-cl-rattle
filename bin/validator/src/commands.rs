// The commands of `validator`.

use crate::board::Builders;
use crate::counter::Counter;
use crate::files::{folder_of, save};
use crate::keeper::{Keeper, Start};
use crate::making::{self, Wish};
use crate::registering;
use crate::running::{self, Settings};
use crate::secure;
use json::hex;
use std::env;
use std::fs;
use std::io::{Write, stderr, stdout};
use std::process::ExitCode;
use std::thread::available_parallelism;
use types::{Root, Spec};
use validator_core::builders::{DEFINITIONS, Definitions};
use validator_core::per_key::Defaults;

/// What `--version` says.
pub const VERSION: &str = "eth-cl-rattle/v0.5.3/x86_64-linux";

const USAGE: &str =
    "usage: validator run --beacon-nodes URL[,URL...] [--beacon-nodes-tls-certs FILE[,FILE...]]
                     --data-dir FOLDER
                     --validators-dir FOLDER --secrets-dir FOLDER
                     --suggested-fee-recipient ADDRESS [--graffiti TEXT] [--gas-limit N]
                     [--init-slashing-protection] [--enable-doppelganger-protection]
                     [--config FILE] [--threads N]
                     [--validators-external-signer-url URL]
                     [--validators-external-signer-public-keys KEY[,KEY...]|external-signer]
                     [--validators-external-signer-timeout MS]
                     [--validators-external-signer-tls-certs FILE]
                     [--validators-external-signer-tls-cert-file FILE
                      --validators-external-signer-tls-key-file FILE]
                     [--http] [--http-address IP] [--http-port PORT] [--http-token-path FILE]
                     [--http-host-allowlist NAME,...]
                     [--http-tls-cert FILE --http-tls-key FILE]
                     [--builder-proposals [--builder-boost-factor N] [--builder-min-bid GWEI]]
                     [--distributed]
       validator import --data-dir FOLDER FILE
       validator export --data-dir FOLDER FILE
       validator make-key --data-dir FOLDER --validators-dir FOLDER --secrets-dir FOLDER
                     [--threads N] [--height N] NAME
       validator make-registration --data-dir FOLDER --validators-dir FOLDER
                     --secrets-dir FOLDER --chain-id N [--sweep-threshold ETH] NAME VALIDATOR
       validator make-deposit --validators-dir FOLDER --secrets-dir FOLDER
                     [--amount ETH] [--sweep-threshold ETH] NAME ADDRESS
       validator export-leaves --data-dir FOLDER FILE
       validator exit --help
       validator --version

`run` does what validators have to do, through the Beacon API of a node: it votes,
aggregates, signs for sync committees, and makes blocks, up to Izar. Of several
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

From Gloas on, builders bid on gossip, and a block takes the bid that pays most, after
--builder-boost-factor, if it pays at least --builder-min-bid Gwei (0 unless given).
The builders that the proposers ask themselves are in builder_definitions.yml in
--data-dir, as Lighthouse has it: for each, its url, max_execution_payment, and maybe
its own min_bid, builder_boost_factor, builder_pubkeys and auth_data, and the same for
single keys under validator_configs. The proposers sign a request for each builder and
slot, and the node connects to each url: it tells the builder their preferences ahead
of the slot, asks it for a bid, and hands it the block that takes its bid.

With --enable-doppelganger-protection, nothing is signed for two to three epochs, and
the program ends if it sees anyone else sign with one of its keys. A key that the key
manager adds waits as long.

Keys can also be in a remote signer that speaks the Remote Signing API, such as
Web3Signer: --validators-external-signer-public-keys names them, or external-signer
takes all that the signer has. Slashing protection is here for them too, and each
signature is checked before it is used. Local keys never wait for a signer, and a signer
has --validators-external-signer-timeout milliseconds for each signature (5000).

--http starts the key manager API on --http-address (127.0.0.1) and --http-port
(5062). Each request needs the token in --http-token-path, which is made if it isn't
there (FOLDER/api-token.txt in --data-dir). With --http-tls-cert and --http-tls-key,
PEM files of a certificate and its key (P-256 or Ed25519), it has TLS 1.3. While it is on
127.0.0.1 without TLS, clients have to call this machine localhost or by an address, and
what a browser sends for a web page from elsewhere is refused. --http-host-allowlist adds
names, and sets both limits if it is elsewhere or has TLS. * allows any name and any page.

An address can be https://, with TLS 1.3. The server's certificate is always checked:
against the roots in --beacon-nodes-tls-certs for the nodes and in
--validators-external-signer-tls-certs for signers, which replace the system's, or
else against the system's roots (SSL_CERT_FILE, or the usual file of the system).
A signer that asks for a certificate gets the one of
--validators-external-signer-tls-cert-file, with its key in
--validators-external-signer-tls-key-file, both in PEM; the key is P-256 or Ed25519.

With --distributed, the keys are shares of distributed validators, and --beacon-nodes
is middleware such as Charon. Who aggregates is decided by the selection proofs that it
combines from the shares. It can't be used with --enable-doppelganger-protection.

From Izar on, validators sign with post-quantum keys. `make-key` makes one as NAME.json in
--validators-dir, with a password of its own in --secrets-dir. That takes a core about a
hundred hours, so it uses all of them. It can be stopped, and goes on when it runs again. In
the end it counts the key in --data-dir, for which `run` has to be stopped for a moment.
Beside the keystore are two caches: if they are lost,
`make-key` makes them again. Start `run` anew to use the key: until Izar, the validators sign
with their BLS keys, so keep both. With --height N, below 32, the key has only 2^N signatures
and secrets for the first slots, which is made faster, but is of use only in test networks.

`make-registration` prints what registers the key NAME for the validator with the BLS public
key VALIDATOR: its withdrawal address has to send that to the contract of EIP-8483 before
Izar, early enough to be final then. --chain-id is the one of the execution layer. The key
signs it, so `run` has to be stopped for a moment here, too. From Izar on, a balance above
--sweep-threshold is paid out, if one is given.

`make-deposit` prints what starts a new validator with the key NAME: a call of the deposit
contract, to be sent with --amount (32 ETH unless given) by anyone. Send it only once Izar is
there: before that, the stake is lost. All that is paid out goes to ADDRESS, which can't be
changed later. Another call for the same key adds to its stake.

Such a key may sign only once with each of its 2^32 leaves. Which ones are used is in
--data-dir too, on the disk before a signature leaves, and `run` doesn't start if this is
lost. To move such a key, stop the program for good, take --data-dir along, or bring both
files of `export` and `export-leaves` to `import`, in this order.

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
    gas_limit: u64,
    signer: Option<String>,
    signer_keys: Option<String>,
    nodes_tls: Option<String>,
    signer_tls: Option<String>,
    signer_cert: Option<String>,
    signer_key: Option<String>,
    api_cert: Option<String>,
    api_key: Option<String>,
    timeout_ms: u64,
    http: bool,
    http_address: Option<String>,
    http_port: u16,
    /// The names that clients may call this machine, with commas between them.
    http_hosts: Option<String>,
    token_path: Option<String>,
    wants_builders: bool,
    boost_factor: Option<String>,
    min_bid: Option<String>,
    distributed: bool,
    height: Option<u32>,
    chain_id: Option<u64>,
    sweep_threshold: u16,
    amount: u64,
    paths: Vec<String>,
}

/// The gas limit that our blocks ask builders for, if nothing else is chosen.
const GAS_LIMIT: u64 = 60_000_000;
/// The port of the key manager, as in other clients.
const HTTP_PORT: u16 = 5062;

/// Reads a number above zero.
fn positive(value: Option<String>, name: &str) -> Result<u64, String> {
    match value.map(|text| text.parse::<u64>()) {
        Some(Ok(number)) if number > 0 => Ok(number),
        _ => Err(format!("{name} needs a number above zero")),
    }
}

pub fn arguments() -> Result<Vec<String>, String> {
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
        gas_limit: GAS_LIMIT,
        signer: None,
        signer_keys: None,
        nodes_tls: None,
        signer_tls: None,
        signer_cert: None,
        signer_key: None,
        api_cert: None,
        api_key: None,
        timeout_ms: 5000,
        http: false,
        http_address: None,
        http_port: HTTP_PORT,
        http_hosts: None,
        token_path: None,
        wants_builders: false,
        boost_factor: None,
        min_bid: None,
        distributed: false,
        height: None,
        chain_id: None,
        sweep_threshold: 0,
        amount: 32,
        paths: Vec::new(),
    };
    let mut arguments = arguments()?.into_iter();
    while let Some(argument) = arguments.next() {
        let (argument, joined) = parted(argument);
        if joined.is_some()
            && let "--enable-doppelganger-protection"
            | "--init-slashing-protection"
            | "--builder-proposals"
            | "--distributed"
            | "--http" = argument.as_str()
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
            "--validators-external-signer-url" => &mut options.signer,
            "--validators-external-signer-public-keys" => &mut options.signer_keys,
            "--beacon-nodes-tls-certs" => &mut options.nodes_tls,
            "--validators-external-signer-tls-certs" => &mut options.signer_tls,
            "--validators-external-signer-tls-cert-file" => &mut options.signer_cert,
            "--validators-external-signer-tls-key-file" => &mut options.signer_key,
            "--http-tls-cert" => &mut options.api_cert,
            "--http-tls-key" => &mut options.api_key,
            "--http-address" => &mut options.http_address,
            "--http-host-allowlist" => &mut options.http_hosts,
            "--http-token-path" => &mut options.token_path,
            "--http" => {
                options.http = true;
                continue;
            }
            "--gas-limit" => {
                options.gas_limit = positive(joined.or_else(|| arguments.next()), &argument)?;
                continue;
            }
            "--validators-external-signer-timeout" => {
                options.timeout_ms = positive(joined.or_else(|| arguments.next()), &argument)?;
                continue;
            }
            "--http-port" => {
                let port = positive(joined.or_else(|| arguments.next()), &argument)?;
                options.http_port = match u16::try_from(port) {
                    Ok(port) => port,
                    Err(_) => return Err("--http-port is too large".to_string()),
                };
                continue;
            }
            "--builder-boost-factor" => &mut options.boost_factor,
            "--builder-min-bid" => &mut options.min_bid,
            "--builder-proposals" => {
                options.wants_builders = true;
                continue;
            }
            "--distributed" => {
                options.distributed = true;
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
            "--height" => {
                let value = joined.or_else(|| arguments.next());
                options.height = match value.map(|text| text.parse()) {
                    Some(Ok(height)) => Some(height),
                    _ => return Err("--height needs a whole number".to_string()),
                };
                continue;
            }
            "--chain-id" => {
                options.chain_id = Some(positive(joined.or_else(|| arguments.next()), &argument)?);
                continue;
            }
            "--amount" => {
                options.amount = positive(joined.or_else(|| arguments.next()), &argument)?;
                continue;
            }
            "--sweep-threshold" => {
                let threshold = positive(joined.or_else(|| arguments.next()), &argument)?;
                options.sweep_threshold = match u16::try_from(threshold) {
                    Ok(threshold) => threshold,
                    Err(_) => return Err("--sweep-threshold is too large".to_string()),
                };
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
    let min_bid = whole(&options.min_bid, "--builder-min-bid", 0)?;
    if !options.wants_builders {
        if options.boost_factor.is_some() || options.min_bid.is_some() {
            return Err(
                "--builder-boost-factor and --builder-min-bid need --builder-proposals".to_string(),
            );
        }
        return Ok(None);
    }
    let folder = needed(&options.folder, "--data-dir")?;
    let path = format!("{folder}/{DEFINITIONS}");
    let definitions = match fs::read(&path) {
        Ok(text) => Definitions::read(&text).map_err(|reason| format!("{path}: {reason}"))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Definitions::default(),
        Err(error) => return Err(format!("{path}: {error}")),
    };
    Ok(Some(Builders {
        boost_factor,
        min_bid,
        definitions,
    }))
}

/// The files of TLS. A certificate goes with its key.
fn tls_options(options: &Options) -> Result<secure::Options, String> {
    let identity = match (&options.signer_cert, &options.signer_key) {
        (Some(cert), Some(key)) => Some((cert.clone(), key.clone())),
        (None, None) => None,
        _ => {
            return Err("--validators-external-signer-tls-cert-file and \
                        --validators-external-signer-tls-key-file go together"
                .to_string());
        }
    };
    let api = match (&options.api_cert, &options.api_key) {
        (Some(cert), Some(key)) => {
            // Read now, so that a missing file stops the start.
            secure::server_config(cert, key)?;
            Some((cert.clone(), key.clone()))
        }
        (None, None) => None,
        _ => return Err("--http-tls-cert and --http-tls-key go together".to_string()),
    };
    if api.is_some() && !options.http {
        return Err("--http-tls-cert needs --http".to_string());
    }
    Ok(secure::Options {
        api,
        nodes: secure::Files {
            roots: options.nodes_tls.clone(),
            identity: None,
        },
        signer: secure::Files {
            roots: options.signer_tls.clone(),
            identity,
        },
    })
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
    let signer_keys = match options.signer_keys.as_deref() {
        None => Some(Vec::new()),
        Some("external-signer") => None,
        Some(list) => {
            let mut keys = Vec::new();
            for text in list.split(',') {
                match fixed(text.trim()) {
                    Some(key) => keys.push(key),
                    None => return Err(format!("{text} isn't a public key")),
                }
            }
            Some(keys)
        }
    };
    if options.signer.is_none() && options.signer_keys.is_some() {
        return Err("--validators-external-signer-public-keys needs \
                    --validators-external-signer-url"
            .to_string());
    }
    let tls = tls_options(options)?;
    let manager = if options.http {
        Some(running::Manager {
            address: options.http_address.as_deref().unwrap_or("127.0.0.1"),
            port: options.http_port,
            token_path: options.token_path.as_deref(),
            hosts: options.http_hosts.as_deref(),
        })
    } else {
        None
    };
    let reason = running::run(&Settings {
        nodes: needed(&options.nodes, "--beacon-nodes")?,
        folder: needed(&options.folder, "--data-dir")?,
        keystores: needed(&options.keystores, "--validators-dir")?,
        passwords: needed(&options.passwords, "--secrets-dir")?,
        defaults: Defaults {
            fee_recipient,
            gas_limit: options.gas_limit,
            graffiti: graffiti(options.graffiti.as_deref().unwrap_or(""))?,
        },
        signer: running::Signer {
            url: options.signer.as_deref(),
            keys: signer_keys,
            timeout_ms: options.timeout_ms,
        },
        manager,
        spec,
        looks_out: options.looks_out,
        builders: builders(options)?,
        may_be_new: options.may_be_new,
        threads: options.threads,
        tls,
        distributed: options.distributed,
    })?;
    Err(reason)
}

fn only_path(options: &Options) -> Result<&str, String> {
    match options.paths.as_slice() {
        [path] => Ok(path.as_str()),
        _ => Err(format!("one file is needed\n\n{USAGE}")),
    }
}

/// The network of a file of EIP-3076, or of one with the leaves of post-quantum keys, and
/// whether it is one of those.
fn about(text: &[u8]) -> Option<(Root, bool)> {
    let file = json::parse(text).ok()?;
    let about = file.get("metadata")?;
    let root = about.get("genesis_validators_root")?;
    let version = about.get("interchange_format_version");
    let version = version.and_then(|version| version.text()).unwrap_or("");
    Some((fixed(root.text()?)?, version.starts_with("xmss-leaves-")))
}

fn import(options: &Options) -> Result<(), String> {
    let folder = needed(&options.folder, "--data-dir")?;
    let path = only_path(options)?;
    let text = read(path)?;
    let Some((network, has_leaves)) = about(&text) else {
        return Err(format!("{path} doesn't say of which network it is"));
    };
    if has_leaves {
        // The keys need their slashing protection, too, so that has to be there already.
        let (_keeper, _) = Keeper::open(folder, Some(&network), Start::Old)?;
        return Counter::open(folder, &network, &[])?
            .import(&text)
            .map_err(|error| format!("{path}: {error}"));
    }
    let _keeper = Keeper::open_importing(folder, &network, &text)
        .map_err(|error| format!("{path}: {error}"))?;
    Ok(())
}

fn export(options: &Options) -> Result<(), String> {
    let folder = needed(&options.folder, "--data-dir")?;
    let path = only_path(options)?;
    let (keeper, _) = Keeper::open(folder, None, Start::Old)?;
    fs::write(path, keeper.export()).map_err(|error| format!("{path}: {error}"))
}

/// Writes which leaves of post-quantum keys are used.
fn export_leaves(options: &Options) -> Result<(), String> {
    let folder = needed(&options.folder, "--data-dir")?;
    let path = only_path(options)?;
    let (keeper, _) = Keeper::open(folder, None, Start::Old)?;
    let Some(text) = Counter::open(folder, keeper.network(), &[])?.export() else {
        return Err(format!("{folder} has no post-quantum keys"));
    };
    let name = path.rsplit('/').next().unwrap_or(path);
    save(folder_of(path), name, text.as_bytes())
}

fn make_key(options: &Options) -> Result<(), String> {
    let [name] = options.paths.as_slice() else {
        return Err(format!("make-key needs one name\n\n{USAGE}"));
    };
    making::make(&Wish {
        keystores: needed(&options.keystores, "--validators-dir")?,
        passwords: needed(&options.passwords, "--secrets-dir")?,
        data: needed(&options.folder, "--data-dir")?,
        name,
        height: options.height,
        threads: options.threads,
    })
}

fn make_registration(options: &Options) -> Result<(), String> {
    let [name, validator] = options.paths.as_slice() else {
        return Err(format!(
            "make-registration needs the name of a key and a validator's public key\n\n{USAGE}"
        ));
    };
    let Some(validator) = fixed(validator) else {
        return Err(format!("{validator} isn't a public key"));
    };
    let Some(chain_id) = options.chain_id else {
        return Err(format!("--chain-id is missing\n\n{USAGE}"));
    };
    registering::register(&registering::Wish {
        keystores: needed(&options.keystores, "--validators-dir")?,
        passwords: needed(&options.passwords, "--secrets-dir")?,
        data: needed(&options.folder, "--data-dir")?,
        name,
        validator,
        chain_id,
        sweep_threshold: options.sweep_threshold,
    })
}

fn make_deposit(options: &Options) -> Result<(), String> {
    let [name, address] = options.paths.as_slice() else {
        return Err(format!(
            "make-deposit needs the name of a key and an address\n\n{USAGE}"
        ));
    };
    let Some(address) = fixed(address) else {
        return Err(format!("{address} isn't an address"));
    };
    registering::deposit(&registering::Stake {
        keystores: needed(&options.keystores, "--validators-dir")?,
        passwords: needed(&options.passwords, "--secrets-dir")?,
        name,
        address,
        amount: options.amount,
        sweep_threshold: options.sweep_threshold,
    })
}

/// Does what the arguments say.
pub fn main() -> ExitCode {
    let is_exit = matches!(arguments().as_deref(), Ok([first, ..]) if first == "exit");
    let done = if is_exit {
        crate::exits::after_command().and_then(crate::exits::command)
    } else {
        others()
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

/// The commands but `exit`, which reads its own options.
fn others() -> Result<(), String> {
    if matches!(arguments().as_deref(), Ok([only]) if only == "--version") {
        return stdout()
            .write_all(format!("{VERSION}\n").as_bytes())
            .map_err(|error| format!("can't print: {error}"));
    }
    match options() {
        Ok(options) => match options.command.as_str() {
            "run" => run(&options),
            "import" => import(&options),
            "export" => export(&options),
            "make-key" => make_key(&options),
            "make-registration" => make_registration(&options),
            "make-deposit" => make_deposit(&options),
            "export-leaves" => export_leaves(&options),
            "" => Err(USAGE.to_string()),
            other => Err(format!("there is no command {other}\n\n{USAGE}")),
        },
        Err(error) => Err(error),
    }
}
