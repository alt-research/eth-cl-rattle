// The commands of `beacon`.

use crate::api::VERSION;
use crate::archive::{EXPONENTS, Layers};
use crate::connection::LONG_MS;
use crate::execution::{Engine, Trouble, word};
use crate::files::{self, read_block, read_state};
use crate::follow::follow;
use crate::join::{Place, Shows, join};
use crate::node::Settings;
use crate::slashing;
use crate::threads::both;
use crate::trusted::read_checkpoint;
use beacon_api::host_names;
use engine::Status;
use enr::Record;
use json::{Json, to_hex};
use payload_hash::block_hash;
use std::env;
use std::io::{Write, stderr, stdout};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;
use std::thread::available_parallelism;
use transition::{KeyBatch, Outcome, Rooted, Shared, Step};
use types::{
    BeaconState, Checkpoint, Fork, NewPayloadRequest, Pubkey, Root, SignedBeaconBlock, Spec, Ssz,
    encode,
};

const USAGE: &str = "usage: beacon state [--config FILE] [--threads N] STATE
       beacon blocks [--config FILE] [--out FILE] [--threads N]
                     [--execution-endpoint URL --execution-jwt-secret FILE]
                     [--payload-dir FOLDER] STATE BLOCK...
       beacon diff [--config FILE] [--threads N] STATE STATE
       beacon follow [--config FILE] --checkpoint-sync-url URL --data-dir FOLDER
                     [--checkpoint-sync-tls-certs FILE]
                     [--start finalized|genesis] [--threads N]
                     [--wss-checkpoint ROOT:EPOCH] [--ignore-ws-check]
                     [--disable-eip-8560]
                     [--execution-endpoint URL --execution-jwt-secret FILE]
       beacon node [--network FOLDER | --config FILE]
                   --data-dir FOLDER --trusted-setup FILE
                   [--checkpoint-sync-url URL [--checkpoint-sync-tls-certs FILE]]
                   [--start finalized|genesis]
                   [--wss-checkpoint ROOT:EPOCH] [--ignore-ws-check]
                   [--bootnodes ENR,...] [--node-key FILE] [--gossipsub-port PORT]
                   [--discovery.port PORT] [--listen-address IP]
                   [--discovery.advertise-ip IP[,IP]] [--disable-upnp]
                   [--disable-eip-8560]
                   [--discovery.target-peers N] [--custody-group-count N]
                   [--threads N] [--light-client-server true|false]
                   [--http-address IP] [--api-port PORT] [--metrics-port PORT]
                   [--http-host-allowlist NAME,...]
                   [--http-tls-cert FILE --http-tls-key FILE]
                   [--execution-endpoint URL --execution-jwt-secret FILE]
                   [--builder URL [--builder-tls-certs FILE]]
                   [--allow-private-builder-urls]
                   [--archive [--hierarchy-exponents A,B]]
                   [--slasher [--slasher-dir FOLDER] [--slasher-broadcast [true|false]]
                    [--slasher-history-length EPOCHS] [--slasher-chunk-size EPOCHS]
                    [--slasher-validator-chunk-size N] [--slasher-update-period SECONDS]
                    [--slasher-slot-offset SECONDS]]
       beacon --version

`state` says what a state holds. `blocks` applies blocks in order to the state
before them, and checks each one, but not what its transactions do unless
--execution-endpoint is given. It stops at the first that isn't valid. --out
gets the state after the last one. Before the first of four or more blocks, the
public keys of the active validators are decompressed on N threads, or on as
many as the machine has cores. With --threads 1 there are no threads, and each
key is decompressed when it is first used. Each command also makes the hash trees
of a state that it reads on N threads, so that its root is quick. With --threads 1
that waits until the root is first needed.
With --execution-endpoint, each payload goes to the execution client through
the Engine API. --execution-jwt-secret names their shared secret in hexadecimal.
From Gloas on, give --payload-dir FOLDER to check signed payload envelopes in
FOLDER/SLOT.ssz (decimal slot). This is required with --execution-endpoint.
A payload that the next block skips needs no file. The last block needs one.
`diff` says where two states differ.
`follow` follows the chain of another node through its Beacon API. It
starts from that node's last final state, or from the genesis, applies each block
and checks it, hands the payloads to the execution client, and says which block is
the head and what is final. Once it has the head, it also fetches the blocks and
payloads from before its first state, as far back as the specs want them kept,
and checks their signatures. All that it needs to go on after a restart is in
FOLDER. It has to trust the node for the first state, and for whether the blobs of
a block can be had.
`node` does the same without that trust: it joins the network, and gets the blocks,
their payloads and their data columns from many nodes. Only for the first state it needs
a node with a Beacon API, or the state of the genesis: --network names a folder with
the network's config.yaml and genesis.ssz. --trusted-setup names the file trusted_setup_4096.json of
the consensus specs. It listens on TCP port 9001 and UDP port 9000, unless other
ports are given, and for QUIC on UDP port 9001, or --quic-port, unless
--disable-quic. It listens on these ports over IPv4 and IPv6, or on the address
of --listen-address, and 0.0.0.0 there is IPv4 alone. Others reach it at the
addresses of --discovery.advertise-ip, one of each family, or at what they see and
at this machine's public IPv6 address. Behind a home router, it asks the router to
pass the ports of IPv4 on, with UPnP or NAT-PMP, unless --disable-upnp. It wants to
be connected with 64 nodes, and says goodbye to more, but keeps the last ones of
each subnet that it needs. It checks the columns of 8 custody groups of each block and
keeps those of 4, or of up to 128 with --custody-group-count. With validators it keeps
one group for each 32 ETH that they have, and at least 8. Its key is in FOLDER, unless
--node-key names another file. With --api-port it serves a part of the Beacon API, and
with --metrics-port numbers for Prometheus, both on 127.0.0.1 unless --http-address
says otherwise. Whoever can reach the API can ask for whole states.
While the API is on 127.0.0.1 without TLS, clients have to call this machine localhost or
by an address, and what a browser sends for a web page from elsewhere is refused, so that
no page in a browser here can use the API. The same goes for the metrics.
--http-host-allowlist adds names, such as one that a proxy passes on, and sets both limits
if they are elsewhere or have TLS. * allows any name and any page.
With --http-tls-cert and --http-tls-key, PEM files of a certificate and its key (P-256
or Ed25519, where P-256 works with more clients), the API has TLS 1.3, and the metrics
don't.
It serves light clients too, on the network and on the API, unless
--light-client-server is false.
With --builder, up to Fulu, it asks a relay or MEV-Boost at URL for payloads, as
http://HOST:PORT or http://0xKEY@HOST:PORT with the key that signs the bids.
From Gloas on, it asks the builders that its validator clients name for bids, and
hands them their preferences and signed blocks. It only connects to their addresses on
the internet, unless --allow-private-builder-urls also lets it reach this machine and
private networks.
With --archive, its API also answers with each state since its first one, once it is
final: the node then keeps all blocks, a whole state for each 2^B slots and how the
state differs from that one every 2^A slots, with 8 and 15 unless
--hierarchy-exponents gives others. On mainnet, that is every 8 epochs and every 1,024.
An old state is made from these and the blocks after them, which can take some seconds
or more; the answer waits for it.
With --slasher, it looks for validators that signed two blocks for one slot, two
votes for one target, or a vote that surrounds another, in the blocks and messages
that it checked. It compares votes of the last 4096 epochs, or of
--slasher-history-length, and keeps them in FOLDER/slasher, or in --slasher-dir. Its
proposers put the slashings into blocks, and unless --slasher-broadcast is false it
sends them to other nodes. Every 12 seconds, or --slasher-update-period, 10.5 seconds
into a slot, or --slasher-slot-offset, it compares what came. A folder is read only
with the --slasher-chunk-size and --slasher-validator-chunk-size that made it: 16
epochs and 256 validators to a file, unless others are given.

Both refuse to go on from a state that is so old that another chain could have been made
up since then, unless --ignore-ws-check is given. With --wss-checkpoint, they stop if
the final chain doesn't have the block ROOT at the start of EPOCH.

From an epoch that the network's config.yaml names, and until Izar, both refuse blocks
that slash attesters, as EIP-8560 says: 501248 on mainnet, 373880 on Sepolia and 148672 on
Hoodi, all on January 7, 2027. --disable-eip-8560 turns that off. It is only of use if most
others turn it off too.

The node of --checkpoint-sync-url, the builder and the execution client can be at
https:// addresses, with TLS 1.3. Their certificates are always checked: against the
roots of --checkpoint-sync-tls-certs or --builder-tls-certs, which replace the
system's, or else against the system's roots (SSL_CERT_FILE, or the usual file of the
system). Several files can be given with commas between them.

An option's value can also come after an equals sign, as in --threads=4.

States and blocks are SSZ files, as the Beacon API gives them. Files that end in
.ssz_snappy are compressed. Without --config, they are of mainnet.";

/// The names that clients of the API may call this machine besides its addresses, and those of
/// the metrics if there is no TLS. `None` if any will do. That is so with TLS, whose certificate
/// has the name, or if others can reach it anyway.
pub(crate) fn hosts(options: &Options, has_tls: bool) -> Option<Vec<String>> {
    let is_only_here = options.http.starts_with("127.") && !has_tls;
    host_names(options.hosts.as_deref(), is_only_here)
}

/// How many slots in a row can be without a block: about two weeks on mainnet.
const MOST_SLOTS: u64 = 100_000;

pub(crate) struct Options {
    command: String,
    pub(crate) spec: Spec,
    out: Option<String>,
    threads: usize,
    engine: Option<String>,
    jwt: Option<String>,
    payload_dir: Option<String>,
    source: Option<String>,
    folder: Option<String>,
    start: Option<String>,
    key: Option<String>,
    setup: Option<String>,
    tcp: u16,
    udp: u16,
    /// The UDP port of QUIC, if it is another than the TCP port's number, and whether QUIC
    /// is off.
    quic: Option<u16>,
    no_quic: bool,
    archive: bool,
    /// The exponents of the archive's layers, if --hierarchy-exponents gives them.
    exponents: Option<(u32, u32)>,
    /// Where to listen, and where others reach this node, if the user knows.
    listen: IpAddr,
    ip: Option<Ipv4Addr>,
    ip6: Option<Ipv6Addr>,
    /// Whether to ask the router to map the ports.
    maps_ports: bool,
    /// Whether attesters can always be slashed, also when the network turns that off.
    slashes_always: bool,
    bootnodes: Vec<Record>,
    target: usize,
    groups: u64,
    /// The configuration file, and the state of the genesis beside it.
    config: Option<Json>,
    genesis: Option<String>,
    http: String,
    /// The names that clients may call this machine, with commas between them.
    hosts: Option<String>,
    api: Option<u16>,
    metrics: Option<u16>,
    builder: Option<String>,
    builder_roots: Option<String>,
    source_roots: Option<String>,
    api_cert: Option<String>,
    api_key: Option<String>,
    paths: Vec<String>,
    light: bool,
    ignores_age: bool,
    trusted: Option<Checkpoint>,
    slasher: bool,
    slasher_dir: Option<String>,
    /// The slasher's history, the epochs and the validators of a file, and when it
    /// compares, in milliseconds.
    slasher_history: u64,
    slasher_epochs: u64,
    slasher_validators: u64,
    slasher_update_ms: u64,
    slasher_offset_ms: u64,
    slasher_broadcast: bool,
    /// Whether builders that validator clients name may be in private networks.
    private_builders: bool,
}

/// Prints a text. Unlike `println!`, this doesn't panic if nobody reads it.
pub fn print(text: &str) -> Result<(), String> {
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

/// A number above zero.
fn number<T: std::str::FromStr + PartialOrd + From<u8>>(
    name: &str,
    value: &str,
) -> Result<T, String> {
    match value.parse() {
        Ok(number) if number > T::from(0) => Ok(number),
        _ => Err(format!("--{name} needs a number above zero")),
    }
}

/// Seconds, with up to three decimals, in milliseconds.
pub fn seconds_in_ms(name: &str, value: &str) -> Result<u64, String> {
    let wrong = || format!("--{name} needs a number of seconds");
    let (whole, part) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty() || part.len() > 3 {
        return Err(wrong());
    }
    let whole: u64 = whole.parse().map_err(|_| wrong())?;
    let mut thousandths = 0u64;
    let mut scale = 100u64;
    for digit in part.bytes() {
        if !digit.is_ascii_digit() {
            return Err(wrong());
        }
        thousandths =
            thousandths.saturating_add(u64::from(digit.saturating_sub(b'0')).saturating_mul(scale));
        scale /= 10;
    }
    Ok(whole.saturating_mul(1000).saturating_add(thousandths))
}

fn slasher_options(options: &Options, folder: &str) -> Option<slashing::Options> {
    if !options.slasher {
        return None;
    }
    let mut config = slasher::Config::new(options.spec.slots_per_epoch);
    config.history = options.slasher_history;
    config.epochs = options.slasher_epochs;
    config.validators = options.slasher_validators;
    Some(slashing::Options {
        folder: match &options.slasher_dir {
            Some(dir) => dir.clone(),
            None => format!("{folder}/slasher"),
        },
        config,
        update_ms: options.slasher_update_ms,
        offset_ms: options.slasher_offset_ms,
        broadcast: options.slasher_broadcast,
    })
}

/// The options that are true or false, and true without a value, as in Lighthouse.
const BOOLEANS: [&str; 1] = ["slasher-broadcast"];

/// The options that take no value.
const FLAGS: [&str; 7] = [
    "allow-private-builder-urls",
    "archive",
    "disable-eip-8560",
    "disable-quic",
    "disable-upnp",
    "ignore-ws-check",
    "slasher",
];

impl Options {
    fn set_flag(&mut self, name: &str) {
        match name {
            "disable-eip-8560" => self.slashes_always = true,
            "disable-quic" => self.no_quic = true,
            "disable-upnp" => self.maps_ports = false,
            "ignore-ws-check" => self.ignores_age = true,
            "archive" => self.archive = true,
            "slasher" => self.slasher = true,
            "allow-private-builder-urls" => self.private_builders = true,
            _ => {}
        }
    }

    /// The UDP port of QUIC, unless it is off. Like ethlambda and Prysm, it has the TCP
    /// port's number unless it is given.
    fn quic_port(&self) -> Option<u16> {
        if self.no_quic {
            None
        } else {
            Some(self.quic.unwrap_or(self.tcp))
        }
    }

    fn set_config(&mut self, path: &str) -> Result<(), String> {
        let text = files::read(path)?;
        self.spec = config::read(&text).map_err(|error| format!("{path}: {error}"))?;
        self.config = Some(yaml::parse(&text).map_err(|_| format!("{path} isn't YAML"))?);
        Ok(())
    }

    /// Takes an option. Gives whether there is one with this name.
    fn set(&mut self, name: &str, value: String) -> Result<bool, String> {
        match name {
            "config" => self.set_config(&value)?,
            "network" => {
                self.set_config(&format!("{value}/config.yaml"))?;
                self.genesis = Some(format!("{value}/genesis.ssz"));
            }
            "http-address" => match value.parse::<Ipv4Addr>() {
                Ok(_) => self.http = value,
                Err(_) => return Err(format!("{value} isn't an IPv4 address")),
            },
            "api-port" => self.api = Some(number(name, &value)?),
            "http-host-allowlist" => self.hosts = Some(value),
            "http-tls-cert" => self.api_cert = Some(value),
            "http-tls-key" => self.api_key = Some(value),
            "metrics-port" => self.metrics = Some(number(name, &value)?),
            "out" => self.out = Some(value),
            "payload-dir" => self.payload_dir = Some(value),
            "execution-endpoint" => self.engine = Some(value),
            "execution-jwt-secret" => self.jwt = Some(value),
            "builder" => self.builder = Some(value),
            "builder-tls-certs" => self.builder_roots = Some(value),
            "checkpoint-sync-url" => self.source = Some(value),
            "checkpoint-sync-tls-certs" => self.source_roots = Some(value),
            "data-dir" => self.folder = Some(value),
            "start" => self.start = Some(value),
            "wss-checkpoint" => match read_checkpoint(&value) {
                Some(checkpoint) => self.trusted = Some(checkpoint),
                None => return Err(format!("{value} isn't ROOT:EPOCH")),
            },
            "node-key" => self.key = Some(value),
            "trusted-setup" => self.setup = Some(value),
            "threads" => self.threads = number(name, &value)?,
            "slasher-dir" => self.slasher_dir = Some(value),
            "slasher-history-length" => self.slasher_history = number(name, &value)?,
            "slasher-chunk-size" => self.slasher_epochs = number(name, &value)?,
            "slasher-validator-chunk-size" => self.slasher_validators = number(name, &value)?,
            "slasher-update-period" => {
                self.slasher_update_ms = seconds_in_ms(name, &value)?.max(1);
            }
            "slasher-slot-offset" => self.slasher_offset_ms = seconds_in_ms(name, &value)?,
            "slasher-broadcast" => match value.as_str() {
                "true" => self.slasher_broadcast = true,
                "false" => self.slasher_broadcast = false,
                _ => return Err("--slasher-broadcast is true or false".to_string()),
            },
            "light-client-server" => match value.as_str() {
                "true" => self.light = true,
                "false" => self.light = false,
                _ => return Err("--light-client-server is true or false".to_string()),
            },
            "gossipsub-port" => self.tcp = number(name, &value)?,
            "discovery.port" => self.udp = number(name, &value)?,
            "quic-port" => self.quic = Some(number(name, &value)?),
            "discovery.target-peers" => self.target = number(name, &value)?,
            "custody-group-count" => self.groups = number(name, &value)?,
            "hierarchy-exponents" => {
                let wrong = || format!("--{name} needs two numbers, such as 8,15");
                let (first, second) = value.split_once(',').ok_or_else(wrong)?;
                let first = first.parse().map_err(|_| wrong())?;
                let second = second.parse().map_err(|_| wrong())?;
                if Layers::of(first, second).is_none() {
                    return Err(format!(
                        "--{name} needs a lower number before a higher one, from 5 to 32"
                    ));
                }
                self.exponents = Some((first, second));
            }
            "discovery.advertise-ip" => {
                for text in value.split(',') {
                    match text.trim().parse::<IpAddr>() {
                        Ok(IpAddr::V4(ip)) => self.ip = Some(ip),
                        Ok(IpAddr::V6(ip)) => self.ip6 = Some(ip),
                        Err(_) => return Err(format!("{text} isn't an IP address")),
                    }
                }
            }
            "listen-address" => match value.parse::<IpAddr>() {
                Ok(ip) => self.listen = ip,
                Err(_) => return Err(format!("{value} isn't an IP address")),
            },
            "bootnodes" => {
                for text in value.split(',') {
                    match Record::from_text(text.trim()) {
                        Ok(record) => self.bootnodes.push(record),
                        Err(_) => return Err(format!("{text} isn't a node's record")),
                    }
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

pub(crate) fn options(arguments: Vec<String>) -> Result<Options, String> {
    let mut options = Options {
        command: String::new(),
        spec: Spec::mainnet(Fork::Phase0),
        out: None,
        threads: cores(),
        engine: None,
        jwt: None,
        payload_dir: None,
        source: None,
        folder: None,
        start: None,
        key: None,
        setup: None,
        tcp: 9001,
        udp: 9000,
        quic: None,
        no_quic: false,
        archive: false,
        exponents: None,
        listen: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ip: None,
        ip6: None,
        maps_ports: true,
        slashes_always: false,
        bootnodes: Vec::new(),
        target: 64,
        groups: 0,
        config: None,
        genesis: None,
        http: "127.0.0.1".to_string(),
        hosts: None,
        api: None,
        metrics: None,
        builder: None,
        builder_roots: None,
        source_roots: None,
        api_cert: None,
        api_key: None,
        paths: Vec::new(),
        light: true,
        ignores_age: false,
        trusted: None,
        slasher: false,
        slasher_dir: None,
        slasher_history: 4096,
        slasher_epochs: 16,
        slasher_validators: 256,
        slasher_update_ms: 12_000,
        slasher_offset_ms: 10_500,
        slasher_broadcast: true,
        private_builders: false,
    };
    let mut arguments = arguments.into_iter().peekable();
    while let Some(argument) = arguments.next() {
        if let Some(name) = argument.strip_prefix("--") {
            if FLAGS.contains(&name) {
                options.set_flag(name);
                continue;
            }
            let is_bare = |next: Option<&String>| {
                BOOLEANS.contains(&name)
                    && !matches!(next.map(String::as_str), Some("true" | "false"))
            };
            let (name, value) = match name.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None if is_bare(arguments.peek()) => (name, Some("true".to_string())),
                None => (name, arguments.next()),
            };
            let Some(value) = value else {
                return Err(format!("--{name} needs a value"));
            };
            if !options.set(name, value)? {
                return Err(format!("there is no option --{name}"));
            }
        } else if options.command.is_empty() {
            options.command = argument;
        } else {
            options.paths.push(argument);
        }
    }
    // The network's settings can come after this option.
    if options.slashes_always {
        options.spec.attester_slashings_disabled_epoch = types::FAR_FUTURE;
    }
    Ok(options)
}

/// How many threads can run at once.
fn cores() -> usize {
    match available_parallelism() {
        Ok(cores) => cores.get(),
        Err(_) => 1,
    }
}

/// With fewer keys than this for a thread, the keys aren't checked together,
/// which is most of the gain.
const FEWEST_KEYS: usize = 1024;

/// A block needs the keys of about one validator in 32. So for fewer blocks than
/// this, decompressing all keys ahead takes longer than it saves.
const FEWEST_BLOCKS: usize = 4;

/// Decompresses public keys on up to `threads` threads.
pub(crate) fn decompress(pubkeys: &[Pubkey], threads: usize) -> Vec<KeyBatch> {
    let half = pubkeys.len() / 2;
    let (Some(left), Some(right)) = (pubkeys.get(..half), pubkeys.get(half..)) else {
        return vec![KeyBatch::of(pubkeys)];
    };
    if threads < 2 || half < FEWEST_KEYS {
        return vec![KeyBatch::of(pubkeys)];
    }
    let (mut batches, more) = both(
        || decompress(left, threads / 2),
        || decompress(right, threads - threads / 2),
    );
    for batch in more {
        batches.push(batch);
    }
    batches
}

/// Decompresses the public keys of the active validators on several threads,
/// so that the first blocks don't have to. Only the time changes: a key that
/// is left out here is decompressed when it is first used.
pub fn learn_keys(step: &mut Step, threads: usize, blocks: usize) {
    if threads < 2 || blocks < FEWEST_BLOCKS {
        return;
    }
    let epoch = step.current_epoch();
    let pubkeys = step.shared.new_keys(&step.state.validators, epoch);
    for batch in &decompress(&pubkeys, threads) {
        step.shared.take_keys(batch);
    }
}

pub(crate) fn run(arguments: Vec<String>) -> Result<bool, String> {
    if matches!(arguments.as_slice(), [only] if only == "--version") {
        print(&format!("{VERSION}\n"))?;
        return Ok(true);
    }
    let options = options(arguments)?;
    if options.payload_dir.is_some() && options.command != "blocks" {
        return Err("--payload-dir is only for blocks".to_string());
    }
    match options.command.as_str() {
        "state" => state(&options),
        "blocks" => blocks(&options),
        "diff" => diff(&options),
        "follow" => follow_node(&options),
        "node" => join_network(options),
        "" => Err(USAGE.to_string()),
        other => Err(format!("there is no command {other}\n\n{USAGE}")),
    }
}

/// Does what the arguments say.
pub fn main() -> ExitCode {
    match arguments().and_then(run) {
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
        let (s, mut state) = read_state(&options.spec, path, options.threads)?;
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
    let (s, left) = read_state(&options.spec, left, options.threads)?;
    let (other, right) = read_state(&options.spec, right, options.threads)?;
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

/// The execution client's address and the file with the secret.
fn engine_options(options: &Options) -> Result<Option<(&str, &str)>, String> {
    match (&options.engine, &options.jwt) {
        (Some(url), Some(jwt)) => Ok(Some((url.as_str(), jwt.as_str()))),
        (None, None) => Ok(None),
        _ => Err("--execution-endpoint and --execution-jwt-secret go together".to_string()),
    }
}

/// The name of the state to start from.
fn start(options: &Options) -> Result<&str, String> {
    match options.start.as_deref() {
        None | Some("finalized") => Ok("finalized"),
        Some("genesis") => Ok("genesis"),
        Some(_) => Err("--start is finalized or genesis".to_string()),
    }
}

fn follow_node(options: &Options) -> Result<bool, String> {
    let (Some(url), Some(folder)) = (&options.source, &options.folder) else {
        return Err("follow needs --checkpoint-sync-url and --data-dir".to_string());
    };
    let settings = Settings {
        spec: &options.spec,
        folder,
        start: start(options)?,
        engine: engine_options(options)?,
        threads: options.threads,
        light: false,
        ignores_age: options.ignores_age,
        trusted: options.trusted,
    };
    follow(&settings, url, options.source_roots.as_deref())
}

fn join_network(mut options: Options) -> Result<bool, String> {
    let bootnodes = std::mem::take(&mut options.bootnodes);
    let tls = match (options.api_cert.take(), options.api_key.take()) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        _ => return Err("--http-tls-cert and --http-tls-key go together".to_string()),
    };
    if tls.is_some() && options.api.is_none() {
        return Err("--http-tls-cert needs --api-port".to_string());
    }
    let shows = if options.api.is_some() || options.metrics.is_some() {
        let Some(config) = options.config.take() else {
            return Err("--api-port and --metrics-port need --config or --network".to_string());
        };
        Some(Shows {
            ip: options.http.clone(),
            api: options.api,
            metrics: options.metrics,
            hosts: hosts(&options, tls.is_some()),
            metrics_hosts: hosts(&options, false),
            tls,
            config,
        })
    } else {
        None
    };
    let (Some(folder), Some(setup)) = (&options.folder, &options.setup) else {
        return Err("node needs --data-dir and --trusted-setup".to_string());
    };
    let settings = Settings {
        spec: &options.spec,
        folder,
        start: start(&options)?,
        engine: engine_options(&options)?,
        threads: options.threads,
        light: options.light,
        ignores_age: options.ignores_age,
        trusted: options.trusted,
    };
    let place = Place {
        key: options.key.as_deref(),
        setup,
        tcp: options.tcp,
        udp: options.udp,
        quic: options.quic_port(),
        listen: options.listen,
        ip: options.ip,
        ip6: options.ip6,
        maps_ports: options.maps_ports,
        bootnodes,
        target: options.target,
        groups: options.groups,
        genesis: options.genesis.clone(),
        shows,
        builder: options.builder.clone(),
        builder_roots: options.builder_roots.clone(),
        private_builders: options.private_builders,
        source_roots: options.source_roots.clone(),
        archive: archive_layers(&options)?,
        slasher: slasher_options(&options, folder),
    };
    join(&settings, options.source.as_deref(), place)
}

/// The layers of the archive, with --archive.
pub(crate) fn archive_layers(options: &Options) -> Result<Option<Layers>, String> {
    if !options.archive {
        return match options.exponents {
            Some(_) => Err("--hierarchy-exponents needs --archive".to_string()),
            None => Ok(None),
        };
    }
    let (first, second) = options.exponents.unwrap_or(EXPONENTS);
    Ok(Layers::of(first, second))
}

/// Applies a block, and checks its signatures and its state's root on up to `threads` threads.
fn apply(step: &mut Step, block: &Rooted, threads: usize) -> Outcome {
    let mut unchecked = step.apply_rooted(block)?;
    cores::check_block(&step.s, step.state, step.shared, &mut unchecked, threads)
}

fn blocks(options: &Options) -> Result<bool, String> {
    let [first, paths @ ..] = options.paths.as_slice() else {
        return Err("no state is given".to_string());
    };
    if paths.is_empty() {
        return Err("no blocks are given".to_string());
    }
    let mut engine = match engine_options(options)? {
        Some((url, jwt)) => Some(Engine::connect(url, jwt, LONG_MS)?),
        None => None,
    };
    let (s, mut state) = read_state(&options.spec, first, options.threads)?;
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    learn_keys(&mut step, options.threads, paths.len());
    let mut is_valid = true;
    let mut ahead = None;
    for (index, path) in paths.iter().enumerate() {
        let (at, signed) = match ahead.take() {
            Some(block) => block,
            None => read_block(&options.spec, path)?,
        };
        let rooted = Rooted::new(&at, &signed);
        let block_root = rooted.root();
        let root = to_hex(&block_root);
        let slot = signed.message.slot;
        // Without a clock, nothing else stops a slot that is far ahead.
        if slot > step.state.slot.saturating_add(MOST_SLOTS) {
            return Err(format!("{path}: slot {slot} is too far ahead"));
        }
        let mut outcome = match apply(&mut step, &rooted, options.threads) {
            Ok(()) => check_payload_hash(&at, &signed).map_err(|reason| reason.to_string()),
            Err(invalid) => Err(invalid.0.to_string()),
        };
        let mut note = String::new();
        if outcome.is_ok() && at.has(Fork::Gloas) {
            if let Some(folder) = &options.payload_dir {
                // A child can leave its parent's payload out. Look one block ahead
                // before telling the execution client which payload is the head.
                if let Some(next) = paths.get(index.saturating_add(1)) {
                    ahead = Some(read_block(&options.spec, next)?);
                }
                let skipped = ahead.as_ref().is_some_and(|(_, next)| {
                    let bid = &next.message.body.signed_execution_payload_bid.message;
                    next.message.parent_root == block_root
                        && bid.parent_block_hash == step.state.latest_block_hash
                });
                if skipped {
                    note = ", payload skipped".to_string();
                } else {
                    let file = format!("{folder}/{slot}.ssz");
                    step.payload_request = Some(read_payload(&mut step, &file, &block_root)?);
                }
            } else if engine.is_some() {
                return Err(format!(
                    "{path}: --execution-endpoint needs --payload-dir from Gloas on"
                ));
            }
        }
        if outcome.is_ok()
            && let Some(engine) = &mut engine
            && let Some(request) = step.payload_request.take()
        {
            match execute(engine, &at, &request)? {
                Ok(None) => {}
                Ok(Some(word)) => note = format!(", but the execution client says {word}"),
                Err(word) => outcome = Err(format!("the execution client says {word}")),
            }
        }
        match outcome {
            Ok(()) => print(&format!("{slot} {root} is valid{note}\n"))?,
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

/// Reads a signed envelope for the block just applied. Its hash also covers
/// the transactions, which only an execution client can execute.
fn read_payload(step: &mut Step, path: &str, root: &Root) -> Result<NewPayloadRequest, String> {
    let signed = files::parse_envelope(&step.s, &files::read(path)?, path)?;
    let header = &step.state.latest_block_header;
    let (parent, slot) = (header.parent_root, header.slot);
    let request = fork_choice::verify_envelope(step, &signed, root, &parent, slot)
        .map_err(|invalid| format!("{path}: {}", invalid.0))?;
    let payload = &request.execution_payload;
    if block_hash(&step.s, payload, &parent, &request.execution_requests) != payload.block_hash {
        return Err(format!("{path}: its payload has another hash"));
    }
    Ok(request)
}

/// Hands a payload to the execution client and makes it the head. Gives
/// nothing if the client says that it is valid, a word if it can't tell yet,
/// and a word as an error if it isn't valid.
fn execute(
    engine: &mut Engine,
    s: &Spec,
    request: &NewPayloadRequest,
) -> Result<Result<Option<String>, String>, String> {
    let Some(status) = engine.new_payload(s, request).map_err(Trouble::reason)? else {
        return Ok(Ok(None));
    };
    match status.status {
        Status::Valid => {}
        Status::Syncing | Status::Accepted => return Ok(Ok(Some(word(&status)))),
        Status::Invalid | Status::InvalidBlockHash => return Ok(Err(word(&status))),
    }
    let head = engine
        .forkchoice(s, &request.execution_payload.block_hash, &[0; 32], &[0; 32])
        .map_err(Trouble::reason)?;
    Ok(match head.status {
        Status::Valid => Ok(None),
        Status::Syncing | Status::Accepted => Ok(Some(word(&head))),
        Status::Invalid | Status::InvalidBlockHash => Err(word(&head)),
    })
}

/// Checks that a payload has the hash that the block says. Only an execution
/// client can check the rest of it.
pub fn check_payload_hash(s: &Spec, signed: &SignedBeaconBlock) -> Result<(), &'static str> {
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
