// `validator exit`: validators leave for good. And the key manager's route that signs an exit
// without sending it.
//
// The command asks the node for the network, its settings and the validators, and refuses
// unless each exit can be valid: `validator_core::exits` has the rules. It signs before it
// asks, so that a key or a signer that doesn't work is found first, but nothing leaves the
// program until the user has typed that they want it. Then it sends the exits and waits until
// the chain has them.
//
// It needs no lock on the keystores: an exit can't be slashed, and the validator client goes on
// with its duties until the validator has left, which it has to.

use crate::board::log;
use crate::clock::{now, pause};
use crate::commands::{arguments, parted};
use crate::connection::Connection;
use crate::keymanager::{Manager, remote};
use crate::keys::{Job, Remote, Sealed, Unsealed, ask, unseal_all};
use crate::nodes::Nodes;
use crate::secure::{self, Files};
use beacon_api::to_json;
use bls::{SecretKey, verify};
use http::{Address, Response, get, post_to};
use json::to_hex;
use keystore::Keystore;
use std::fs;
use std::io::{Write, stdin, stdout};
use std::thread::available_parallelism;
use types::{FAR_FUTURE, Fork, Pubkey, Root, SignedVoluntaryExit, Spec, VoluntaryExit};
use validator_core::answers::{Genesis, read_genesis, read_spec, read_syncing};
use validator_core::exits::{
    Standing, Why, check, check_network, check_node, check_settings, leaving, read_pending,
    read_standings, seconds_until,
};
use validator_core::keymanager::{error, signed_exit};
use validator_core::signing::Chain;

pub const USAGE: &str =
    "usage: validator exit [--beacon-node URL [--beacon-nodes-tls-certs FILE[,FILE...]]]
                     [--keystore FILE --password-file FILE]...
                     [--validators-external-signer-url URL
                      --validators-external-signer-public-keys KEY[,KEY...]
                      [--validators-external-signer-tls-certs FILE]
                      [--validators-external-signer-tls-cert-file FILE
                       --validators-external-signer-tls-key-file FILE]]
                     [--epoch N] [--presign] [--no-confirmation] [--no-wait]
                     [--config FILE] [--genesis-validators-root ROOT]

An exit takes validators out of the network for good: they stop earning, their stake is
paid out to their withdrawal address some days later, and nothing can undo it, not even
with the same keys. A new deposit would make a new validator.

`exit` asks the node (--beacon-node, http://localhost:5052 unless given) for the
network and the validators, and refuses unless each exit can be valid: the validator is
active, has been active for SHARD_COMMITTEE_PERIOD epochs, isn't leaving yet and waits
for no partial withdrawal, and the node is synced. Then it signs, says what it is
about to do, and sends only when `Exit my validator` is typed, unless --no-confirmation
is given. Afterwards it waits until the chain has the exits, unless --no-wait is given,
and says when the validators leave and can withdraw. Keep them running until then.

Keys are keystores, each with a --password-file (one for all, or one for each), or in a
remote signer such as Web3Signer. --epoch is the first epoch in which the exit is valid:
the current one unless given. With --presign, the exits are only signed and written to
the standard output, one in JSON on each line, for the Beacon API's
POST /eth/v1/beacon/pool/voluntary_exits. Whoever has one can send it, also years later.

The options for TLS are for https:// addresses, and mean what they do for
`validator run`.

--config names the network's config.yaml and --genesis-validators-root its root. If the
node's are others, nothing is signed.";

/// The phrase that has to be typed.
const PHRASE: &str = "Exit my validator";
/// The port of a node whose address has none.
const NODE_PORT: u16 = 5052;
/// How long the node has for each answer.
const ASK_MS: u64 = 30_000;
/// The longest answer: a list of all partial withdrawals that wait.
const MOST_BODY: usize = 64 << 20;
/// How many epochs it waits for the chain to take the exits.
const WAIT_EPOCHS: u64 = 3;

struct Options {
    node: String,
    keystores: Vec<String>,
    passwords: Vec<String>,
    signer: Option<String>,
    signer_keys: Vec<Pubkey>,
    /// The files of TLS for the node and for the signer
    node_tls: Files,
    signer_tls: Files,
    epoch: Option<u64>,
    is_for_later: bool,
    asks: bool,
    waits: bool,
    config: Option<String>,
    root: Option<Root>,
}

/// Reads bytes in hexadecimal, with 0x before them.
fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    if !text.starts_with("0x") {
        return None;
    }
    <[u8; N]>::try_from(json::hex(text)?.as_slice()).ok()
}

fn options(arguments: Vec<String>) -> Result<Options, String> {
    let mut options = Options {
        node: format!("http://localhost:{NODE_PORT}"),
        keystores: Vec::new(),
        passwords: Vec::new(),
        signer: None,
        signer_keys: Vec::new(),
        node_tls: Files::default(),
        signer_tls: Files::default(),
        epoch: None,
        is_for_later: false,
        asks: true,
        waits: true,
        config: None,
        root: None,
    };
    let (mut cert, mut key) = (None, None);
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let (argument, joined) = parted(argument);
        if argument == "--help" {
            return Err(USAGE.to_string());
        }
        let is_flag = matches!(
            argument.as_str(),
            "--presign" | "--no-confirmation" | "--no-wait"
        );
        if is_flag {
            if joined.is_some() {
                return Err(format!("{argument} takes no value"));
            }
            match argument.as_str() {
                "--presign" => options.is_for_later = true,
                "--no-confirmation" => options.asks = false,
                _ => options.waits = false,
            }
            continue;
        }
        if !argument.starts_with("--") {
            return Err(format!(
                "exit takes only options, not {argument}\n\n{USAGE}"
            ));
        }
        let Some(value) = joined.or_else(|| arguments.next()) else {
            return Err(format!("{argument} needs a value"));
        };
        match argument.as_str() {
            "--beacon-node" => options.node = value,
            "--keystore" => options.keystores.push(value),
            "--password-file" => options.passwords.push(value),
            "--validators-external-signer-url" => options.signer = Some(value),
            "--validators-external-signer-public-keys" => {
                for text in value.split(',') {
                    match fixed(text.trim()) {
                        Some(key) => options.signer_keys.push(key),
                        None => return Err(format!("{text} isn't a public key")),
                    }
                }
            }
            "--beacon-nodes-tls-certs" => options.node_tls.roots = Some(value),
            "--validators-external-signer-tls-certs" => options.signer_tls.roots = Some(value),
            "--validators-external-signer-tls-cert-file" => cert = Some(value),
            "--validators-external-signer-tls-key-file" => key = Some(value),
            "--epoch" => match value.parse::<u64>() {
                Ok(epoch) if epoch < FAR_FUTURE => options.epoch = Some(epoch),
                _ => return Err("--epoch needs a whole number".to_string()),
            },
            "--config" => options.config = Some(value),
            "--genesis-validators-root" => match fixed(&value) {
                Some(root) => options.root = Some(root),
                None => return Err(format!("{value} isn't a root")),
            },
            other => return Err(format!("there is no option {other}\n\n{USAGE}")),
        }
    }
    options.signer_tls.identity = match (cert, key) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        _ => {
            return Err("--validators-external-signer-tls-cert-file and \
                        --validators-external-signer-tls-key-file go together"
                .to_string());
        }
    };
    let (keystores, passwords) = (options.keystores.len(), options.passwords.len());
    if passwords != keystores && !(passwords == 1 && keystores > 1) {
        return Err("each --keystore needs a --password-file, or one is for all".to_string());
    }
    if options.signer.is_some() != !options.signer_keys.is_empty() {
        return Err("--validators-external-signer-url and \
                    --validators-external-signer-public-keys come together"
            .to_string());
    }
    if keystores == 0 && options.signer_keys.is_empty() {
        return Err(format!("no key is named\n\n{USAGE}"));
    }
    Ok(options)
}

/// A key that is to leave.
enum Key {
    Local(SecretKey),
    Remote(Remote),
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{path}: {error}"))
}

/// Opens the keystores, and finds the keys of the signer.
fn keys(options: &Options) -> Result<Vec<(Pubkey, Key)>, String> {
    let mut sealed = Vec::with_capacity(options.keystores.len());
    for (i, path) in options.keystores.iter().enumerate() {
        let keystore =
            Keystore::from_json(&read(path)?).map_err(|error| format!("{path}: {error:?}"))?;
        let password_path = match options.passwords.get(i).or(options.passwords.first()) {
            Some(path) => path.clone(),
            None => return Err(format!("{path} has no password")),
        };
        let Ok(password) = String::from_utf8(read(&password_path)?) else {
            return Err(format!("{password_path} isn't text"));
        };
        sealed.push(Sealed {
            path: path.clone(),
            keystore,
            password: password.trim_end_matches(['\r', '\n']).to_string(),
            password_path,
        });
    }
    let threads = match available_parallelism() {
        Ok(cores) => cores.get(),
        Err(_) => 1,
    };
    let mut found: Vec<(Pubkey, Key)> = Vec::new();
    for (one, opened) in sealed.iter().zip(unseal_all(&sealed, threads)) {
        match opened? {
            (pubkey, Unsealed::Bls(secret)) => found.push((pubkey, Key::Local(secret))),
            (_, Unsealed::PostQuantum(_)) => {
                return Err(format!(
                    "{} has a post-quantum key, whose exit goes through the execution layer",
                    one.path
                ));
            }
        }
    }
    if let Some(url) = &options.signer {
        for pubkey in &options.signer_keys {
            let remote = remote(pubkey, url, true, &options.signer_tls)?;
            secure::check(&remote.signer)?;
            found.push((*pubkey, Key::Remote(remote)));
        }
    }
    let mut seen: Vec<Pubkey> = Vec::with_capacity(found.len());
    for (pubkey, _) in &found {
        if seen.contains(pubkey) {
            return Err(format!("{} is named twice", to_hex(pubkey)));
        }
        seen.push(*pubkey);
    }
    Ok(found)
}

/// The node, which the command asks.
struct Node {
    connection: Connection,
}

impl Node {
    fn new(url: &str, tls: &Files) -> Result<Node, String> {
        let Some(address) = Address::parse(url.trim(), NODE_PORT) else {
            return Err(format!(
                "{url} isn't an address like http://HOST:PORT or https://HOST"
            ));
        };
        let address = tls.apply(address);
        secure::check(&address)?;
        Ok(Node {
            connection: Connection::new(address),
        })
    }

    fn host(&self) -> String {
        self.connection.address.host.clone()
    }

    fn ask(&mut self, request: &[u8]) -> Result<Response, String> {
        let end = now().saturating_add(ASK_MS);
        let host = self.host();
        self.connection
            .ask(request, MOST_BODY, end)
            .map_err(|reason| format!("{host}: {reason}"))
    }

    /// Gets something in JSON, and gives its status too.
    fn get(&mut self, path: &str) -> Result<Response, String> {
        let request = get(&self.connection.address, path, "application/json");
        self.ask(&request)
    }

    /// Gets something that has to be there.
    fn needed<T>(
        &mut self,
        path: &str,
        read: impl Fn(&[u8]) -> Option<T>,
        what: &str,
    ) -> Result<T, String> {
        let answer = self.get(path)?;
        if answer.status != 200 {
            let said = validator_core::answers::read_error(&answer.body);
            return Err(format!(
                "{} answered {} for {what}: {said}",
                self.host(),
                answer.status
            ));
        }
        read(&answer.body).ok_or_else(|| format!("{what} of {} can't be read", self.host()))
    }

    fn post(&mut self, path: &str, body: &[u8]) -> Result<Response, String> {
        let fields = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ];
        let request = post_to(&self.connection.address, path, &fields, body);
        self.ask(&request)
    }
}

/// What the node says about the network.
struct Network {
    chain: Chain,
    genesis: Genesis,
    /// The epoch now, by the clock.
    current: u64,
}

fn network(node: &mut Node, options: &Options) -> Result<Network, String> {
    let genesis = node.needed("/eth/v1/beacon/genesis", read_genesis, "the genesis")?;
    let answer = node.get("/eth/v1/config/spec")?;
    if answer.status != 200 {
        return Err(format!("{} has no settings", node.host()));
    }
    let spec: Spec = read_spec(&answer.body)?;
    let syncing = node.needed("/eth/v1/node/syncing", read_syncing, "whether it syncs")?;
    check_node(&syncing).map_err(|why| why.explain())?;
    check_network(&genesis.validators_root, options.root.as_ref()).map_err(|why| why.explain())?;
    if let Some(path) = &options.config {
        let ours = config::read(&read(path)?).map_err(|error| format!("{path}: {error}"))?;
        check_settings(&spec, &ours).map_err(|why| why.explain())?;
    }
    let epoch_ms = spec.slot_duration_ms.saturating_mul(spec.slots_per_epoch);
    let Some(since) = now().checked_sub(genesis.time.saturating_mul(1000)) else {
        return Err("the network hasn't begun yet".to_string());
    };
    let current = since.checked_div(epoch_ms).unwrap_or(0);
    // A node whose head is more than an epoch behind the clock knows an old state, or the
    // clock here is wrong.
    let head_epoch = syncing
        .head_slot
        .checked_div(spec.slots_per_epoch)
        .unwrap_or(0);
    if head_epoch.saturating_add(1) < current {
        return Err(format!(
            "the node's head is in epoch {head_epoch}, but the clock here says that it is epoch \
             {current}: the node is behind, or this clock is wrong"
        ));
    }
    Ok(Network {
        chain: Chain {
            spec,
            genesis_validators_root: genesis.validators_root,
        },
        genesis,
        current,
    })
}

/// What the state at the head says about a validator, if it knows it.
fn standing(node: &mut Node, pubkey: &Pubkey) -> Result<Option<Standing>, String> {
    let path = format!("/eth/v1/beacon/states/head/validators/{}", to_hex(pubkey));
    let answer = node.get(&path)?;
    if answer.status == 404 {
        return Ok(None);
    }
    if answer.status != 200 {
        let said = validator_core::answers::read_error(&answer.body);
        return Err(format!(
            "{} answered {}: {said}",
            node.host(),
            answer.status
        ));
    }
    match read_standings(&answer.body) {
        Some(found) => Ok(only(found, pubkey)),
        None => Err(format!(
            "{}'s answer about a validator can't be read",
            node.host()
        )),
    }
}

/// The one of a key.
fn only(found: Vec<Standing>, pubkey: &Pubkey) -> Option<Standing> {
    for standing in found {
        if standing.pubkey == *pubkey {
            return Some(standing);
        }
    }
    None
}

/// The partial withdrawals that wait, as the node's answer has them, or `None` if it has no such
/// route. Then the node's own checks have to do.
fn pending(node: &mut Node) -> Result<Option<Vec<u8>>, String> {
    let mut answer = node.get("/eth/v1/beacon/states/head/pending_partial_withdrawals")?;
    match answer.status {
        200 => Ok(Some(std::mem::take(&mut answer.body))),
        404 | 405 | 501 => Ok(None),
        status => Err(format!(
            "{} answered {status} for the partial withdrawals",
            node.host()
        )),
    }
}

/// An exit that can be sent.
struct Signed {
    pubkey: Pubkey,
    exit: SignedVoluntaryExit,
}

/// Signs one exit, and checks the signature.
fn sign(
    network: &Network,
    pubkey: &Pubkey,
    key: &Key,
    exit: &VoluntaryExit,
) -> Result<Signed, String> {
    let message = leaving(&network.chain, exit, network.current);
    let job = Job::leaving(pubkey, &message);
    let signature = match key {
        Key::Local(secret) => {
            let signature = secret.sign(message.signing_root()).to_bytes();
            if !verify(&secret.public_key(), message.signing_root(), &signature) {
                return Err("a signature isn't the key's".to_string());
            }
            signature
        }
        Key::Remote(remote) => {
            let mut connection = Connection::new(remote.signer.clone());
            let end = now().saturating_add(ASK_MS);
            ask(&mut connection, &network.chain, &job, remote, end)
                .map_err(|reason| format!("{}: {reason}", remote.url))?
        }
    };
    Ok(Signed {
        pubkey: *pubkey,
        exit: SignedVoluntaryExit {
            message: exit.clone(),
            signature,
        },
    })
}

fn say(text: &str) {
    log(text);
}

/// Whether the user typed the phrase.
fn is_confirmed() -> bool {
    say(&format!("To send them, type: {PHRASE}"));
    let mut line = String::new();
    match stdin().read_line(&mut line) {
        Ok(_) => line.trim() == PHRASE,
        Err(_) => false,
    }
}

/// When a validator leaves, as the state at the head says.
fn when(network: &Network, standing: &Standing) -> String {
    let s = &network.chain.spec;
    let time = network.genesis.time;
    let leaves = seconds_until(s, time, standing.exit_epoch, now());
    let withdraws = seconds_until(s, time, standing.withdrawable_epoch, now());
    format!(
        "{} (index {}) leaves in epoch {}, in {}, and can withdraw from epoch {}, in {}. It \
         has duties until it leaves: keep it running until then.",
        to_hex(&standing.pubkey),
        standing.index,
        standing.exit_epoch,
        span(leaves),
        standing.withdrawable_epoch,
        span(withdraws)
    )
}

/// A time in words.
fn span(seconds: u64) -> String {
    if seconds < 120 {
        format!("about {seconds} seconds")
    } else if seconds < 2 * 3600 {
        format!("about {} minutes", seconds / 60)
    } else if seconds < 2 * 86_400 {
        format!("about {} hours", seconds / 3600)
    } else {
        format!("about {} days", seconds / 86_400)
    }
}

/// Waits until the chain has all exits, for a few epochs at most.
fn wait(node: &mut Node, network: &Network, sent: &[Signed]) -> Result<(), String> {
    let s = &network.chain.spec;
    let slot_ms = s.slot_duration_ms.max(1);
    let wait_ms = slot_ms
        .saturating_mul(s.slots_per_epoch)
        .saturating_mul(WAIT_EPOCHS);
    let end = now().saturating_add(wait_ms);
    let mut left: Vec<Pubkey> = Vec::with_capacity(sent.len());
    for one in sent {
        left.push(one.pubkey);
    }
    say("Waiting until the chain has the exits...");
    while !left.is_empty() {
        let mut still = Vec::new();
        for pubkey in &left {
            // The node may be away for a moment, which changes nothing.
            match standing(node, pubkey) {
                Ok(Some(found)) => {
                    if found.exit_epoch == FAR_FUTURE {
                        still.push(*pubkey);
                    } else {
                        say(&when(network, &found));
                    }
                }
                Ok(None) | Err(_) => still.push(*pubkey),
            }
        }
        left = still;
        if left.is_empty() {
            break;
        }
        if now() >= end {
            for pubkey in &left {
                say(&format!(
                    "the chain doesn't have the exit of {} yet, after {WAIT_EPOCHS} epochs. The \
                     node took it, and it may still come into a block",
                    to_hex(pubkey)
                ));
            }
            return Ok(());
        }
        pause(slot_ms);
    }
    say("The exits are in the chain, but not final yet.");
    Ok(())
}

fn exit(options: &Options) -> Result<(), String> {
    let keys = keys(options)?;
    let mut node = Node::new(&options.node, &options.node_tls)?;
    let network = network(&mut node, options)?;
    let s = &network.chain.spec;
    let epoch = options.epoch.unwrap_or(network.current);
    let wants_pending = s.fork_at(epoch.max(network.current)) >= Fork::Electra;
    let withdrawals = if wants_pending {
        pending(&mut node)?
    } else {
        None
    };
    if wants_pending && withdrawals.is_none() {
        say("The node doesn't list the partial withdrawals that wait, so it has to check them.");
    }
    // Nothing is signed unless all can leave.
    let mut refused = Vec::new();
    let mut found = Vec::with_capacity(keys.len());
    for (pubkey, _) in &keys {
        let Some(standing) = standing(&mut node, pubkey)? else {
            refused.push(format!("{}: {}", to_hex(pubkey), Why::Unknown.explain()));
            continue;
        };
        let amount = match &withdrawals {
            Some(text) => match read_pending(text, standing.index) {
                Some(amount) => amount,
                None => return Err("the node's partial withdrawals can't be read".to_string()),
            },
            None => 0,
        };
        if let Err(why) = check(
            s,
            &standing,
            amount,
            epoch,
            network.current,
            options.is_for_later,
        ) {
            refused.push(format!("{}: {}", to_hex(pubkey), why.explain()));
        }
        found.push(standing);
    }
    if !refused.is_empty() {
        return Err(format!("nothing was signed:\n{}", refused.join("\n")));
    }
    let mut signed = Vec::with_capacity(keys.len());
    for ((pubkey, key), standing) in keys.iter().zip(&found) {
        let exit = VoluntaryExit {
            epoch,
            validator_index: standing.index,
        };
        signed.push(sign(&network, pubkey, key, &exit)?);
    }
    if options.is_for_later {
        let mut out = Vec::new();
        for one in &signed {
            out.extend_from_slice(&to_json(s, &one.exit));
            out.push(b'\n');
        }
        stdout()
            .write_all(&out)
            .and_then(|()| stdout().flush())
            .map_err(|error| format!("the standard output: {error}"))?;
        say(&format!(
            "Signed {} exits from epoch {epoch} on, and sent none. Whoever has them can send them, \
             also in later forks before Izar: keep them like the keys.",
            signed.len()
        ));
        return Ok(());
    }
    say(&format!(
        "On the network with the genesis validators root {}, in epoch {}, these validators are to \
         leave from epoch {epoch} on:",
        to_hex(&network.chain.genesis_validators_root),
        network.current
    ));
    for standing in &found {
        say(&format!(
            "  {} (index {}, {})",
            to_hex(&standing.pubkey),
            standing.index,
            standing.status
        ));
    }
    say(
        "WARNING: an exit can't be undone. These validators will never sign again, and their \
         stake goes to their withdrawal addresses. They can't come back with the same keys.",
    );
    if options.asks && !is_confirmed() {
        return Err(format!(
            "nothing was sent: the exits are sent only when `{PHRASE}` is typed"
        ));
    }
    for one in &signed {
        let answer = node.post(
            "/eth/v1/beacon/pool/voluntary_exits",
            &to_json(s, &one.exit),
        )?;
        if answer.status != 200 {
            let said = validator_core::answers::read_error(&answer.body);
            return Err(format!(
                "{} refused the exit of {} ({}): {said}",
                node.host(),
                to_hex(&one.pubkey),
                answer.status
            ));
        }
        say(&format!(
            "The node took the exit of {}, and passes it on.",
            to_hex(&one.pubkey)
        ));
    }
    if options.waits {
        wait(&mut node, &network, &signed)?;
    }
    Ok(())
}

/// `validator exit`, with the arguments after `exit`.
pub fn command(arguments: Vec<String>) -> Result<(), String> {
    exit(&options(arguments)?)
}

/// The arguments of the program after the command's name.
pub fn after_command() -> Result<Vec<String>, String> {
    Ok(arguments()?.into_iter().skip(1).collect())
}

impl Manager<'_> {
    /// `POST /eth/v1/validator/{pubkey}/voluntary_exit`: signs an exit and gives it back. It is
    /// not sent, and not checked against the chain either, since it may be meant for later.
    pub fn sign_exit(&self, pubkey: &Pubkey, epoch: Option<u64>) -> (u16, Vec<u8>) {
        let board = self.board;
        if !board.keys.has(pubkey) {
            return (404, error("there is no such key"));
        }
        let Some(slot) = board.slot() else {
            return (400, error("the network hasn't begun yet"));
        };
        let current = board.clock.epoch_of(slot);
        let epoch = epoch.unwrap_or(current);
        if epoch == FAR_FUTURE {
            return (400, error("the epoch is too large"));
        }
        if board.chain.spec.fork_at(epoch.max(current)) >= Fork::Izar {
            return (400, error(&Why::Requested.explain()));
        }
        let path = format!("/eth/v1/beacon/states/head/validators/{}", to_hex(pubkey));
        let end = now().saturating_add(ASK_MS);
        let found = Nodes::new(board).get_json(&path, read_standings, "a validator", end);
        let index = match found {
            Ok(found) => match only(found, pubkey) {
                Some(standing) => standing.index,
                None => return (404, error("the chain doesn't know the validator yet")),
            },
            Err(reason) if reason.contains(" 404") => {
                return (404, error("the chain doesn't know the validator yet"));
            }
            Err(reason) => return (500, error(&reason)),
        };
        let exit = VoluntaryExit {
            epoch,
            validator_index: index,
        };
        let message = leaving(&board.chain, &exit, current);
        let job = Job::leaving(pubkey, &message);
        match board.keys.sign(&board.chain, &job, end) {
            Ok(seal) => {
                log(&format!(
                    "the key manager signed an exit of {} from epoch {epoch} on",
                    to_hex(pubkey)
                ));
                let signed = SignedVoluntaryExit {
                    message: exit,
                    signature: seal.signature,
                };
                (200, signed_exit(&board.chain.spec, &signed))
            }
            Err(reason) => (500, error(&reason)),
        }
    }
}
