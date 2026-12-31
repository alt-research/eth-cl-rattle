// The chain as this node knows it: the fork choice, the database, and the execution client.
//
// Every block is applied and checked here, its payload goes to the execution client, and
// the fork choice says which block is the head. `follow` and `chain` bring the blocks.

use crate::backfill::kept_epochs;
use crate::blinding::{Blinder, Blinding};
use crate::bodies::BlockBlinder;
use crate::clock::{milliseconds, pause};
use crate::commands::{check_payload_hash, print};
use crate::execution::{Engine, Trouble, Watcher, word};
use crate::executor::{Executing, Executor};
use crate::fetcher::{Fetcher, Fetching};
use crate::files::{parse_block, parse_envelope, parse_state, read};
use crate::keys::learn_keys;
use crate::light::{Light, period_of};
use crate::packing::{Packer, Packing};
use crate::queue::Queue;
use crate::reviving::{Job, distance};
use crate::source::Source;
use crate::trusted::{check_age, check_network, check_root};
use database::Database;
use engine::{BuiltPayload, ClientVersion, PayloadAttributes, PayloadId, Status};
use follow::{Block, Genesis, check_checkpoint, genesis_block, last_block};
use fork_choice::{CheckpointState, Execution, PayloadStatus, RESTING, Store, Verdict, Wanted};
use json::to_hex;
use kzg::Setup;
use payload_hash::block_hash;
use peers::{About, Lines};
use std::io::{Write, stderr};
use std::sync::Arc;
use store::{Keep, Pointers, Record};
use table::Set;
use transition::{Invalid, Outcome, Rooted, Shared, Step, Totals};
use types::network::PowBlock;
use types::{
    BeaconBlock, BeaconState, Checkpoint, ExecutionRequests, FAR_FUTURE, Fork, NewPayloadRequest,
    Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

/// The first wait after an error, and the longest one.
const FIRST_WAIT_MS: u64 = 250;
const LONGEST_WAIT_MS: u64 = 32_000;

/// How often a block is tried again, or an execution client that is away.
const RETRY_MS: u64 = 1000;

/// A block's signatures and its state's root are checked on at most so many threads. More
/// would hardly be faster, as a block has about 15 signatures of 40,000 voters.
const MOST_CHECKERS: usize = 8;

/// How long the execution client may take for a payload, as the Engine API wants.
const EXECUTION_MS: u64 = 8000;

/// How many epochs pass before a newer state is saved to start from. A restart applies the
/// blocks since then again, and the payloads since then stay whole on the disk. But a large
/// network's state has hundreds of megabytes.
const ANCHOR_EPOCHS: u64 = 32;

/// The same for a network with at most so many validators, whose state has less than 20 MB.
const FEW_VALIDATORS: usize = 100_000;
const SMALL_ANCHOR_EPOCHS: u64 = 8;

/// How many epochs lie between the states to start from, with so many validators.
pub fn anchor_epochs(validators: usize) -> u64 {
    if validators <= FEW_VALIDATORS {
        SMALL_ANCHOR_EPOCHS
    } else {
        ANCHOR_EPOCHS
    }
}

/// The root of no block.
pub const NO_ROOT: Root = [0; 32];

pub struct Settings<'a> {
    pub spec: &'a Spec,
    pub folder: &'a str,
    /// The name of the state to start from in an empty folder.
    pub start: &'a str,
    /// The execution client's address and the file with the secret.
    pub engine: Option<(&'a str, &'a str)>,
    pub threads: usize,
    /// Whether it keeps what light clients need, and serves them.
    pub light: bool,
    /// Whether it starts from a state of any age.
    pub ignores_age: bool,
    /// A block that has to be in the chain, if the user names one.
    pub trusted: Option<Checkpoint>,
}

pub fn log(text: &str) {
    // If this fails, there is nobody to tell.
    let _ = stderr().write_all(format!("{text}\n").as_bytes());
}

/// What the log says of others, which they can cause again and again.
pub struct Journal {
    lines: Lines,
}

impl Journal {
    pub fn new() -> Journal {
        Journal {
            lines: Lines::new(),
        }
    }

    /// Says how many lines were left out, if it's time for that.
    pub fn renew(&mut self, now: u64) {
        for line in self.lines.renew(now) {
            log(&line);
        }
    }

    /// Writes a line, unless there were many of that kind lately. Says whether it did.
    pub fn say(&mut self, about: About, text: &str) -> bool {
        self.renew(milliseconds());
        let is_new = self.lines.takes(about);
        if is_new {
            log(text);
        }
        is_new
    }
}

/// Waits longer after each failure in a row, and says why, but only once for the same
/// reason.
pub struct Patience {
    wait_ms: u64,
    pub failures: u64,
    reason: String,
}

impl Patience {
    pub fn new() -> Patience {
        Patience {
            wait_ms: FIRST_WAIT_MS,
            failures: 0,
            reason: String::new(),
        }
    }

    pub fn fail(&mut self, reason: String) {
        if self.reason != reason {
            log(&format!("{reason}. Trying again"));
            self.reason = reason;
        }
        self.failures = self.failures.saturating_add(1);
        pause(self.wait_ms);
        self.wait_ms = self.wait_ms.saturating_mul(2).min(LONGEST_WAIT_MS);
    }

    /// It works again.
    pub fn succeed(&mut self) {
        if !self.reason.is_empty() {
            log("It works again");
            self.reason = String::new();
        }
        self.wait_ms = FIRST_WAIT_MS;
        self.failures = 0;
    }
}

/// Tries until it works.
pub fn insist<T>(mut attempt: impl FnMut() -> Result<T, String>) -> T {
    let mut patience = Patience::new();
    loop {
        match attempt() {
            Ok(value) => {
                patience.succeed();
                return value;
            }
            Err(reason) => patience.fail(reason),
        }
    }
}

fn verdict(status: &engine::PayloadStatus) -> Verdict {
    match status.status {
        Status::Valid => Verdict::Valid,
        Status::Syncing | Status::Accepted => Verdict::Unknown,
        Status::Invalid | Status::InvalidBlockHash => Verdict::Invalid(status.latest_valid_hash),
    }
}

/// Asks the execution client about payloads, if there is one.
pub struct Payloads {
    engine: Option<Engine>,
    /// Which program it is, if it says so.
    pub client: Option<ClientVersion>,
    /// What it said about the last payload, if that isn't valid.
    pub complaint: String,
    is_away: bool,
    /// Whether nothing was said about the last payload.
    pub lacks_answer: bool,
    /// Why the last call failed, until one works.
    trouble: String,
    /// To the thread that looks for a client that is away, and from it. Without one, this
    /// looks itself.
    watcher: Option<(Queue<()>, Queue<Option<ClientVersion>>)>,
}

impl Payloads {
    pub fn new(engine: Option<Engine>) -> Payloads {
        Payloads {
            engine,
            client: None,
            complaint: String::new(),
            is_away: false,
            lacks_answer: false,
            trouble: String::new(),
            watcher: None,
        }
    }

    /// Why something was refused, also in the execution client's words.
    fn explain(&self, invalid: &Invalid) -> String {
        if self.complaint.is_empty() {
            invalid.0.to_string()
        } else {
            format!("{} ({})", invalid.0, self.complaint)
        }
    }

    pub fn is_away(&self) -> bool {
        self.is_away
    }

    /// Notes that a call has failed, and gives the reason.
    fn fail(&mut self, trouble: Trouble) -> String {
        let is_away = matches!(trouble, Trouble::Away(_));
        let reason = trouble.reason();
        if self.trouble != reason {
            self.trouble = reason.clone();
            if is_away {
                log(&format!("The execution client is away: {reason}"));
            } else {
                log(&format!("The execution client has no answer: {reason}"));
            }
        }
        if is_away && !self.is_away {
            self.is_away = true;
            if let Some((lost, _)) = &self.watcher {
                lost.put(());
            }
        }
        reason
    }

    fn succeed(&mut self) {
        if !self.trouble.is_empty() {
            log("The execution client answers again");
            self.trouble = String::new();
        }
    }

    /// Whether the client was away, and is there again.
    pub fn is_back(&mut self) -> bool {
        if !self.is_away {
            return false;
        }
        let is_there = match (&self.watcher, &mut self.engine) {
            (Some((_, found)), _) => match found.take().pop() {
                Some(client) => {
                    self.client = client.or(self.client.take());
                    true
                }
                None => false,
            },
            (None, Some(engine)) => engine.probe().is_ok(),
            (None, None) => false,
        };
        self.is_away = !is_there;
        is_there
    }
}

impl Payloads {
    /// What the execution client's answer about a payload says. `None` if it has none, and
    /// `lacks_answer` says so afterwards, too.
    pub fn judge(
        &mut self,
        answer: Result<Option<engine::PayloadStatus>, Trouble>,
    ) -> Option<Verdict> {
        self.complaint = String::new();
        self.lacks_answer = false;
        match answer {
            Ok(Some(status)) => {
                self.succeed();
                let verdict = verdict(&status);
                if verdict != Verdict::Valid {
                    self.complaint = word(&status);
                }
                Some(verdict)
            }
            Ok(None) => Some(Verdict::Valid),
            Err(trouble) => {
                self.fail(trouble);
                self.lacks_answer = true;
                None
            }
        }
    }
}

impl Execution for Payloads {
    /// If there is no answer, `lacks_answer` says so afterwards, too.
    fn new_payload(&mut self, s: &Spec, request: &NewPayloadRequest) -> Option<Verdict> {
        let Some(engine) = &mut self.engine else {
            self.complaint = String::new();
            self.lacks_answer = false;
            return Some(Verdict::Unknown);
        };
        let answer = engine.new_payload(s, request);
        self.judge(answer)
    }

    /// The merge is long past in all networks that can be followed.
    fn pow_block(&self, _hash: &Root) -> Option<PowBlock> {
        None
    }
}

/// The verified block that the chain begins with.
pub struct FirstBlock {
    /// Starting at the genesis and recovering its block are different for backfill.
    pub original: bool,
    /// Verified siblings of the genesis root in the first history window.
    pub branch: Vec<Root>,
    pub root: Root,
    pub signed: SignedBeaconBlock,
}

/// Where the first state of an empty folder comes from.
pub enum Origin<'s> {
    /// There is none, so the folder must have one.
    Folder,
    /// Another node.
    Source(&'s mut Source),
    /// A file with the state of the genesis.
    File(&'s str),
}

/// The part of the final chain that `Node::final_chain` has looked at.
pub struct FinalChain {
    /// Its oldest block here. All older ones that are still on the disk count as final.
    first: u64,
    roots: Set<Root>,
}

impl FinalChain {
    /// Whether a block that the fork choice has forgotten is final.
    pub fn has(&self, place: &store::Place) -> bool {
        place.slot < self.first || self.roots.contains(&place.root)
    }

    /// How many blocks were looked at.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.roots.len()
    }
}

pub struct Node<'a> {
    pub settings: &'a Settings<'a>,
    pub genesis: Genesis,
    pub store: Store,
    pub database: Database,
    pub payloads: Payloads,
    /// The state on the disk to start from.
    pub anchor: store::Place,
    /// The last head that was printed.
    pub head: Root,
    /// Whether the head's payload is a part of the chain. Before Gloas, it always is.
    pub is_full: bool,
    /// The slot in which the execution client was last told the head, and the hash that it
    /// was told. `None` if it may not know any.
    pub told: Option<(u64, Root)>,
    /// The slots, of this one and the next, whose proposers work through this node.
    pub own_slots: Vec<u64>,
    /// Until when the execution client isn't told of a head that came late, in milliseconds
    /// since 1970, since the next block may replace it.
    held_until: Option<u64>,
    final_epoch: u64,
    /// The genesis block, if it has been verified.
    pub first_block: Option<FirstBlock>,
    // Retain the source for a legacy chain with a gap until backfill reaches it.
    genesis_file: Option<String>,
    /// The roots of blocks and of the states after them, for all in the fork choice.
    state_roots: Vec<(Root, Root)>,
    /// What light clients need, if they are served.
    pub light: Option<Light>,
    /// The block that the user trusts, until it is known to be in the chain.
    trusted: Option<Checkpoint>,
    /// The headers and votes of added blocks, for a slasher, if one runs.
    pub for_slasher: Option<Vec<gossip::Signed>>,
    /// Whether another thread writes the pointers to the head. Then they wait here, until the
    /// database knows all that they name.
    pub points_later: bool,
    /// Whether another thread makes states again that have left the memory. Then what needs one
    /// waits, as for an answer of the execution client.
    pub revives_later: bool,
    pub pointers: Option<Pointers>,
    /// That thread writes the final states to start from too. A new one waits here until it is
    /// taken.
    pub next_start: Option<Start>,
    /// Whether one waits or is being written.
    is_start_coming: bool,
}

/// A final state from which the node can start again.
pub struct Start {
    pub place: store::Place,
    /// The rules of the state's fork.
    s: Spec,
    state: BeaconState,
    // When leaving slot zero the old state can be pruned. Keep its block
    // with the first replacement state, before the pointers can move.
    genesis: Option<Record>,
}

impl Start {
    pub fn new(place: store::Place, s: Spec, state: BeaconState) -> Start {
        Start {
            place,
            s,
            state,
            genesis: None,
        }
    }

    /// The pin is durable before this job is queued.
    pub fn records(&self) -> Result<Vec<Record>, String> {
        let state = Record::state(self.place.root, encode(&self.s, &self.state))
            .ok_or("a state is too short")?;
        let mut records = Vec::new();
        records.extend(self.genesis.clone());
        records.push(state);
        Ok(records)
    }
}

/// Opens the folder, and goes on from what is in it. If that is nothing, the first state
/// comes from another node or a file.
pub fn open<'a>(
    settings: &'a Settings<'a>,
    genesis: Genesis,
    origin: Origin,
) -> Result<Node<'a>, String> {
    open_with(settings, genesis, origin, None, None)
}

/// The same for a node whose database keeps an archive with windows of so many slots. It
/// has to know that before the blocks of the last run come again, which prunes.
pub fn open_with<'a>(
    settings: &'a Settings<'a>,
    mut genesis: Genesis,
    origin: Origin,
    archive: Option<u64>,
    file: Option<&str>,
) -> Result<Node<'a>, String> {
    let engine = settings
        .engine
        .map(|(url, jwt)| insist(|| Engine::connect(url, jwt, EXECUTION_MS)));
    if engine.is_none() {
        log("Without --execution-endpoint, nobody checks what transactions do");
    }
    let end = settings.spec.attester_slashings_disabled_epoch;
    if end != FAR_FUTURE {
        log(&format!(
            "Blocks that slash attesters are refused from epoch {end} until Izar (EIP-8560)"
        ));
    }
    let mut payloads = Payloads::new(engine);
    if let Some(engine) = &mut payloads.engine
        && let Some(client) = engine.version()
    {
        log(&format!(
            "The execution client is {} {}",
            client.name, client.version
        ));
        payloads.client = Some(client);
    }
    let restart = Database::open(settings.folder, genesis.validators_root)?;
    for name in &restart.broken {
        log(&format!("{} can't be read", name.path()));
    }
    let mut database = restart.database;
    if let Some(window) = archive {
        database.keep_archive(window);
    }
    let mut again = Vec::new();
    let mut old_head = None;
    let file = match &origin {
        Origin::File(path) => Some(*path),
        _ => file,
    };
    let saved = restart.found.is_some();
    let (state, block, anchor) = match (restart.found, origin) {
        (Some(found), source) => {
            let (s, state) = parse_state(
                settings.spec,
                &found.state,
                "the saved state",
                settings.threads,
            )?;
            check_network(settings.spec, &state)?;
            if state.genesis_validators_root != genesis.validators_root {
                return Err("the genesis validators root differs from the saved chain".to_string());
            }
            if state.genesis_time != genesis.time {
                if !matches!(source, Origin::Folder) {
                    return Err("the genesis time differs from the saved chain".to_string());
                }
                // An older node could copy the time of a different file to
                // beginning.txt. Only correct that cached value for the
                // same validators and fork schedule, never an external source.
                log("Correcting the genesis time of beginning.txt from the saved state");
                genesis.time = state.genesis_time;
            }
            let anchor = found.pointers.anchor;
            let block = saved_anchor(&database, &s, &state, &anchor)?;
            if found.is_whole {
                again = restart.blocks;
                old_head = Some(found.pointers.head);
            } else {
                log("Some blocks are missing, so they are asked for again");
            }
            (state, block, anchor)
        }
        (None, Origin::Source(source)) => first_anchor(settings, &genesis, source, &mut database)?,
        (None, Origin::File(path)) => genesis_anchor(settings, path, &mut database)?,
        (None, Origin::Folder) => {
            return Err(format!(
                "{} has no state, so --checkpoint-sync-url is needed",
                settings.folder
            ));
        }
    };
    let state = at_epoch_start(settings.spec, state)?;
    let slot = anchor.slot;
    print(&format!(
        "starts from slot {slot}, block {}\n",
        to_hex(&anchor.root)
    ))?;
    let state_root = state.root(
        &settings.spec.at(settings.spec.fork_at(
            state
                .slot
                .checked_div(settings.spec.slots_per_epoch)
                .unwrap_or(0),
        )),
    );
    let first_block = if slot == 0 {
        Some(FirstBlock {
            root: anchor.root,
            signed: block.clone(),
            original: true,
            branch: Vec::new(),
        })
    } else if saved {
        crate::genesis::restore(settings, &mut database, &state, file)
    } else {
        None
    };
    let mut store = Store::new(settings.spec, state, &block.message)
        .map_err(|invalid| format!("can't start: {}", invalid.0))?;
    // The database has the blocks to make them again from.
    store.rests = true;
    if !settings.ignores_age {
        // As in Lighthouse, a chain that isn't final for long is no reason to stop.
        let last = old_head.map_or(slot, |head: store::Place| head.slot.max(slot));
        check_age(&mut store, last)?;
    }
    let mut light = settings
        .light
        .then(|| Light::open(settings.spec, &database));
    if let Some(light) = &mut light
        && let Some(state) = store.entries.first().and_then(|entry| entry.state())
    {
        light.start(&block.message, state, &database);
    }
    let mut node = Node {
        settings,
        genesis,
        store,
        database,
        payloads,
        anchor,
        head: NO_ROOT,
        is_full: false,
        told: None,
        own_slots: Vec::new(),
        held_until: None,
        final_epoch: 0,
        first_block,
        genesis_file: file.map(str::to_owned),
        state_roots: vec![(anchor.root, state_root)],
        light,
        trusted: settings.trusted,
        for_slasher: None,
        points_later: false,
        revives_later: false,
        next_start: None,
        is_start_coming: false,
        pointers: None,
    };
    let first = node.store.entries.first();
    if let Some(state) = first.and_then(|entry| entry.state()) {
        let epoch = state.slot.checked_div(settings.spec.slots_per_epoch);
        learn_keys(
            &mut node.database,
            &mut node.store.shared,
            &state.validators,
            epoch.unwrap_or(0),
            settings.threads,
        );
    }
    node.add_again(&again)?;
    node.settle()?;
    if let Some(old_head) = old_head
        && !node.is_in_chain(&old_head.root)
    {
        log("The chain isn't the one from before the restart");
    }
    Ok(node)
}

/// Adds the records with the data of a block, if there is any: its columns together, or before
/// Fulu each blob alone.
pub fn add_data(
    records: &mut Vec<Record>,
    has_columns: bool,
    block: &follow::Place,
    data: Vec<(u64, Vec<u8>)>,
) -> Result<(), String> {
    let (slot, root) = (block.slot, block.root);
    if !has_columns {
        for (index, ssz) in data {
            records.push(Record::blob(slot, root, index, ssz));
        }
    } else if !data.is_empty() {
        let Some(record) = Record::columns(slot, root, data) else {
            return Err("a block has two columns with one number".to_string());
        };
        records.push(record);
    }
    Ok(())
}

/// The records of a payload, from Gloas on: its columns, and then its envelope.
pub fn payload_records(
    block: &follow::Place,
    ssz: Vec<u8>,
    columns: Vec<(u64, Vec<u8>)>,
) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    add_data(&mut records, true, block, columns)?;
    records.push(Record::envelope(block.slot, block.root, ssz));
    Ok(records)
}

/// A final state as the fork choice starts from it: at the first slot of an epoch. If that was
/// empty, what is final is the last block before it, whose own state is still in the epoch
/// before. As in Lighthouse, such a state goes on through the empty slots.
fn at_epoch_start(spec: &Spec, mut state: BeaconState) -> Result<BeaconState, String> {
    let per_epoch = spec.slots_per_epoch;
    let into = state.slot.checked_rem(per_epoch).unwrap_or(0);
    if into == 0 {
        return Ok(state);
    }
    let start = state.slot.saturating_sub(into).saturating_add(per_epoch);
    let epoch = state.slot.checked_div(per_epoch).unwrap_or(0);
    let s = spec.at(spec.fork_at(epoch));
    let mut shared = Shared::new();
    Step::new(&s, &mut state, &mut shared)
        .process_slots(start)
        .map_err(|invalid| format!("the first state can't go on to slot {start}: {}", invalid.0))?;
    Ok(state)
}

/// The block of a saved state.
fn saved_anchor(
    database: &Database,
    s: &Spec,
    state: &BeaconState,
    anchor: &store::Place,
) -> Result<SignedBeaconBlock, String> {
    if state.slot == 0 {
        return genesis_block(s, state).map_err(|invalid| invalid.0.to_string());
    }
    let Some(ssz) = database.block(&anchor.root)? else {
        return Err("the block of the saved state is missing".to_string());
    };
    let (_, signed) = parse_block(s, &ssz, "the saved block")?;
    Ok(signed)
}

fn genesis_record(s: &Spec, root: Root, block: &SignedBeaconBlock) -> Result<Record, String> {
    Record::block(root, encode(s, block))
        .ok_or_else(|| "the genesis block is too short".to_string())
}

/// Reads the state of the genesis from a file, and saves it.
fn genesis_anchor(
    settings: &Settings,
    path: &str,
    database: &mut Database,
) -> Result<(BeaconState, SignedBeaconBlock, store::Place), String> {
    let bytes = read(path)?;
    let (s, state) = parse_state(settings.spec, &bytes, path, settings.threads)?;
    check_network(settings.spec, &state).map_err(|reason| format!("{path}: {reason}"))?;
    let block = genesis_block(&s, &state).map_err(|invalid| format!("{path}: {}", invalid.0))?;
    let anchor = store::Place {
        slot: 0,
        root: last_block(&s, &state),
    };
    let Some(record) = Record::state(anchor.root, bytes) else {
        return Err(format!("{path} is too short"));
    };
    database.save(&[record])?;
    Ok((state, block, anchor))
}

/// Gets a state and its block from the other node, and saves them.
fn first_anchor(
    settings: &Settings,
    genesis: &Genesis,
    source: &mut Source,
    database: &mut Database,
) -> Result<(BeaconState, SignedBeaconBlock, store::Place), String> {
    let (s, state, bytes) =
        insist(|| source.state(settings.spec, settings.start, settings.threads));
    check_checkpoint(&s, &state, genesis.time, &genesis.validators_root)
        .map_err(|invalid| invalid.0.to_string())?;
    check_network(settings.spec, &state)?;
    let root = last_block(&s, &state);
    let mut records = Vec::new();
    let block = if state.slot == 0 {
        genesis_block(&s, &state).map_err(|invalid| invalid.0.to_string())?
    } else {
        // By its root, since the finalized state can be another one by now.
        let block = insist(|| match source.block_of(settings.spec, &root)? {
            Some(block) if block.place.root == root => Ok(block),
            _ => Err("the node doesn't have the block of its state".to_string()),
        });
        records.extend(Record::block(root, block.ssz));
        block.signed
    };
    let anchor = store::Place {
        slot: state.slot,
        root,
    };
    records.extend(Record::state(root, bytes));
    database.save(&records)?;
    Ok((state, block, anchor))
}

impl Node<'_> {
    /// History has reached the first window. A missing parent may now
    /// be present, even when slot zero itself was never downloaded.
    pub fn retry_genesis(&mut self, oldest: u64) {
        let window = self.settings.spec.slots_per_historical_root;
        if oldest > window
            || self
                .first_block
                .as_ref()
                .is_some_and(|first| self.anchor.slot <= window || !first.branch.is_empty())
        {
            return;
        }
        if let Some(place) = self.store.find(&self.store.finalized.root)
            && let Ok(state) = self.store.state(place)
            && state.slot != 0
            && let Some(first) = crate::genesis::restore(
                self.settings,
                &mut self.database,
                state,
                self.genesis_file.as_deref(),
            )
        {
            self.first_block = Some(first);
        }
    }

    pub fn spec_at(&self, slot: u64) -> Spec {
        let spec = self.settings.spec;
        let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
        spec.at(spec.fork_at(epoch))
    }

    pub fn tick(&mut self) {
        self.store.on_tick(milliseconds());
    }

    pub fn is_engine_away(&self) -> bool {
        self.payloads.is_away()
    }

    /// Notes whether the proposer of a slot works through this node.
    pub fn note_proposer(&mut self, slot: u64, is_own: bool) {
        let now = self.store.current_slot();
        self.own_slots
            .retain(|known| *known >= now && *known != slot);
        if is_own {
            self.own_slots.push(slot);
        }
    }

    /// What a block of a slot should build on if it can replace the head. An execution
    /// client that has heard of the head may not build on an older payload any more, so then
    /// it stays the head.
    pub fn replacing_parent(
        &mut self,
        head: fork_choice::Node,
        slot: u64,
    ) -> Option<fork_choice::Node> {
        // Before that, the next proposer isn't always known in time.
        if !self.spec_at(slot).has(Fork::Fulu) || !self.own_slots.contains(&slot) {
            return None;
        }
        let hash = self.store.entries.get(head.place)?.block_hash;
        if self.told.is_some_and(|(_, told)| told == hash) {
            return None;
        }
        self.store.replacing_parent(head, slot).ok().flatten()
    }

    /// Whether the execution client wasn't told of the head, and now has to be.
    pub fn has_held_enough(&self) -> bool {
        self.told_at().is_some_and(|time| milliseconds() >= time)
    }

    /// When the execution client has to be told of the head, if it wasn't yet.
    pub fn told_at(&self) -> Option<u64> {
        Some(self.held_until?.saturating_add(1))
    }

    /// Whether the execution client shouldn't hear of the head yet.
    fn holds(&mut self, head: fork_choice::Node, slot: u64) -> bool {
        self.held_until = None;
        let next = slot.saturating_add(1);
        if self.replacing_parent(head, next).is_none() {
            return false;
        }
        let cutoff = self.store.moment_ms(self.store.s.proposer_reorg_cutoff_bps);
        // If the head's proposer signed two blocks, the rule has no time limit. This does.
        if self.store.current_slot() >= next && self.store.time_into_slot_ms() > cutoff {
            return false;
        }
        let start = next.saturating_mul(self.settings.spec.slot_duration_ms);
        self.held_until = Some(
            start
                .saturating_add(self.store.genesis_time_ms)
                .saturating_add(cutoff),
        );
        true
    }

    /// Whether the execution client was away, and is there again. Then `settle` has to tell
    /// it the head.
    pub fn finds_engine(&mut self) -> bool {
        self.payloads.is_back()
    }

    /// Lets another thread look for the execution client whenever it's away. `None` if there
    /// is no such client.
    pub fn watcher(&mut self) -> Option<Watcher> {
        let engine = self.payloads.engine.as_ref()?.twin();
        let (lost, found) = (Queue::new(), Queue::new());
        let watcher = Watcher::new(engine, lost.other_end(), found.other_end());
        if self.payloads.is_away {
            lost.put(());
        }
        self.payloads.watcher = Some((lost, found));
        Some(watcher)
    }

    /// Lets another thread hand payloads to the execution client. `None` if there is no such
    /// client.
    pub fn executor(&self) -> Option<(Executor, Executing)> {
        let engine = self.payloads.engine.as_ref()?.twin();
        Some(Executor::new(engine))
    }

    /// Lets another thread keep old payloads without what the execution client has of them,
    /// and fill them again. `None` if there is no such client.
    pub fn blinder(&self) -> Option<(Blinder, Blinding)> {
        let engine = self.payloads.engine.as_ref()?.twin();
        let spec = self.settings.spec.clone();
        let root = self.genesis.validators_root;
        Some(Blinder::new(engine, self.database.files(), spec, root))
    }

    /// Lets another thread put old blocks into packs, without what the execution client has of
    /// them, if there is such a client.
    pub fn packer(&self) -> (Packer, Packing) {
        let blinder = match &self.payloads.engine {
            Some(engine) => {
                let spec = self.settings.spec.clone();
                Some(BlockBlinder::new(engine.twin(), spec))
            }
            None => None,
        };
        Packer::new(self.database.files(), blinder)
    }

    /// Lets another thread get blobs from the execution client. `None` if there is no such
    /// client.
    pub fn fetcher(&self, setup: &Arc<Setup>) -> Option<(Fetcher, Fetching)> {
        let engine = self.payloads.engine.as_ref()?.twin();
        Some(Fetcher::new(
            engine,
            Arc::clone(setup),
            self.settings.threads,
        ))
    }

    /// Checks a block and adds it, and waits for the execution client's answer. The error
    /// says why the block can't be added.
    pub fn add(&mut self, signed: &SignedBeaconBlock) -> Result<(), String> {
        while !self.try_to_add(signed)? {
            pause(RETRY_MS);
            self.finds_engine();
        }
        Ok(())
    }

    /// Makes the states again that the fork choice lacked, with the blocks in the database.
    fn revive(&mut self) -> Result<(), String> {
        for wanted in self.store.take_wanted() {
            self.make_again(&wanted)?;
        }
        Ok(())
    }

    fn make_again(&mut self, wanted: &Wanted) -> Result<(), String> {
        let mut left = None;
        while let Some(job) = Job::toward(&self.store, wanted) {
            // Each piece brings it nearer.
            let distance = distance(&self.store, wanted);
            if left.is_some() && distance >= left {
                return Err("a state doesn't come back".to_string());
            }
            left = distance;
            let database = &self.database;
            let read = |name: &store::Name| database.block(&name.root);
            let revived = job.run(self.settings.spec, &read, &|| false)?;
            revived.bring_back(&mut self.store);
        }
        Ok(())
    }

    /// The state that a block of our own goes on from, as `Store::state_before` gives it. It is
    /// made at once if it isn't here, since a validator waits.
    pub fn own_state_before(
        &mut self,
        parent: &Root,
        slot: u64,
    ) -> Result<(Fork, BeaconState, Totals), String> {
        let wanted = Wanted {
            root: *parent,
            epoch: self.store.epoch_of(slot),
        };
        let Some(place) = self.store.find(parent) else {
            return Err("there is no head".to_string());
        };
        if !self.store.has_or_wants_before(place, slot) {
            self.make_again(&wanted)?;
        }
        self.store
            .state_before(place, slot)
            .map_err(|invalid| invalid.0.to_string())
    }

    /// Whether another thread has to make the state first that a block on the head goes on from.
    /// It is wanted then.
    pub fn awaits_state(&mut self, slot: u64) -> bool {
        match self.store.find(&self.head) {
            Some(head) if self.revives_later => !self.store.has_or_wants_before(head, slot),
            _ => false,
        }
    }

    /// Wants the states that the node itself needs, if they aren't here: the head's, and that of
    /// the last justified block, whose validators' votes count.
    pub fn want_own_states(&mut self) {
        for root in [self.head, self.store.justified.root] {
            if let Some(place) = self.store.find(&root) {
                self.store.has_or_wants(place);
            }
        }
    }

    /// Checks a block and adds it. Gives whether it is added. If not, the execution client
    /// has no answer, or a state has to be made again on another thread, and the block can be
    /// added later.
    pub fn try_to_add(&mut self, signed: &SignedBeaconBlock) -> Result<bool, String> {
        if self.is_engine_away() {
            return Ok(false);
        }
        let slot = signed.message.slot;
        let s = self.spec_at(slot);
        // The other node's clock can be a bit ahead.
        for _ in 0..100 {
            self.tick();
            if self.store.current_slot() >= slot {
                break;
            }
            pause(100);
        }
        check_payload_hash(&s, signed)?;
        self.payloads.lacks_answer = false;
        let rooted = Rooted::new(&s, signed);
        let mut added = self.add_to_store(&rooted);
        if added == Err(RESTING) && !self.revives_later {
            self.revive()?;
            added = self.add_to_store(&rooted);
        }
        if let Err(invalid) = added {
            if self.payloads.lacks_answer || invalid == RESTING {
                return Ok(false);
            }
            return Err(self.payloads.explain(&invalid));
        }
        let votes = self
            .store
            .take_votes(&signed.message, self.for_slasher.is_some());
        if let Some(signed_ones) = &mut self.for_slasher {
            crate::slashing::note_block(&self.store, &rooted, votes, signed_ones);
        }
        let root = rooted.root();
        if let Some(light) = &mut self.light
            && let Some(place) = self.store.find(&root)
            && let Some(entry) = self.store.entries.get(place)
            && let Some(state) = entry.state()
        {
            light.on_block(&signed.message, state);
        }
        self.state_roots.push((root, signed.message.state_root));
        self.store.rest(&self.head);
        Ok(true)
    }

    /// Adds a block to the fork choice, and checks its signatures and its state's root at the
    /// same time, on threads of their own.
    fn add_to_store(&mut self, rooted: &Rooted) -> Outcome {
        let signed = rooted.signed();
        let threads = self.settings.threads.min(MOST_CHECKERS);
        if threads >= 2
            && let Some(ahead) = self.store.epoch_before(&signed.message)
        {
            // If the epoch's first slot is empty, the next one needs this state's root.
            let has_later_slot = self.starts_epoch_before(&ahead, signed.message.slot);
            self.start_epoch(ahead, has_later_slot)?;
        }
        let Some(mut begun) = self.store.begin_rooted(rooted, true)? else {
            return Ok(());
        };
        cores::check_block(
            &begun.s,
            &mut begun.state,
            &mut self.store.shared,
            &mut begun.unchecked,
            threads,
        )?;
        self.store.finish_block(signed, begun, &mut self.payloads)
    }

    /// Whether an epoch starts before a slot.
    fn starts_epoch_before(&self, ahead: &CheckpointState, slot: u64) -> bool {
        let per_epoch = self.settings.spec.slots_per_epoch;
        ahead.checkpoint.epoch.saturating_mul(per_epoch) < slot
    }

    /// Moves a state on to the start of its next epoch, on several threads, and keeps it for a
    /// block or a checkpoint. If its root is needed, that is worked out too.
    fn start_epoch(&mut self, mut ahead: CheckpointState, needs_root: bool) -> Outcome {
        let threads = self.settings.threads.min(MOST_CHECKERS);
        let s = self.store.s.at(ahead.fork);
        let shared = &mut self.store.shared;
        ahead.fork = cores::start_epoch(&s, &mut ahead.state, shared, &ahead.totals, threads)?;
        ahead.totals = Totals::unknown();
        if needs_root {
            let s = self.store.s.at(ahead.fork);
            cores::refresh_state(&s, &mut ahead.state, threads / 2);
        }
        self.store.keep_ahead(ahead);
        Ok(())
    }

    /// Makes the state that the next epoch starts with, before its first block comes.
    pub fn prepare_epoch(&mut self) -> Outcome<bool> {
        if self.settings.threads >= 2
            && let Some(ahead) = self.store.epoch_after_head()
        {
            self.start_epoch(ahead, true)?;
        }
        self.store.prepare_epoch()
    }

    /// The block whose payload has to be here before another block can be added, if it isn't
    /// yet.
    pub fn payload_before(&self, block: &BeaconBlock) -> Option<Root> {
        let parent = self.store.find(&block.parent_root)?;
        let bid = &block.body.signed_execution_payload_bid.message;
        let status = self.store.status_of_parent(parent, &bid.parent_block_hash);
        let is_missing = status == PayloadStatus::Full && !self.store.has_payload(parent);
        is_missing.then_some(block.parent_root)
    }

    /// The head, if its payload hasn't come yet.
    pub fn payload_of_head(&self) -> Option<Root> {
        let place = self.store.find(&self.head)?;
        let entry = self.store.entries.get(place)?;
        let is_missing = entry.has_late_payload() && self.store.payload_verdict(place).is_none();
        is_missing.then_some(self.head)
    }

    /// Checks the payload of a block that is known, adds it and saves it. Waits for the
    /// execution client's answer. The error says why it can't be added.
    pub fn add_payload(&mut self, block: &Root, ssz: Vec<u8>) -> Result<(), String> {
        self.wait_for_payload(block, &ssz)?;
        self.save_payload(block, ssz, Vec::new())
    }

    /// Saves a payload that was added, with its columns.
    pub fn save_payload(
        &mut self,
        block: &Root,
        ssz: Vec<u8>,
        columns: Vec<(u64, Vec<u8>)>,
    ) -> Result<(), String> {
        let entry = self.store.find(block);
        let Some(entry) = entry.and_then(|place| self.store.entries.get(place)) else {
            return Ok(());
        };
        let place = follow::Place {
            slot: entry.slot,
            root: *block,
        };
        let records = payload_records(&place, ssz, columns)?;
        self.database.save(&records)
    }

    /// Adds a payload that isn't saved, and waits for the execution client's answer.
    fn wait_for_payload(&mut self, block: &Root, ssz: &[u8]) -> Result<(), String> {
        while !self.try_to_add_payload(block, ssz)? {
            pause(RETRY_MS);
            self.finds_engine();
        }
        Ok(())
    }

    /// Reads the payload of a block that is known, and checks its hash. Gives the envelope.
    fn read_payload(
        &self,
        block: &Root,
        ssz: &[u8],
    ) -> Result<SignedExecutionPayloadEnvelope, String> {
        let entry = self.store.find(block);
        let Some(entry) = entry.and_then(|place| self.store.entries.get(place)) else {
            return Err("its block isn't known".to_string());
        };
        let parent = entry.parent_root;
        let s = self.settings.spec.at(entry.fork);
        let signed = parse_envelope(&s, ssz, "the payload")?;
        let message = &signed.message;
        if message.beacon_block_root != *block {
            return Err("it is of another block".to_string());
        }
        let (payload, requests) = (&message.payload, &message.execution_requests);
        if block_hash(&s, payload, &parent, requests) != payload.block_hash {
            return Err("it doesn't have the hash that it says".to_string());
        }
        Ok(signed)
    }

    /// Checks all of the payload of a block that is known but what only the execution client
    /// can say, as the gossip does for one that comes by gossip. The error says what is wrong.
    pub fn check_payload(&mut self, block: &Root, ssz: &[u8]) -> Result<(), String> {
        let signed = self.read_payload(block, ssz)?;
        match self.store.check_envelope(&signed) {
            Ok(_) => Ok(()),
            Err(invalid) => Err(invalid.0.to_string()),
        }
    }

    /// What the execution client is to be asked about the payload of a block that is known,
    /// with the rules of its fork. The payload has passed the checks of the gossip or
    /// `check_payload`, so its signature isn't checked again. The error says what is wrong with
    /// the payload.
    pub fn payload_request(
        &mut self,
        block: &Root,
        ssz: &[u8],
    ) -> Result<(Spec, NewPayloadRequest), String> {
        let signed = self.read_payload(block, ssz)?;
        let (place, request) = self
            .store
            .check_signed_envelope(&signed)
            .map_err(|invalid| invalid.0.to_string())?;
        let Some(entry) = self.store.entries.get(place) else {
            return Err("its block isn't known".to_string());
        };
        Ok((self.settings.spec.at(entry.fork), request))
    }

    /// Adds the payload of a block, which `payload_request` has checked, with what the
    /// execution client said of it. Its columns have to be here, unless it is invalid. The
    /// error says why it isn't added.
    pub fn add_judged_payload(
        &mut self,
        block: &Root,
        requests: ExecutionRequests,
        verdict: Verdict,
    ) -> Result<(), String> {
        let Some(place) = self.store.find(block) else {
            return Err("its block isn't known".to_string());
        };
        self.store
            .on_payload_verdict(place, requests, verdict)
            .map_err(|invalid| self.payloads.explain(&invalid))
    }

    /// Checks the payload of a block that is known, and adds it. Gives whether it is added.
    /// If not, the execution client has no answer, and the payload can be added later.
    pub fn try_to_add_payload(&mut self, block: &Root, ssz: &[u8]) -> Result<bool, String> {
        self.payloads.complaint = String::new();
        if self.is_engine_away() {
            return Ok(false);
        }
        let signed = self.read_payload(block, ssz)?;
        if !self.has_state(block)? {
            return Ok(false);
        }
        self.payloads.lacks_answer = false;
        let store = &mut self.store;
        match store.on_execution_payload_envelope(&signed, true, &mut self.payloads) {
            Ok(()) => Ok(true),
            Err(_) if self.payloads.lacks_answer => Ok(false),
            Err(invalid) => Err(self.payloads.explain(&invalid)),
        }
    }

    /// Whether the state after a block that is known is here. If not, it is made now, or noted
    /// for the thread that does that.
    pub fn has_state(&mut self, block: &Root) -> Result<bool, String> {
        let Some(place) = self.store.find(block) else {
            return Ok(true);
        };
        if self.store.has_or_wants(place) {
            return Ok(true);
        }
        if self.revives_later {
            return Ok(false);
        }
        self.revive()?;
        Ok(true)
    }

    /// Adds the payload of a block that was saved before a restart, if there is one.
    fn add_payload_again(&mut self, block: &Root) -> Result<(), String> {
        if let Some(ssz) = self.database.envelope(block)?
            && let Err(reason) = self.wait_for_payload(block, &ssz)
        {
            let root = to_hex(block);
            log(&format!("The payload of {root} is left out: {reason}"));
        }
        Ok(())
    }

    /// Adds the blocks that were saved before a restart.
    fn add_again(&mut self, places: &[store::Place]) -> Result<(), String> {
        let mut added = 0u64;
        let first = self.anchor.root;
        self.add_payload_again(&first)?;
        for place in places {
            if self.add_saved(place)? {
                added = added.saturating_add(1);
            }
        }
        if !places.is_empty() {
            print(&format!("added {added} saved blocks\n"))?;
        }
        Ok(())
    }

    /// Adds a block that was saved before a restart, and its payload. Gives whether the block
    /// is added.
    pub fn add_saved(&mut self, place: &store::Place) -> Result<bool, String> {
        if self.store.find(&place.root).is_some() {
            return Ok(false);
        }
        let Some(ssz) = self.database.block(&place.root)? else {
            return Ok(false);
        };
        let (_, signed) = parse_block(self.settings.spec, &ssz, "a saved block")?;
        // Some are of forks that lost, whose parents can be gone.
        if let Err(reason) = self.add(&signed) {
            let root = to_hex(&place.root);
            log(&format!("{} {root} is left out: {reason}", place.slot));
            return Ok(false);
        }
        self.add_payload_again(&place.root)?;
        // Otherwise, the states of all saved blocks would be in memory at once.
        let first = self.store.entries.first();
        if first.is_some_and(|first| first.root != self.store.finalized.root) {
            self.check_trusted()?;
            self.forget();
        }
        Ok(true)
    }

    /// Checks that the final chain has the block that the user trusts, once its epoch is final.
    fn check_trusted(&mut self) -> Result<(), String> {
        if let Some(trusted) = &self.trusted
            && check_root(&self.store, trusted)?
        {
            self.trusted = None;
        }
        Ok(())
    }

    /// Drops the blocks and states that don't matter any more, now that a later block is final.
    fn forget(&mut self) {
        self.store.prune();
        let roots = std::mem::take(&mut self.state_roots);
        for (block, state) in roots {
            if self.store.find(&block).is_some() {
                self.state_roots.push((block, state));
            }
        }
    }

    /// Saves a block that was added, with its columns, or before Fulu its blobs.
    pub fn save(&mut self, block: Block, columns: Vec<(u64, Vec<u8>)>) -> Result<(), String> {
        let records = self.block_records(block, columns)?;
        self.database.save(&records)
    }

    /// The records of a block, with its columns, or before Fulu its blobs. The block goes
    /// last, so that once it is there, they are, too.
    pub fn block_records(
        &self,
        block: Block,
        columns: Vec<(u64, Vec<u8>)>,
    ) -> Result<Vec<Record>, String> {
        let follow::Place { slot, root } = block.place;
        let Some(record) = Record::block(root, block.ssz) else {
            return Err("a block is too short".to_string());
        };
        let has_columns = self.spec_at(slot).has(Fork::Fulu);
        let mut records = Vec::new();
        add_data(&mut records, has_columns, &block.place, columns)?;
        records.push(record);
        Ok(records)
    }

    /// Tells the execution client from now on which columns this node needs of each block, as
    /// Lodestar does: also those that it only checks, so that its pool has them.
    pub fn need_columns(&mut self, columns: &[u64]) {
        if let Some(engine) = &mut self.payloads.engine {
            engine.custody = Some(engine::custody_columns(columns));
        }
    }

    pub fn has_engine(&self) -> bool {
        self.payloads.engine.is_some()
    }

    /// The root of the state after a block.
    pub fn state_root_of(&self, block: &Root) -> Option<Root> {
        for (root, state) in &self.state_roots {
            if root == block {
                return Some(*state);
            }
        }
        None
    }

    /// The block after which a state is.
    pub fn block_of_state(&self, state: &Root) -> Option<Root> {
        for (block, root) in &self.state_roots {
            if root == state {
                return Some(*block);
            }
        }
        None
    }

    pub fn newest_slot(&self) -> u64 {
        let mut newest = self.anchor.slot;
        for entry in &self.store.entries {
            newest = newest.max(entry.slot);
        }
        newest
    }

    /// Which blocks between two slots are in the final chain, of those that the fork choice has
    /// forgotten. Others may still be on the disk: those that lost since the pointers there were
    /// written, and those that older pointers lead to, which stay until a newer state is saved.
    pub fn final_chain(&self, first: u64, last: u64) -> FinalChain {
        let mut chain = FinalChain {
            first: u64::MAX,
            roots: Set::new(),
        };
        let database = &self.database;
        let mut oldest = u64::MAX;
        for (_, pointers) in database.index().pointers() {
            let anchor = &pointers.anchor;
            let slot = database.slot_of_block(&anchor.root).unwrap_or(anchor.slot);
            oldest = oldest.min(slot).min(anchor.slot);
        }
        if oldest == u64::MAX {
            oldest = 0;
        }
        if last < oldest {
            // What lost there went when a newer state was saved.
            return chain;
        }
        let oldest = oldest.max(first);
        let mut next = Some(self.store.finalized.root);
        while let Some(root) = next {
            let Some(slot) = database.slot_of_block(&root) else {
                break;
            };
            // A parent is always older.
            if slot >= chain.first {
                break;
            }
            chain.first = slot;
            chain.roots.insert(root, ());
            if slot <= oldest {
                break;
            }
            next = database.parent_of_block(&root);
        }
        chain
    }

    /// Whether a block is in the chain of the head, as far as that isn't final.
    pub fn is_in_chain(&self, root: &Root) -> bool {
        let mut next = self.store.find(&self.head);
        for _ in 0..self.store.entries.len() {
            let Some(entry) = next.and_then(|place| self.store.entries.get(place)) else {
                return false;
            };
            if entry.root == *root {
                return true;
            }
            next = entry.parent;
        }
        false
    }

    /// The place of the head. If the execution client says that its payload is wrong, then
    /// there is another head.
    fn find_head(&mut self) -> Result<fork_choice::Node, String> {
        for _ in 0..self.store.entries.len() {
            let head = self.store.head().map_err(|invalid| invalid.0.to_string())?;
            if self.tell(head)? {
                return Ok(head);
            }
        }
        Err("no block has a valid payload".to_string())
    }

    /// The hash of the last payload that is surely in a block's chain, or zeros if the block
    /// isn't there any more. From Gloas on, the block's own payload may be left out.
    pub fn payload_of(&self, root: &Root) -> Root {
        let place = self.store.find(root);
        match place.and_then(|place| self.store.entries.get(place)) {
            Some(entry) if entry.has_late_payload() => entry.parent_hash,
            Some(entry) => entry.block_hash,
            None => NO_ROOT,
        }
    }

    /// Has the execution client build a payload on one that is the head's. `None` if it
    /// doesn't. `until` says when it is too late for an answer.
    pub fn order_payload(
        &mut self,
        s: &Spec,
        parent: &Root,
        attributes: &PayloadAttributes,
        until: u64,
    ) -> Result<Option<PayloadId>, String> {
        let safe = self.payload_of(&self.store.justified.root);
        let finalized = self.payload_of(&self.store.finalized.root);
        let Some(engine) = &mut self.payloads.engine else {
            return Err("there is no execution client".to_string());
        };
        match engine.order_payload(s, &[*parent, safe, finalized], attributes, until) {
            Ok(answer) => Ok(answer.payload_id),
            Err(trouble) => Err(self.payloads.fail(trouble)),
        }
    }

    pub fn fetch_payload(
        &mut self,
        s: &Spec,
        id: &PayloadId,
        until: u64,
    ) -> Result<BuiltPayload, String> {
        let Some(engine) = &mut self.payloads.engine else {
            return Err("there is no execution client".to_string());
        };
        engine
            .fetch_payload(s, id, until)
            .map_err(|trouble| self.payloads.fail(trouble))
    }

    /// Tells the execution client the head, if that is new or a slot has passed. Gives
    /// whether it can be the head. While the execution client is away, its last word counts.
    fn tell(&mut self, head: fork_choice::Node) -> Result<bool, String> {
        let entry = self
            .store
            .entry(head.place)
            .map_err(|invalid| invalid.0.to_string())?;
        let (root, slot) = (entry.root, entry.slot);
        // The block whose payload the execution client hears of.
        let (hash, place) = if head.status == PayloadStatus::Empty {
            let place = self.store.last_payload_before(head.place);
            (entry.parent_hash, place)
        } else {
            (entry.block_hash, Some(head.place))
        };
        let now = self.store.current_slot();
        if hash == NO_ROOT || self.told == Some((now, hash)) {
            return Ok(true);
        }
        if self.is_engine_away() {
            self.told = None;
            return Ok(true);
        }
        if head.status != PayloadStatus::Empty && self.holds(head, slot) {
            return Ok(true);
        }
        let safe = self.payload_of(&self.store.justified.root);
        let finalized = self.payload_of(&self.store.finalized.root);
        let s = self.spec_at(slot);
        let Some(engine) = &mut self.payloads.engine else {
            return Ok(true);
        };
        let status = match engine.forkchoice(&s, &hash, &safe, &finalized) {
            Ok(status) => status,
            Err(trouble) => {
                self.payloads.fail(trouble);
                self.told = if self.is_engine_away() {
                    None
                } else {
                    Some((now, hash))
                };
                return Ok(true);
            }
        };
        self.payloads.succeed();
        self.told = Some((now, hash));
        let verdict = verdict(&status);
        let Some(place) = place else {
            // It is of a payload from before the first block here.
            if let Verdict::Invalid(_) = verdict {
                let word = word(&status);
                return Err(format!("the chain begins on a payload that is {word}"));
            }
            return Ok(true);
        };
        self.store.on_verdict(place, verdict);
        if let Verdict::Invalid(_) = verdict {
            log(&format!(
                "{slot} {} can't be the head: {}",
                to_hex(&root),
                word(&status)
            ));
            if self.store.payload_verdict(place) == Some(Verdict::Valid) {
                return Err("the execution client has changed its mind".to_string());
            }
            return Ok(false);
        }
        Ok(true)
    }

    /// Looks for the head, tells the execution client, and saves all that a restart needs.
    pub fn settle(&mut self) -> Result<(), String> {
        let node = self.find_head()?;
        let place = node.place;
        let is_full = node.status != PayloadStatus::Empty;
        let entry = self
            .store
            .entry(place)
            .map_err(|invalid| invalid.0.to_string())?;
        let head = store::Place {
            slot: entry.slot,
            root: entry.root,
        };
        let is_same = head.root == self.head && is_full == self.is_full;
        if is_same && self.store.finalized.epoch == self.final_epoch {
            return Ok(());
        }
        self.head = head.root;
        self.is_full = is_full;
        // Votes can move them to blocks whose states have left the memory.
        self.has_state(&head.root)?;
        let justified = self.store.justified.root;
        self.has_state(&justified)?;
        if let Some(light) = &mut self.light {
            light.on_head(&head.root, &mut self.database)?;
        }
        let is_new = self.store.finalized.epoch > self.final_epoch;
        if is_new {
            self.check_trusted()?;
            self.move_anchor()?;
        }
        let (justified, finalized) = (self.store.justified, self.store.finalized);
        let pointers = Pointers {
            network: self.genesis.validators_root,
            anchor: self.anchor,
            head,
            justified: store::Checkpoint {
                epoch: justified.epoch,
                root: justified.root,
            },
            finalized: store::Checkpoint {
                epoch: finalized.epoch,
                root: finalized.root,
            },
        };
        if self.points_later {
            // Pruning below goes by the pointers on the disk, so it keeps what these need.
            self.pointers = Some(pointers);
        } else {
            self.database.point(pointers)?;
        }
        let payload = match self.payloads.engine {
            _ if !is_full && self.store.has_payload(place) => "payload left out",
            _ if !is_full => "payload not here",
            Some(_) if self.store.is_optimistic(place) => "payload not checked yet",
            Some(_) => "payload valid",
            None => "payload not checked",
        };
        print(&format!(
            "{} {} is the head, justified {} {}, final {} {}, {payload}\n",
            head.slot,
            to_hex(&head.root),
            justified.epoch,
            to_hex(&justified.root),
            finalized.epoch,
            to_hex(&finalized.root)
        ))?;
        if is_new {
            self.final_epoch = finalized.epoch;
            self.forget();
            let spec = self.settings.spec;
            let epoch = self.store.current_epoch();
            let start_of = |kept| {
                epoch
                    .saturating_sub(kept)
                    .saturating_mul(spec.slots_per_epoch)
            };
            let mut blocks_from = start_of(kept_epochs(spec, epoch));
            let periods_from = period_of(spec, blocks_from);
            if blocks_from > 0
                && self.anchor.slot > spec.slots_per_historical_root
                && self
                    .first_block
                    .as_ref()
                    .is_some_and(|block| block.branch.is_empty())
                && !self.database.index().has_archive()
            {
                // A legacy folder can have a verified parent chain but
                // lack the state needed to prove the first window. Keep
                // those links until the proof can be rebuilt. Other data
                // (including columns) still follows normal retention.
                log("Keeping block history until the genesis proof can be rebuilt");
                blocks_from = 0;
            }
            if let Some(light) = &mut self.light {
                light.prune(periods_from);
            }
            if let Some(first) = &self.first_block
                && self.anchor.slot != 0
                && let Err(reason) =
                    crate::genesis::protect(self.settings.folder, &self.spec_at(0), first)
            {
                // Keep every source needed for another attempt. The next
                // finalized checkpoint will retry even without a new anchor.
                log(&format!(
                    "Deferring pruning until genesis can be saved: {reason}"
                ));
                return Ok(());
            }
            let keep = Keep {
                blocks_from,
                columns_from: start_of(spec.min_epochs_for_data_column_sidecars_requests),
                periods_from,
            };
            let window = spec.slots_per_historical_root;
            // A gap is not permission to discard the last migration source.
            // Keeping blocks alone would still let the index drop state zero.
            let pending = self
                .first_block
                .as_ref()
                .is_none_or(|first| self.anchor.slot > window && first.branch.is_empty());
            if pending
                && (self.database.index().archived_before(0).is_some()
                    || self.genesis_file.is_some())
            {
                self.database.prune_around_genesis(&keep, window)?;
            } else {
                self.database.prune(&keep)?;
            }
        }
        Ok(())
    }

    /// Notes that the database knows a new state to start from, which another thread wrote.
    /// Until then, the pointers name the one before.
    pub fn start_saved(&mut self, place: store::Place) {
        self.anchor = place;
        self.is_start_coming = false;
    }

    /// Saves the last final state, if the saved one is old, or lets another thread do it.
    fn move_anchor(&mut self) -> Result<(), String> {
        if self.is_start_coming {
            return Ok(());
        }
        let per_epoch = self.settings.spec.slots_per_epoch;
        // The anchor is the last block up to an epoch's start, whose first slot may be empty.
        let old = self
            .anchor
            .slot
            .saturating_add(per_epoch.saturating_sub(1))
            .checked_div(per_epoch)
            .unwrap_or(0);
        if self.store.finalized.epoch < old.saturating_add(SMALL_ANCHOR_EPOCHS) {
            return Ok(());
        }
        let Some(place) = self.store.find(&self.store.finalized.root) else {
            return Ok(());
        };
        let Some(entry) = self.store.entries.get(place) else {
            return Ok(());
        };
        // That of the last final block doesn't leave the memory.
        let Some(state) = entry.state() else {
            return Ok(());
        };
        let pause = anchor_epochs(state.validators.len());
        if self.store.finalized.epoch < old.saturating_add(pause) {
            return Ok(());
        }
        let start = self.store.finalized.epoch.saturating_mul(per_epoch);
        if self.spec_at(start).fork != entry.fork {
            // The fork's first slot was empty, and the fork choice can't start from a block and
            // a state of two forks. The next final epoch will do.
            return Ok(());
        }
        // The copy shares its memory with the state in the fork choice.
        let state = state.clone();
        let place = store::Place {
            slot: state.slot,
            root: entry.root,
        };
        let mut start = Start::new(place, self.settings.spec.at(entry.fork), state);
        let initial = self.spec_at(0);
        if let Some(first) = &mut self.first_block {
            crate::genesis::prepare(
                &initial,
                first,
                &start.state,
                &self.store.shared.genesis_branch,
            );
            // Serialize the two small files here. A background anchor write
            // can then never race a prune or a repair using the same .part.
            if let Err(reason) = crate::genesis::protect(self.settings.folder, &initial, first) {
                log(&format!(
                    "Keeping the old anchor until genesis can be saved: {reason}"
                ));
                return Ok(());
            }
        }
        if self.anchor.slot == 0
            && place.slot != 0
            && let Some(first) = &self.first_block
            && self.database.slot_of_block(&first.root).is_none()
        {
            start.genesis = Some(genesis_record(&self.spec_at(0), first.root, &first.signed)?);
        }
        if self.points_later {
            self.is_start_coming = true;
            self.next_start = Some(start);
            return Ok(());
        }
        self.database.save(&start.records()?)?;
        self.anchor = start.place;
        Ok(())
    }
}
