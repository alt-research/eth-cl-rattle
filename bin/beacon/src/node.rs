// `beacon follow`: follows the chain of another node.
//
// Every block is applied and checked here, its payload goes to an execution client, and
// the fork choice says which block is the head. The other node is only trusted for the
// first state, for whether the blobs of a block are there, and for not leaving out blocks.

use crate::clock::{pause, seconds};
use crate::commands::{check_payload_hash, learn_keys, print};
use crate::execution::{Engine, word};
use crate::files::{parse_block, parse_state};
use crate::source::Source;
use database::Database;
use engine::{PayloadStatus, Status};
use follow::{Ask, Block, Genesis, Place, Planner, check_checkpoint, genesis_block, last_block};
use fork_choice::{Execution, Store, Verdict};
use json::to_hex;
use std::io::{Write, stderr};
use store::{Keep, Pointers, Record};
use types::network::PowBlock;
use types::{BeaconState, Fork, NewPayloadRequest, Root, SignedBeaconBlock, Spec, encode};

/// How long to wait before the node is asked for its head again.
const PAUSE_MS: u64 = 500;

/// The first wait after an error, and the longest one.
const FIRST_WAIT_MS: u64 = 250;
const LONGEST_WAIT_MS: u64 = 32_000;

/// How often the same thing is asked for before the node is asked for its head again.
const MOST_TRIES: u64 = 3;

/// How many blocks are added before the head is looked for and saved, while the node's
/// head is far away.
const BATCH: u64 = 32;

/// How many epochs pass before a newer state is saved to start from. A restart applies the
/// blocks since then again, and a large network's state has hundreds of megabytes.
const ANCHOR_EPOCHS: u64 = 32;

/// How many epochs blocks stay after they are final. The specs ask nodes to serve so many
/// (`MIN_EPOCHS_FOR_BLOCK_REQUESTS`).
const KEPT_EPOCHS: u64 = 33_024;

const NO_ROOT: Root = [0; 32];

pub struct Settings<'a> {
    pub spec: &'a Spec,
    pub url: &'a str,
    pub folder: &'a str,
    /// The name of the state to start from in an empty folder.
    pub start: &'a str,
    /// The execution client's address and the file with the secret.
    pub engine: Option<(&'a str, &'a str)>,
    pub threads: usize,
}

fn log(text: &str) {
    // If this fails, there is nobody to tell.
    let _ = stderr().write_all(format!("{text}\n").as_bytes());
}

/// Waits longer after each failure in a row, and says why, but only once for the same
/// reason.
struct Patience {
    wait_ms: u64,
    failures: u64,
    reason: String,
}

impl Patience {
    fn new() -> Patience {
        Patience {
            wait_ms: FIRST_WAIT_MS,
            failures: 0,
            reason: String::new(),
        }
    }

    fn fail(&mut self, reason: String) {
        if self.reason != reason {
            log(&format!("{reason}. Trying again"));
            self.reason = reason;
        }
        self.failures = self.failures.saturating_add(1);
        pause(self.wait_ms);
        self.wait_ms = self.wait_ms.saturating_mul(2).min(LONGEST_WAIT_MS);
    }

    /// It works again.
    fn succeed(&mut self) {
        if !self.reason.is_empty() {
            log("It works again");
            self.reason = String::new();
        }
        self.wait_ms = FIRST_WAIT_MS;
        self.failures = 0;
    }
}

/// Tries until it works.
fn insist<T>(mut attempt: impl FnMut() -> Result<T, String>) -> T {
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

fn verdict(status: &PayloadStatus) -> Verdict {
    match status.status {
        Status::Valid => Verdict::Valid,
        Status::Syncing | Status::Accepted => Verdict::Unknown,
        Status::Invalid | Status::InvalidBlockHash => Verdict::Invalid(status.latest_valid_hash),
    }
}

/// Asks the execution client about payloads, if there is one.
struct Payloads {
    engine: Option<Engine>,
    /// What it said about the last payload, if that isn't valid.
    complaint: String,
}

impl Execution for Payloads {
    /// While the execution client can't be reached, this waits for it.
    fn new_payload(&mut self, s: &Spec, request: &NewPayloadRequest) -> Verdict {
        self.complaint = String::new();
        let Some(engine) = &mut self.engine else {
            return Verdict::Unknown;
        };
        match insist(|| engine.new_payload(s, request)) {
            Some(status) => {
                let verdict = verdict(&status);
                if verdict != Verdict::Valid {
                    self.complaint = word(&status);
                }
                verdict
            }
            None => Verdict::Valid,
        }
    }

    /// The merge is long past in all networks that can be followed.
    fn pow_block(&self, _hash: &Root) -> Option<PowBlock> {
        None
    }
}

struct Node<'a> {
    settings: &'a Settings<'a>,
    genesis: Genesis,
    store: Store,
    database: Database,
    payloads: Payloads,
    /// The state on the disk to start from.
    anchor: store::Place,
    /// The last head that was printed.
    head: Root,
    /// The slot in which the execution client was last told the head.
    told: u64,
    final_epoch: u64,
}

/// Follows the chain until something is wrong with it.
pub fn follow(settings: &Settings) -> Result<bool, String> {
    let mut source = Source::new(settings.url)?;
    let genesis = insist(|| source.genesis());
    let engine = settings
        .engine
        .map(|(url, jwt)| insist(|| Engine::connect(url, jwt)));
    if engine.is_none() {
        log("Without --execution-endpoint, nobody checks what transactions do");
    }
    let payloads = Payloads {
        engine,
        complaint: String::new(),
    };
    let restart = Database::open(settings.folder, genesis.validators_root)?;
    for name in &restart.broken {
        log(&format!("{} can't be read", name.path()));
    }
    let mut database = restart.database;
    let mut again = Vec::new();
    let mut old_head = None;
    let (state, block, anchor) = match restart.found {
        Some(found) => {
            let (s, state) = parse_state(settings.spec, &found.state, "the saved state")?;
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
        None => first_anchor(settings, &genesis, &mut source, &mut database)?,
    };
    let slot = anchor.slot;
    print(&format!(
        "starts from slot {slot}, block {}\n",
        to_hex(&anchor.root)
    ))?;
    let store = Store::new(settings.spec, state, &block.message)
        .map_err(|invalid| format!("can't start: {}", invalid.0))?;
    let mut node = Node {
        settings,
        genesis,
        store,
        database,
        payloads,
        anchor,
        head: NO_ROOT,
        told: 0,
        final_epoch: 0,
    };
    let _ = node
        .store
        .at_block(0, |step| learn_keys(step, settings.threads, usize::MAX));
    node.add_again(&again)?;
    node.settle()?;
    if let Some(old_head) = old_head
        && !node.is_in_chain(&old_head)
    {
        log("The chain isn't the one from before the restart");
    }
    node.run(&mut source)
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

/// Gets a state and its block from the other node, and saves them.
fn first_anchor(
    settings: &Settings,
    genesis: &Genesis,
    source: &mut Source,
    database: &mut Database,
) -> Result<(BeaconState, SignedBeaconBlock, store::Place), String> {
    let (s, state, bytes) = insist(|| source.state(settings.spec, settings.start));
    check_checkpoint(&s, &state, genesis.time, &genesis.validators_root)
        .map_err(|invalid| invalid.0.to_string())?;
    refuse_gloas(&s)?;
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

fn refuse_gloas(s: &Spec) -> Result<(), String> {
    if s.has(Fork::Gloas) {
        return Err("following a chain past the fork Gloas isn't possible yet".to_string());
    }
    Ok(())
}

impl Node<'_> {
    fn spec_at(&self, slot: u64) -> Spec {
        let spec = self.settings.spec;
        let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
        spec.at(spec.fork_at(epoch))
    }

    fn tick(&mut self) {
        self.store.on_tick(seconds().saturating_mul(1000));
    }

    /// Checks a block and adds it. The error says why it can't be added.
    fn add(&mut self, signed: &SignedBeaconBlock) -> Result<(), String> {
        let slot = signed.message.slot;
        let s = self.spec_at(slot);
        refuse_gloas(&s)?;
        // The other node's clock can be a bit ahead.
        for _ in 0..100 {
            self.tick();
            if self.store.current_slot() >= slot {
                break;
            }
            pause(100);
        }
        check_payload_hash(&s, signed)?;
        self.store
            .on_block(signed, true, &mut self.payloads)
            .map_err(|invalid| {
                let complaint = &self.payloads.complaint;
                if complaint.is_empty() {
                    invalid.0.to_string()
                } else {
                    format!("{} ({complaint})", invalid.0)
                }
            })?;
        self.store.take_votes(&signed.message);
        Ok(())
    }

    /// Adds the blocks that were saved before a restart.
    fn add_again(&mut self, places: &[store::Place]) -> Result<(), String> {
        let mut added = 0u64;
        for place in places {
            if self.store.find(&place.root).is_some() {
                continue;
            }
            let Some(ssz) = self.database.block(&place.root)? else {
                continue;
            };
            let (_, signed) = parse_block(self.settings.spec, &ssz, "a saved block")?;
            // Some are of forks that lost, whose parents can be gone.
            match self.add(&signed) {
                Ok(()) => added = added.saturating_add(1),
                Err(reason) => {
                    let root = to_hex(&place.root);
                    log(&format!("{} {root} is left out: {reason}", place.slot));
                }
            }
        }
        if !places.is_empty() {
            print(&format!("added {added} saved blocks\n"))?;
        }
        Ok(())
    }

    fn run(&mut self, source: &mut Source) -> Result<bool, String> {
        let slot = self.newest_slot();
        let mut planner = Planner::new(slot);
        let mut patience = Patience::new();
        let mut since = 0u64;
        loop {
            let ask = planner.next();
            let answer = match ask {
                Ask::Head => match source.head() {
                    Ok(head) => {
                        patience.succeed();
                        self.tick();
                        if self.store.find(&head.root).is_some() {
                            // All that the node has is here.
                            since = 0;
                            self.settle()?;
                            pause(PAUSE_MS);
                        } else {
                            planner.go_to(head);
                        }
                        continue;
                    }
                    Err(reason) => Err(reason),
                },
                Ask::BlockAt(slot) => source.block_at(self.settings.spec, slot),
                Ask::BlockOf(root) => source.block_of(self.settings.spec, &root),
            };
            let block = match answer {
                Ok(block) => {
                    patience.succeed();
                    block
                }
                Err(reason) => {
                    patience.fail(reason);
                    // By then there can be another head.
                    if patience.failures >= MOST_TRIES {
                        planner.forget();
                    }
                    continue;
                }
            };
            let is_parent_known = match &block {
                Some(block) => self.store.find(&block.signed.message.parent_root).is_some(),
                None => false,
            };
            let final_slot = self
                .store
                .finalized
                .epoch
                .saturating_mul(self.settings.spec.slots_per_epoch);
            let blocks = match planner.take(block, is_parent_known, final_slot) {
                Ok(blocks) => blocks,
                Err(reason) => {
                    patience.fail(reason.to_string());
                    continue;
                }
            };
            for block in blocks {
                self.add_new(block)?;
                since = since.saturating_add(1);
                if since >= BATCH {
                    since = 0;
                    self.settle()?;
                }
            }
        }
    }

    /// Adds a block that came from the other node, and saves it.
    fn add_new(&mut self, block: Block) -> Result<(), String> {
        let Place { slot, root } = block.place;
        // The other node has checked it as well, so one of the two is wrong, and going on
        // would lead nowhere.
        self.add(&block.signed)
            .map_err(|reason| format!("{slot} {} isn't valid: {reason}", to_hex(&root)))?;
        match Record::block(root, block.ssz) {
            Some(record) => self.database.save(&[record]),
            None => Err("a block is too short".to_string()),
        }
    }

    fn newest_slot(&self) -> u64 {
        let mut newest = self.anchor.slot;
        for entry in &self.store.entries {
            newest = newest.max(entry.slot);
        }
        newest
    }

    /// Whether a block is in the chain of the head, which can be newer.
    fn is_in_chain(&self, block: &store::Place) -> bool {
        let mut next = self.store.find(&self.head);
        for _ in 0..self.store.entries.len() {
            let Some(entry) = next.and_then(|place| self.store.entries.get(place)) else {
                return false;
            };
            if entry.root == block.root {
                return true;
            }
            next = entry.parent;
        }
        false
    }

    /// The place of the head. If the execution client says that its payload is wrong, then
    /// there is another head.
    fn find_head(&mut self) -> Result<usize, String> {
        for _ in 0..self.store.entries.len() {
            let head = self.store.head().map_err(|invalid| invalid.0.to_string())?;
            let place = head.place;
            if self.tell(place)? {
                return Ok(place);
            }
        }
        Err("no block has a valid payload".to_string())
    }

    /// The hash of a block's payload, or zeros if the block isn't there any more.
    fn payload_of(&self, root: &Root) -> Root {
        let place = self.store.find(root);
        match place.and_then(|place| self.store.entries.get(place)) {
            Some(entry) => entry.block_hash,
            None => NO_ROOT,
        }
    }

    /// Tells the execution client the head, if that is new or a slot has passed. Gives
    /// whether it can be the head.
    fn tell(&mut self, place: usize) -> Result<bool, String> {
        let entry = self
            .store
            .entry(place)
            .map_err(|invalid| invalid.0.to_string())?;
        let (root, hash, slot) = (entry.root, entry.block_hash, entry.slot);
        let now = self.store.current_slot();
        if hash == NO_ROOT || root == self.head && now == self.told {
            return Ok(true);
        }
        let safe = self.payload_of(&self.store.justified.root);
        let finalized = self.payload_of(&self.store.finalized.root);
        let s = self.spec_at(slot);
        let Some(engine) = &mut self.payloads.engine else {
            return Ok(true);
        };
        let status = insist(|| engine.forkchoice(&s, &hash, &safe, &finalized));
        self.told = now;
        let verdict = verdict(&status);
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
    fn settle(&mut self) -> Result<(), String> {
        let place = self.find_head()?;
        let entry = self
            .store
            .entry(place)
            .map_err(|invalid| invalid.0.to_string())?;
        let head = store::Place {
            slot: entry.slot,
            root: entry.root,
        };
        if head.root == self.head && self.store.finalized.epoch == self.final_epoch {
            return Ok(());
        }
        self.head = head.root;
        let is_new = self.store.finalized.epoch > self.final_epoch;
        if is_new {
            self.move_anchor()?;
        }
        let (justified, finalized) = (self.store.justified, self.store.finalized);
        self.database.point(Pointers {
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
        })?;
        let payload = match self.payloads.engine {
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
            self.store.prune();
            let epoch = self.store.current_epoch().saturating_sub(KEPT_EPOCHS);
            let slot = epoch.saturating_mul(self.settings.spec.slots_per_epoch);
            self.database.prune(&Keep {
                blocks_from: slot,
                columns_from: slot,
            })?;
        }
        Ok(())
    }

    /// Saves the last final state, if the saved one is old.
    fn move_anchor(&mut self) -> Result<(), String> {
        let per_epoch = self.settings.spec.slots_per_epoch;
        let old = self.anchor.slot.checked_div(per_epoch).unwrap_or(0);
        if self.store.finalized.epoch < old.saturating_add(ANCHOR_EPOCHS) {
            return Ok(());
        }
        let Some(place) = self.store.find(&self.store.finalized.root) else {
            return Ok(());
        };
        let Some(entry) = self.store.entries.get(place) else {
            return Ok(());
        };
        let s = self.settings.spec.at(entry.fork);
        let state = entry.state();
        let anchor = store::Place {
            slot: state.slot,
            root: entry.root,
        };
        let Some(record) = Record::state(entry.root, encode(&s, state)) else {
            return Err("a state is too short".to_string());
        };
        self.database.save(&[record])?;
        self.anchor = anchor;
        Ok(())
    }
}
