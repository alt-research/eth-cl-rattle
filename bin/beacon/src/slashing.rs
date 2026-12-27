// The slasher's thread, which runs with --slasher. The chain gives it the headers and the
// votes whose signatures were checked, from gossip and from the blocks that it added. What
// it finds comes back to the chain, which checks each slashing by the state transition's
// rules at the head before it puts it into the pool for this node's proposers, and with
// --slasher-broadcast sends it to other nodes. `crates/slasher` says how it works.

use crate::clock::{milliseconds, pause};
use crate::desk::Desk;
use crate::network::Order;
use crate::node::{Node, log};
use crate::queue::Queue;
use database::Folder;
use fork_choice::Store;
use gossip::{Gate, Refusal, Seen, Signed, Topic};
use pools::parts_of;
use slasher::{Config, Counts, Finding, MOST_CHUNKS, Slasher, Way};
use types::{
    AttesterSlashing, IndexedAttestation, SignedBeaconBlock, SignedBeaconBlockHeader, Ssz, encode,
};

/// How many messages may wait for the slasher. Later ones are left out: most votes come
/// again in aggregates and blocks.
const MOST_WAITING: usize = 1 << 18;

/// How long the thread sleeps at most until its next round, in milliseconds, so that it soon
/// sees when the chain's thread is gone. What comes meanwhile waits for the round.
const REST: u64 = 1000;

/// How often in a row it may read files and step before it waits for the next round.
const MOST_ROUNDS: usize = 256;

/// After a failure of the disk, how long it waits before it starts again from the disk.
const AGAIN_MS: u64 = 10_000;

/// The folders whose files it lists. Those of the cells are read without a listing.
const LISTED: [&str; 3] = ["votes", "proposals", "progress"];

pub struct Options {
    pub folder: String,
    pub config: Config,
    /// How often it compares what came, and how far into a slot, in milliseconds.
    pub update_ms: u64,
    pub offset_ms: u64,
    pub broadcast: bool,
}

/// What the thread tells the chain.
pub enum Back {
    Found(Finding),
    Report(Report),
}

/// Numbers for the metrics.
#[derive(Clone, Copy, Default)]
pub struct Report {
    pub counts: Counts,
    pub chunks: u64,
    pub waiting: u64,
    /// How often the disk failed, and it started again from what was there.
    pub failures: u64,
    /// How long the last round took, in milliseconds.
    pub round_ms: u64,
}

impl Report {
    /// Text for Prometheus. Where Prysm counts the same, the names are Prysm's.
    pub fn metrics(&self) -> String {
        let counts = &self.counts;
        let mut text = String::new();
        for (name, kind, value) in [
            ("slasher_double_votes_total", "counter", counts.double_votes),
            (
                "slasher_surrounding_votes_total",
                "counter",
                counts.surrounding_votes,
            ),
            (
                "slasher_surrounded_votes_total",
                "counter",
                counts.surrounded_votes,
            ),
            (
                "slasher_double_proposals_total",
                "counter",
                counts.double_proposals,
            ),
            (
                "slasher_attestations_processed_total",
                "counter",
                counts.votes,
            ),
            ("slasher_attestations_stored_total", "counter", counts.kept),
            (
                "slasher_attestations_dropped_total",
                "counter",
                counts.dropped,
            ),
            ("slasher_blocks_processed_total", "counter", counts.headers),
            ("slasher_writes_total", "counter", counts.writings),
            ("slasher_files_written_total", "counter", counts.files),
            ("slasher_disk_failures_total", "counter", self.failures),
            ("slasher_chunks_in_memory", "gauge", self.chunks),
            ("slasher_attestations_waiting", "gauge", self.waiting),
            ("slasher_last_round_milliseconds", "gauge", self.round_ms),
        ] {
            text += &format!("# TYPE {name} {kind}\n{name} {value}\n");
        }
        text
    }
}

/// The chain's side of the thread.
pub struct Link {
    pub inputs: Queue<Signed>,
    pub back: Queue<Back>,
    pub broadcast: bool,
    pub report: Report,
}

pub struct Worker {
    options: Options,
    genesis_ms: u64,
    slot_ms: u64,
    folder: Folder,
    slasher: Slasher,
    inputs: Queue<Signed>,
    back: Queue<Back>,
    report: Report,
}

/// Reads what the slasher wants until it wants nothing more.
fn read_wanted(folder: &Folder, slasher: &mut Slasher) -> Result<(), String> {
    for _ in 0..MOST_ROUNDS {
        let wants = slasher.wants();
        if wants.is_empty() {
            return Ok(());
        }
        for name in wants {
            let bytes = folder.read(&name)?;
            slasher.give(&name, bytes);
        }
    }
    Ok(())
}

/// The slasher of what is in the folder.
fn recover(folder: &Folder, config: Config) -> Result<Slasher, String> {
    let names = folder.list_of(&LISTED)?;
    let mut slasher = Slasher::new(config, &names, MOST_CHUNKS);
    read_wanted(folder, &mut slasher)?;
    if let Some(theirs) = slasher.refused() {
        return Err(format!(
            "the slasher's files were made with --slasher-history-length {} \
             --slasher-chunk-size {} --slasher-validator-chunk-size {}, and only those \
             can read them. Give those, or another --slasher-dir",
            theirs.history, theirs.epochs, theirs.validators
        ));
    }
    Ok(slasher)
}

/// Opens the slasher's folder and reads what it needs, before the node starts.
pub fn start(options: Options, genesis_time: u64, slot_ms: u64) -> Result<(Worker, Link), String> {
    options
        .config
        .check()
        .map_err(|why| format!("--slasher: {why}"))?;
    let folder = Folder::open_slasher(&options.folder)?;
    let slasher = recover(&folder, options.config)?;
    let config = options.config;
    log(&format!(
        "The slasher compares votes of the last {} epochs, keeps its files in {}, and {}",
        config.history,
        options.folder,
        if options.broadcast {
            "sends what it finds to other nodes"
        } else {
            "keeps what it finds for this node's proposers"
        }
    ));
    let (inputs, back) = (Queue::new(), Queue::new());
    let link = Link {
        inputs: inputs.other_end(),
        back: back.other_end(),
        broadcast: options.broadcast,
        report: Report::default(),
    };
    let worker = Worker {
        options,
        genesis_ms: genesis_time.saturating_mul(1000),
        slot_ms: slot_ms.max(1),
        folder,
        slasher,
        inputs,
        back,
        report: Report::default(),
    };
    Ok((worker, link))
}

impl Worker {
    /// The next time at which it compares what came, after a time.
    fn next_round(&self, now: u64) -> u64 {
        let first = self.genesis_ms.saturating_add(self.options.offset_ms);
        let period = self.options.update_ms.max(1);
        let rounds = now.saturating_sub(first).checked_div(period).unwrap_or(0);
        first.saturating_add(rounds.saturating_add(1).saturating_mul(period))
    }

    fn epoch_at(&self, now: u64) -> u64 {
        let slot = now
            .saturating_sub(self.genesis_ms)
            .checked_div(self.slot_ms)
            .unwrap_or(0);
        slot.checked_div(self.options.config.slots).unwrap_or(0)
    }

    /// Compares what came until the chain stops, and then writes what changed.
    pub fn run(mut self) {
        let mut next = self.next_round(milliseconds());
        while !self.inputs.is_alone() {
            let now = milliseconds();
            if now < next {
                pause(REST.min(next.saturating_sub(now)));
                continue;
            }
            next = self.next_round(now);
            for signed in self.inputs.take() {
                match signed {
                    Signed::Header(header) => self.slasher.take_header(header),
                    Signed::Vote(vote) => self.slasher.take_vote(vote),
                }
            }
            if let Err(error) = self.round(self.epoch_at(now)) {
                self.fail(&error);
            }
            self.report.round_ms = milliseconds().saturating_sub(now);
            self.report.counts = self.slasher.counts();
            self.report.chunks = self.slasher.chunks() as u64;
            self.report.waiting = self.slasher.waiting() as u64;
            self.back.put(Back::Report(self.report));
        }
        let actions = self.slasher.flush();
        if let Err(error) = self.folder.perform_all(&actions) {
            log(&format!(
                "The slasher couldn't write all at the end: {error}"
            ));
        }
    }

    fn round(&mut self, epoch: u64) -> Result<(), String> {
        for _ in 0..MOST_ROUNDS {
            read_wanted(&self.folder, &mut self.slasher)?;
            let outcome = self.slasher.step(epoch);
            // What it found goes to the chain before it is written, so a crash in between
            // loses none of it.
            for finding in outcome.findings {
                self.back.put(Back::Found(finding));
            }
            self.folder.perform_all(&outcome.actions)?;
            if self.slasher.wants().is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// After a failure of the disk, it forgets what it had and reads the folder again.
    /// What it wrote before is all there.
    fn fail(&mut self, error: &str) {
        self.report.failures = self.report.failures.saturating_add(1);
        log(&format!(
            "The slasher couldn't use its folder: {error}. It starts again from what is there"
        ));
        loop {
            pause(AGAIN_MS);
            match recover(&self.folder, self.options.config) {
                Ok(slasher) => {
                    self.slasher = slasher;
                    return;
                }
                Err(error) => log(&format!("The slasher can't start again: {error}")),
            }
            if self.inputs.is_alone() {
                return;
            }
        }
    }
}

/// Notes the header and the votes of a block that was added, for the slasher.
pub fn note_block(
    store: &Store,
    signed: &SignedBeaconBlock,
    votes: Vec<IndexedAttestation>,
    noted: &mut Vec<Signed>,
) {
    // The state after the block has its header, but for the root of the state.
    let s = store
        .s
        .at(store.s.fork_at(store.epoch_of(signed.message.slot)));
    if let Some(place) = store.find(&signed.message.root(&s))
        && let Some(state) = store.entries.get(place).and_then(|entry| entry.state())
    {
        let mut message = state.latest_block_header;
        message.state_root = signed.message.state_root;
        noted.push(Signed::Header(SignedBeaconBlockHeader {
            message,
            signature: signed.signature,
            pq_signature: signed.pq_signature.clone(),
        }));
    }
    for vote in votes {
        noted.push(Signed::Vote(vote));
    }
}

/// The validators that a slashing slashes, as text.
fn both_of(slashing: &AttesterSlashing) -> String {
    let mut both = Vec::new();
    for index in slashing.attestation_1.attesting_indices.iter() {
        if slashing.attestation_2.attesting_indices.contains(index) {
            both.push(index.to_string());
        }
    }
    both.join(", ")
}

/// Gives the slasher what came since the last time, and takes in what it found.
pub fn exchange(
    link: &mut Link,
    seen: &mut Seen,
    node: &mut Node,
    desk: &mut Desk,
    orders: &Queue<Order>,
) {
    let mut signed = seen.take_signed();
    if let Some(more) = &mut node.for_slasher {
        signed.append(more);
    }
    if !signed.is_empty() {
        link.inputs.put_below(signed, MOST_WAITING);
    }
    for back in link.back.take() {
        match back {
            Back::Report(report) => link.report = report,
            Back::Found(finding) => take(finding, link.broadcast, seen, node, desk, orders),
        }
    }
}

fn publish<T: Ssz>(node: &Node, orders: &Queue<Order>, topic: Topic, value: &T) {
    let store = &node.store;
    let s = node.spec_at(store.current_slot());
    let data = encode(&s, value);
    let epoch = store.current_epoch();
    orders.put(Order::Publish { topic, epoch, data });
}

/// Checks a slashing at the head, and uses it.
fn take(
    finding: Finding,
    broadcast: bool,
    seen: &mut Seen,
    node: &mut Node,
    desk: &mut Desk,
    orders: &Queue<Order>,
) {
    let now = milliseconds();
    match finding {
        Finding::Attester(way, slashing) => {
            let what = match way {
                Way::Double => "two votes for one target",
                Way::Surrounding | Way::Surrounded => "a vote that surrounds another",
            };
            let found = format!(
                "The slasher found {what} of validators {} in epoch {}",
                both_of(&slashing),
                slashing.attestation_2.data.target.epoch
            );
            let store = &node.store;
            if !store.s.slashes_attesters(store.current_epoch()) {
                log(&format!(
                    "{found}, but attesters can't be slashed until Izar"
                ));
                return;
            }
            let mut is_told = false;
            let s = node.spec_at(node.store.current_slot());
            for part in parts_of(&s, &slashing) {
                let verdict = Gate::new(&mut node.store, seen, now).attester_slashing(&part);
                if !is_new(verdict, "an attester slashing") {
                    continue;
                }
                if !is_told {
                    log(&found);
                    is_told = true;
                }
                // What can't count here still goes into blocks.
                let _ = node.store.on_attester_slashing(&part);
                desk.pools.operations.add_attester_slashing(&part);
                if broadcast {
                    publish(node, orders, Topic::AttesterSlashing, &part);
                }
            }
        }
        Finding::Proposer(slashing) => {
            let verdict = Gate::new(&mut node.store, seen, now).proposer_slashing(&slashing);
            if !is_new(verdict, "a proposer slashing") {
                return;
            }
            let header = &slashing.signed_header_1.message;
            log(&format!(
                "The slasher found two blocks of proposer {} for slot {}",
                header.proposer_index, header.slot
            ));
            desk.pools.operations.add_proposer_slashing(&slashing);
            if broadcast {
                publish(node, orders, Topic::ProposerSlashing, &slashing);
            }
        }
    }
}

/// Whether a slashing is new and can be used. The head may know it already, or may have
/// slashed its validators: then there is nothing to do.
fn is_new(verdict: Result<(), Refusal>, what: &str) -> bool {
    match verdict {
        Ok(()) => true,
        Err(Refusal::Known(_)) => false,
        Err(Refusal::Ignore(why) | Refusal::Reject(why)) => {
            log(&format!("The slasher's {what} isn't used: {why}"));
            false
        }
    }
}
