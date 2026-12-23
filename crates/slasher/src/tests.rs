// The slasher against a slow one that compares each vote with all others, on many random
// histories, and on a disk that can crash at any step.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use store::{Action, Kind, Name, Record, SLASHER_FOLDERS, is_unfinished};
use transition::is_slashable_data;
use types::{
    AttestationData, BeaconBlockHeader, Checkpoint, IndexedAttestation, ProposerSlashing, Seq,
    SignedBeaconBlockHeader,
};

/// Numbers that look random, and are the same in each run.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ x >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ x >> 31
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit.max(1)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

// The disk. Bytes reach it when they are synced, and names when their folder is.

#[derive(Clone)]
struct File {
    bytes: Vec<u8>,
    is_synced: bool,
}

#[derive(Clone)]
enum Change {
    Set(String, usize),
    Move(String, String, usize),
    Remove(String),
}

impl Change {
    fn path(&self) -> &str {
        match self {
            Change::Set(path, _) | Change::Move(_, path, _) | Change::Remove(path) => path,
        }
    }
}

fn change(names: &mut BTreeMap<String, usize>, change: &Change) {
    match change {
        Change::Set(path, file) => {
            names.insert(path.clone(), *file);
        }
        Change::Move(from, to, file) => {
            names.remove(from);
            names.insert(to.clone(), *file);
        }
        Change::Remove(path) => {
            names.remove(path);
        }
    }
}

fn folder_of(path: &str) -> &str {
    path.split_once('/').unwrap().0
}

#[derive(Clone, Default)]
struct Disk {
    files: Vec<File>,
    names: BTreeMap<String, usize>,
    synced: BTreeMap<String, usize>,
    changes: Vec<Change>,
    /// How many actions were done, and at which one the power fails.
    done: usize,
    fails_at: Option<usize>,
}

/// The power failed. What was found before is in it: the node takes in what a step found
/// before it writes.
struct Crashed(Vec<Finding>);

impl Disk {
    fn note(&mut self, made: Change) {
        change(&mut self.names, &made);
        self.changes.push(made);
    }

    fn perform(&mut self, action: &Action) {
        match action {
            Action::Create { path, bytes } => {
                self.files.push(File {
                    bytes: bytes.clone(),
                    is_synced: false,
                });
                self.note(Change::Set(path.clone(), self.files.len() - 1));
            }
            Action::Sync { path } => {
                let file = self.names[path];
                self.files[file].is_synced = true;
            }
            Action::Rename { from, to } => {
                assert_eq!(folder_of(from), folder_of(to));
                self.note(Change::Move(from.clone(), to.clone(), self.names[from]));
            }
            Action::SyncFolder { path } => {
                for made in std::mem::take(&mut self.changes) {
                    if folder_of(made.path()) == path {
                        change(&mut self.synced, &made);
                    } else {
                        self.changes.push(made);
                    }
                }
            }
            Action::Remove { path } => {
                if self.names.contains_key(path) {
                    self.note(Change::Remove(path.clone()));
                }
            }
        }
    }

    fn perform_all(&mut self, actions: &[Action], noise: &mut Noise) -> Result<(), Crashed> {
        for action in actions {
            if self.fails_at == Some(self.done) {
                self.crash(Some(action), noise);
                return Err(Crashed(Vec::new()));
            }
            self.perform(action);
            self.done += 1;
        }
        Ok(())
    }

    /// The power fails, maybe while an action is done. Some of what wasn't synced is lost.
    fn crash(&mut self, during: Option<&Action>, noise: &mut Noise) {
        if let Some(Action::Create { path, bytes }) = during {
            let part = bytes[..noise.below(bytes.len() as u64 + 1) as usize].to_vec();
            self.perform(&Action::Create {
                path: path.clone(),
                bytes: part,
            });
        }
        for made in std::mem::take(&mut self.changes) {
            if noise.chance(50) {
                change(&mut self.synced, &made);
            }
        }
        for file in &mut self.files {
            if !file.is_synced {
                let size = file.bytes.len() as u64;
                file.bytes.truncate(noise.below(size + 1) as usize);
                file.is_synced = true;
            }
        }
        self.names = self.synced.clone();
        self.fails_at = None;
    }

    fn read(&self, name: &Name) -> Option<Vec<u8>> {
        let file = *self.names.get(&name.path())?;
        Some(self.files[file].bytes.clone())
    }

    /// What the node lists: all but the cells.
    fn list(&self) -> Vec<Name> {
        let mut names = Vec::new();
        for path in self.names.keys() {
            let (folder, file) = path.split_once('/').unwrap();
            assert!(SLASHER_FOLDERS.contains(&folder));
            if !is_unfinished(file) && folder != "cells" {
                names.push(Name::read(folder, file).unwrap());
            }
        }
        names
    }

    fn count(&self, folder: &str) -> usize {
        let mut count = 0;
        for path in self.names.keys() {
            if folder_of(path) == folder && !is_unfinished(path) {
                count += 1;
            }
        }
        count
    }
}

// A slow slasher, which keeps all votes and compares each new one with all of them.

#[derive(Clone, Default)]
struct Slow {
    epoch: u64,
    history: u64,
    slots: u64,
    votes: BTreeMap<u64, Vec<AttestationData>>,
    early: Vec<IndexedAttestation>,
    reported: BTreeSet<u64>,
    headers: BTreeMap<(u64, u64), BeaconBlockHeader>,
    reported_proposers: BTreeSet<u64>,
}

fn goes_up(vote: &IndexedAttestation) -> bool {
    !vote.attesting_indices.is_empty()
        && vote.attesting_indices.windows(2).all(|two| two[0] < two[1])
}

impl Slow {
    fn new(config: Config) -> Slow {
        Slow {
            history: config.history,
            slots: config.slots,
            ..Slow::default()
        }
    }

    fn start(&self) -> u64 {
        (self.epoch + 1).saturating_sub(self.history)
    }

    fn step(
        &mut self,
        epoch: u64,
        votes: &[IndexedAttestation],
        headers: &[SignedBeaconBlockHeader],
    ) {
        self.epoch = self.epoch.max(epoch);
        let start = self.start();
        for header in headers {
            let message = header.message;
            if message.slot / self.slots < start {
                continue;
            }
            match self.headers.get(&(message.slot, message.proposer_index)) {
                Some(first) if *first != message => {
                    self.reported_proposers.insert(message.proposer_index);
                }
                Some(_) => {}
                None => {
                    self.headers
                        .insert((message.slot, message.proposer_index), message);
                }
            }
        }
        let mut all = std::mem::take(&mut self.early);
        all.extend_from_slice(votes);
        for vote in all {
            let (source, target) = (vote.data.source.epoch, vote.data.target.epoch);
            if source > target || target < start || target > self.epoch + 2 || !goes_up(&vote) {
                continue;
            }
            if target > self.epoch {
                self.early.push(vote);
                continue;
            }
            for validator in vote.attesting_indices.iter() {
                let known = self.votes.entry(*validator).or_default();
                for old in known.iter() {
                    if old.target.epoch >= start
                        && (is_slashable_data(old, &vote.data)
                            || is_slashable_data(&vote.data, old))
                    {
                        self.reported.insert(*validator);
                    }
                }
                if target - source + 1 < 1 << 16 {
                    known.push(vote.data);
                }
            }
        }
    }
}

// Random histories.

const VALIDATORS: u64 = 24;

fn root(number: u64) -> [u8; 32] {
    let mut root = [0; 32];
    root[..8].copy_from_slice(&number.to_le_bytes());
    root
}

fn data(slot: u64, index: u64, block: u64, source: u64, target: u64) -> AttestationData {
    AttestationData {
        slot,
        index,
        beacon_block_root: root(block),
        source: Checkpoint {
            epoch: source,
            root: root(source + 1000),
        },
        target: Checkpoint {
            epoch: target,
            root: root(target + 2000),
        },
    }
}

fn vote(indices: Vec<u64>, data: AttestationData, noise: &mut Noise) -> IndexedAttestation {
    let mut signature = [0; 96];
    signature[..8].copy_from_slice(&noise.next().to_le_bytes());
    IndexedAttestation {
        attesting_indices: Seq::new(indices),
        data,
        signature,
        pq_signatures: types::Seq::new(Vec::new()),
    }
}

/// Some validators, in order.
fn committee(noise: &mut Noise, most: u64) -> Vec<u64> {
    let size = 1 + noise.below(most);
    let mut chosen = BTreeSet::new();
    for _ in 0..size {
        chosen.insert(noise.below(VALIDATORS));
    }
    chosen.into_iter().collect()
}

/// Votes of one step. Most are as honest validators make them, and a few are not.
fn votes_of(noise: &mut Noise, epoch: u64, weird: u64, early: u64) -> Vec<IndexedAttestation> {
    let mut votes = Vec::new();
    for _ in 0..noise.below(6) {
        let back = noise.below(4).min(epoch);
        let target = epoch - back + u64::from(noise.chance(early));
        let slot = target * 4 + noise.below(4);
        let honest = data(slot, 0, target, target.saturating_sub(1), target);
        let data = if noise.chance(weird) {
            let low = target.saturating_sub(12);
            let source = low + noise.below(target + 2 - low);
            let source = if noise.chance(3) { 0 } else { source };
            data(slot, noise.below(2), noise.below(3), source, target)
        } else {
            honest
        };
        let most = if noise.chance(50) { 2 } else { 8 };
        let indices = committee(noise, most);
        if noise.chance(2) {
            // Not in order: no slashing can have it.
            let mut indices = indices.clone();
            indices.reverse();
            if indices.len() > 1 {
                votes.push(vote(indices, data, noise));
            }
        }
        votes.push(vote(indices, data, noise));
    }
    votes
}

fn headers_of(noise: &mut Noise, epoch: u64, slots: u64) -> Vec<SignedBeaconBlockHeader> {
    let mut headers = Vec::new();
    for _ in 0..noise.below(3) {
        let first = (epoch.saturating_sub(10)) * slots;
        let slot = first + noise.below((epoch + 1) * slots - first);
        let message = BeaconBlockHeader {
            slot,
            proposer_index: (slot * 7 + noise.below(2)) % VALIDATORS,
            parent_root: root(slot),
            state_root: root(slot + 1),
            body_root: root(u64::from(noise.chance(10))),
        };
        let mut signature = [0; 96];
        signature[..8].copy_from_slice(&noise.next().to_le_bytes());
        headers.push(SignedBeaconBlockHeader {
            message,
            signature,
            pq_signature: types::Seq::new(Vec::new()),
        });
    }
    headers
}

/// One step of a history: the epoch, and what came in it.
#[derive(Clone)]
struct Step {
    epoch: u64,
    votes: Vec<IndexedAttestation>,
    headers: Vec<SignedBeaconBlockHeader>,
}

fn history(
    noise: &mut Noise,
    config: Config,
    first: u64,
    epochs: u64,
    weird: u64,
    early: u64,
) -> Vec<Step> {
    let mut steps = Vec::new();
    for epoch in first..first + epochs {
        for _ in 0..1 + noise.below(3) {
            steps.push(Step {
                epoch,
                votes: votes_of(noise, epoch, weird, early),
                headers: headers_of(noise, epoch, config.slots),
            });
        }
        if noise.chance(10) {
            // Some epochs go by without anything.
            steps.push(Step {
                epoch: epoch + noise.below(config.history + 2),
                votes: Vec::new(),
                headers: Vec::new(),
            });
        }
    }
    let mut last = 0;
    for step in &mut steps {
        step.epoch = step.epoch.max(last);
        last = step.epoch;
    }
    steps
}

// Running it.

/// Gives the slasher all that it wants, and steps until it wants nothing more.
fn drive(
    slasher: &mut Slasher,
    disk: &mut Disk,
    epoch: u64,
    noise: &mut Noise,
    flushed: &mut bool,
) -> Result<Vec<Finding>, Crashed> {
    let mut findings = Vec::new();
    for _ in 0..1000 {
        loop {
            let wants = slasher.wants();
            if wants.is_empty() {
                break;
            }
            for name in wants {
                slasher.give(&name, disk.read(&name));
            }
        }
        let outcome = slasher.step(epoch);
        findings.extend(outcome.findings);
        if disk.perform_all(&outcome.actions, noise).is_err() {
            return Err(Crashed(findings));
        }
        let is_progress = |action: &Action| matches!(action, Action::Rename { to, .. } if to.starts_with("progress/"));
        if outcome.actions.iter().any(is_progress) {
            *flushed = true;
        }
        if slasher.wants().is_empty() {
            return Ok(findings);
        }
    }
    panic!("the slasher keeps wanting files");
}

fn start(config: Config, disk: &Disk) -> Slasher {
    let mut slasher = Slasher::new(config, &disk.list(), 6);
    loop {
        let wants = slasher.wants();
        if wants.is_empty() {
            break;
        }
        for name in wants {
            slasher.give(&name, disk.read(&name));
        }
    }
    assert_eq!(slasher.refused(), None);
    slasher
}

/// What was found is no false accusation: it is made of what came in, and slashable.
/// Gives the validators that it accuses.
fn check_findings(
    findings: &[Finding],
    steps: &[Step],
    attesters: &mut BTreeSet<u64>,
    proposers: &mut BTreeSet<u64>,
) {
    let was_given = |vote: &IndexedAttestation| steps.iter().any(|step| step.votes.contains(vote));
    let was_signed = |header: &SignedBeaconBlockHeader| {
        steps.iter().any(|step| {
            step.headers
                .iter()
                .any(|one| one.message == header.message && one.signature == header.signature)
        })
    };
    for finding in findings {
        match finding {
            Finding::Attester(way, slashing) => {
                let (first, second) = (&slashing.attestation_1, &slashing.attestation_2);
                assert!(
                    was_given(first) && was_given(second),
                    "a vote that nobody signed"
                );
                assert!(
                    is_slashable_data(&first.data, &second.data),
                    "votes that aren't slashable"
                );
                let is_double = first.data.target.epoch == second.data.target.epoch;
                assert_eq!(is_double, *way == Way::Double);
                let mut anyone = false;
                for index in first.attesting_indices.iter() {
                    if second.attesting_indices.contains(index) {
                        attesters.insert(*index);
                        anyone = true;
                    }
                }
                assert!(anyone, "a slashing of nobody");
            }
            Finding::Proposer(ProposerSlashing {
                signed_header_1: first,
                signed_header_2: second,
            }) => {
                assert!(
                    was_signed(first) && was_signed(second),
                    "a header that nobody signed"
                );
                assert_eq!(first.message.slot, second.message.slot);
                assert_eq!(first.message.proposer_index, second.message.proposer_index);
                assert!(first.message != second.message);
                proposers.insert(first.message.proposer_index);
            }
        }
    }
}

fn config(noise: &mut Noise) -> Config {
    let epochs = [1, 2, 4][noise.below(3) as usize];
    Config {
        history: epochs * (1 + noise.below(4)),
        epochs,
        validators: [1, 4, 5, 32][noise.below(4) as usize],
        slots: 4,
    }
}

/// Where histories begin: at genesis, a little later, or where the rounds of the epochs
/// go back to zero.
fn first_epoch(noise: &mut Noise, config: Config) -> u64 {
    match noise.below(3) {
        0 => 0,
        1 => noise.below(50),
        _ => (config.history << 16) - noise.below(20),
    }
}

#[test]
fn it_finds_what_the_slow_one_finds() {
    let mut noise = Noise(1);
    for run in 0..300 {
        let config = config(&mut noise);
        let first = first_epoch(&mut noise, config);
        let steps = history(&mut noise, config, first, 30, [2, 10, 30][run % 3], 5);
        let mut disk = Disk::default();
        let mut slasher = start(config, &disk);
        let mut slow = Slow::new(config);
        let mut attesters = BTreeSet::new();
        let mut proposers = BTreeSet::new();
        for (at, step) in steps.iter().enumerate() {
            for vote in &step.votes {
                slasher.take_vote(vote.clone());
            }
            for header in &step.headers {
                slasher.take_header(header.clone());
            }
            let findings = drive(&mut slasher, &mut disk, step.epoch, &mut noise, &mut false)
                .unwrap_or_else(|_| panic!("no crash"));
            check_findings(&findings, &steps, &mut attesters, &mut proposers);
            slow.step(step.epoch, &step.votes, &step.headers);
            assert_eq!(
                attesters, slow.reported,
                "run {run}, step {at}, {config:?}, from {first}"
            );
            assert_eq!(proposers, slow.reported_proposers, "run {run}, step {at}");
        }
        // What is kept on the disk doesn't go back further than the history.
        let _ = disk.perform_all(&slasher.flush(), &mut noise);
        let last = steps.last().map_or(0, |step| step.epoch);
        let start = (last + 1).saturating_sub(config.history);
        let rows = VALIDATORS.div_ceil(config.validators) as usize;
        let columns = (config.history / config.epochs) as usize + 1;
        assert!(disk.count("cells") <= rows * columns);
        assert!(disk.count("proposals") <= config.history as usize);
        assert!(disk.count("progress") <= 2);
        for name in disk.list() {
            if matches!(name.kind, Kind::Votes) {
                assert!(name.slot >= start, "{name:?} {last}");
            }
            if matches!(name.kind, Kind::Proposals) {
                assert!(name.number >= start, "{name:?} {last}");
            }
        }
    }
}

#[test]
fn restarts_lose_nothing_that_was_written() {
    let mut noise = Noise(2);
    for run in 0..300 {
        let config = config(&mut noise);
        let first = first_epoch(&mut noise, config);
        // Votes for later epochs wait in memory, and a restart loses them.
        let steps = history(&mut noise, config, first, 16, 10, 0);
        let mut disk = Disk::default();
        let mut slasher = start(config, &disk);
        let mut attesters = BTreeSet::new();
        let mut proposers = BTreeSet::new();
        let mut slow = Slow::new(config);
        for step in &steps {
            if noise.chance(20) {
                // A restart where all was written.
                let _ = disk.perform_all(&slasher.flush(), &mut noise);
                slasher = start(config, &disk);
            }
            for vote in &step.votes {
                slasher.take_vote(vote.clone());
            }
            for header in &step.headers {
                slasher.take_header(header.clone());
            }
            let findings = drive(&mut slasher, &mut disk, step.epoch, &mut noise, &mut false)
                .unwrap_or_else(|_| panic!("no crash"));
            check_findings(&findings, &steps, &mut attesters, &mut proposers);
            slow.step(step.epoch, &step.votes, &step.headers);
            // A restart finds again what was found before, but nothing else.
            assert!(attesters.is_subset(&slow.reported), "run {run}");
            assert!(slow.reported.is_subset(&attesters), "run {run}");
            assert_eq!(proposers, slow.reported_proposers, "run {run}");
        }
    }
}

/// Runs a history, and crashes at an action. Gives the validators that it found, and
/// those that the slow one finds with the steps that were surely written and those after.
fn crash_once(
    config: Config,
    steps: &[Step],
    fails_at: usize,
    noise: &mut Noise,
) -> (BTreeSet<u64>, BTreeSet<u64>, BTreeSet<u64>, bool) {
    let mut disk = Disk {
        fails_at: Some(fails_at),
        ..Disk::default()
    };
    let mut slasher = start(config, &disk);
    let mut attesters = BTreeSet::new();
    let mut proposers = BTreeSet::new();
    // Before the last writing, the steps before this one were all compared, but for votes
    // of later epochs, which waited in memory. A crash may lose the rest.
    let mut written = (0, 0);
    let mut lost = 0..0;
    let mut waited = 0;
    // The votes in the files that are left, which the slasher goes over again.
    let mut recovered = Vec::new();
    let mut crashed = false;
    for (at, step) in steps.iter().enumerate() {
        for vote in &step.votes {
            slasher.take_vote(vote.clone());
        }
        for header in &step.headers {
            slasher.take_header(header.clone());
        }
        let mut flushed = false;
        match drive(&mut slasher, &mut disk, step.epoch, noise, &mut flushed) {
            Ok(findings) => {
                check_findings(&findings, steps, &mut attesters, &mut proposers);
                if flushed && !crashed {
                    // All was compared that was due when the drive before ended.
                    let before = at.checked_sub(1).map_or(0, |before| steps[before].epoch);
                    written = (at, before);
                }
            }
            Err(Crashed(findings)) => {
                check_findings(&findings, steps, &mut attesters, &mut proposers);
                crashed = true;
                lost = written.0..at + 1;
                waited = written.1;
                for name in disk.list() {
                    if name.kind == Kind::Votes
                        && let Some(bytes) = disk.read(&name)
                        && let Ok(record) = Record::read(&name, bytes)
                    {
                        for (_, vote) in files::read_votes(config, &record.content) {
                            recovered.push(vote);
                        }
                    }
                }
                slasher = start(config, &disk);
            }
        }
    }
    let mut slow_all = Slow::new(config);
    let mut slow_kept = Slow::new(config);
    for (at, step) in steps.iter().enumerate() {
        slow_all.step(step.epoch, &step.votes, &step.headers);
        if lost.contains(&at) {
            slow_kept.step(step.epoch, &[], &[]);
        } else if at < lost.start {
            let mut votes = step.votes.clone();
            votes.retain(|vote| vote.data.target.epoch <= waited);
            slow_kept.step(step.epoch, &votes, &step.headers);
        } else if at == lost.end {
            let mut votes = std::mem::take(&mut recovered);
            votes.extend_from_slice(&step.votes);
            slow_kept.step(step.epoch, &votes, &step.headers);
        } else {
            slow_kept.step(step.epoch, &step.votes, &step.headers);
        }
    }
    (attesters, slow_kept.reported, slow_all.reported, crashed)
}

#[test]
fn a_crash_at_any_step_accuses_nobody_falsely() {
    let mut noise = Noise(3);
    let mut crashes = 0;
    for run in 0..40 {
        let config = config(&mut noise);
        let first = first_epoch(&mut noise, config);
        let steps = history(&mut noise, config, first, 10, 10, 5);
        let mut disk = Disk::default();
        let mut slasher = start(config, &disk);
        for step in &steps {
            for vote in &step.votes {
                slasher.take_vote(vote.clone());
            }
            for header in &step.headers {
                slasher.take_header(header.clone());
            }
            let _ = drive(&mut slasher, &mut disk, step.epoch, &mut noise, &mut false);
        }
        // Each action of that history, once.
        for fails_at in 0..disk.done {
            let (found, kept, all, crashed) = crash_once(config, &steps, fails_at, &mut noise);
            assert!(crashed, "run {run}");
            crashes += 1;
            assert!(found.is_subset(&all), "run {run}, action {fails_at}");
            assert!(
                kept.is_subset(&found),
                "run {run}, action {fails_at}: {kept:?} {found:?}"
            );
        }
    }
    assert!(crashes > 1000, "{crashes}");
}

#[test]
fn damaged_files_lead_to_misses_and_never_to_false_accusations() {
    let mut noise = Noise(4);
    for _ in 0..100 {
        let config = config(&mut noise);
        let steps = history(&mut noise, config, 0, 16, 10, 5);
        let mut disk = Disk::default();
        let mut slasher = start(config, &disk);
        let mut attesters = BTreeSet::new();
        let mut proposers = BTreeSet::new();
        let mut slow = Slow::new(config);
        for step in &steps {
            if noise.chance(30) {
                let _ = disk.perform_all(&slasher.flush(), &mut noise);
                // Some bytes change, or cells are made up with a right checksum.
                let paths: Vec<String> = disk.names.keys().cloned().collect();
                for path in paths {
                    if !noise.chance(20) {
                        continue;
                    }
                    let file = disk.names[&path];
                    let (folder, name) = path.split_once('/').unwrap();
                    let bytes = &mut disk.files[file].bytes;
                    if folder == "cells" && noise.chance(50) {
                        let name = Name::read(folder, name).unwrap();
                        let mut content = Vec::new();
                        config.write(&mut content);
                        for _ in 0..config.size((name.slot, name.number)) {
                            content.extend_from_slice(&noise.next().to_le_bytes());
                        }
                        *bytes = Record::slasher(name, content).to_bytes();
                    } else if !bytes.is_empty() {
                        let at = noise.below(bytes.len() as u64) as usize;
                        bytes[at] ^= 1 << noise.below(8);
                    }
                }
                slasher = start(config, &disk);
            }
            for vote in &step.votes {
                slasher.take_vote(vote.clone());
            }
            for header in &step.headers {
                slasher.take_header(header.clone());
            }
            let findings = drive(&mut slasher, &mut disk, step.epoch, &mut noise, &mut false)
                .unwrap_or_else(|_| panic!("no crash"));
            check_findings(&findings, &steps, &mut attesters, &mut proposers);
            slow.step(step.epoch, &step.votes, &step.headers);
            assert!(attesters.is_subset(&slow.reported));
            assert!(proposers.is_subset(&slow.reported_proposers));
        }
    }
}

#[test]
fn another_setup_is_refused() {
    let mut noise = Noise(5);
    let config = Config {
        history: 8,
        epochs: 2,
        validators: 4,
        slots: 4,
    };
    let mut disk = Disk::default();
    let mut slasher = start(config, &disk);
    for vote in votes_of(&mut noise, 3, 10, 5) {
        slasher.take_vote(vote);
    }
    let _ = drive(&mut slasher, &mut disk, 3, &mut noise, &mut false);
    let _ = disk.perform_all(&slasher.flush(), &mut noise);
    let other = Config {
        history: 16,
        ..config
    };
    let mut refused = Slasher::new(other, &disk.list(), 6);
    for name in refused.wants() {
        refused.give(&name, disk.read(&name));
    }
    assert_eq!(refused.refused(), Some(config));
    assert!(refused.wants().is_empty());
    assert!(refused.step(4).actions.is_empty());
    assert!(refused.flush().is_empty());
}

#[test]
fn setups_are_checked() {
    let good = Config::new(32);
    assert_eq!(good.check(), Ok(()));
    for bad in [
        Config { slots: 0, ..good },
        Config { epochs: 0, ..good },
        Config {
            validators: 0,
            ..good
        },
        Config { history: 8, ..good },
        Config {
            history: 4100,
            ..good
        },
        Config {
            history: 1 << 17,
            epochs: 1 << 17,
            ..good
        },
        Config {
            epochs: 4096,
            validators: 4096,
            ..good
        },
    ] {
        assert!(bad.check().is_err(), "{bad:?}");
    }
}

#[test]
fn files_come_back_as_they_were_written() {
    let mut noise = Noise(6);
    let config = Config::new(32);
    let votes = votes_of(&mut noise, 9, 50, 5);
    let numbered: Vec<(u32, IndexedAttestation)> = votes
        .iter()
        .enumerate()
        .map(|(at, vote)| (at as u32, vote.clone()))
        .collect();
    let content = files::votes_content(config, &numbered);
    assert!(files::read_votes(config, &content) == numbered);
    let other = Config {
        history: 16,
        epochs: 16,
        ..config
    };
    assert!(files::read_votes(other, &content).is_empty());
    // A vote that is cut off is left out, and those before it stay.
    let cut = files::read_votes(config, &content[..content.len() - 1]);
    assert!(cut[..] == numbered[..numbered.len() - 1]);
    let headers = headers_of(&mut noise, 12, 32);
    let content = files::headers_content(config, &headers);
    assert!(files::read_headers(config, &content) == headers);
}

/// The same vote or header as from Izar on, with signatures of the new kind.
fn renewed(vote: &IndexedAttestation) -> IndexedAttestation {
    let signatures = vote.attesting_indices.iter();
    IndexedAttestation {
        signature: [0; 96],
        pq_signatures: Seq::new(
            signatures
                .map(|index| Seq::new(vec![*index as u8; 2264]))
                .collect(),
        ),
        ..vote.clone()
    }
}

#[test]
fn files_hold_both_kinds_of_signatures() {
    let mut noise = Noise(7);
    let config = Config::new(32);
    let mut votes = Vec::new();
    for (at, vote) in votes_of(&mut noise, 9, 50, 5).iter().enumerate() {
        let vote = if at % 3 == 1 {
            renewed(vote)
        } else {
            vote.clone()
        };
        votes.push((at as u32, vote));
    }
    let content = files::votes_content(config, &votes);
    assert!(files::read_votes(config, &content) == votes);
    votes.push((99, renewed(&votes[0].1)));
    let content = files::votes_content(config, &votes);
    let cut = files::read_votes(config, &content[..content.len() - 1]);
    assert!(cut[..] == votes[..votes.len() - 1]);
    let mut headers = headers_of(&mut noise, 12, 32);
    for header in headers.iter_mut().step_by(2) {
        header.signature = [0; 96];
        header.pq_signature = Seq::new(vec![header.message.slot as u8; 2264]);
    }
    let content = files::headers_content(config, &headers);
    assert!(files::read_headers(config, &content) == headers);
    headers.reverse();
    let content = files::headers_content(config, &headers);
    assert!(files::read_headers(config, &content) == headers);
}

#[test]
fn from_izar_on_everyone_can_be_reported_again() {
    let mut noise = Noise(8);
    let config = Config::new(32);
    let mut disk = Disk::default();
    let mut slasher = start(config, &disk);
    let mut steps = Noise(9);
    let old = |block, target| data(target * 32, 0, block, 1, target);
    let mut findings = |votes: &[IndexedAttestation]| {
        for vote in votes {
            slasher.take_vote(vote.clone());
        }
        let mut found = Vec::new();
        let outcome = drive(&mut slasher, &mut disk, 9, &mut steps, &mut false);
        let Ok(all) = outcome else { panic!() };
        for finding in all {
            if let Finding::Attester(_, slashing) = finding {
                found.push(slashing);
            }
        }
        found
    };
    // Validator 5 votes twice with the old kind, and validator 6 once.
    let mut first = vote(vec![5, 6], old(1, 3), &mut noise);
    let second = vote(vec![5], old(2, 3), &mut noise);
    assert_eq!(findings(&[first.clone(), second]).len(), 1);
    // It isn't named twice for the same kind.
    assert!(findings(&[vote(vec![5], old(3, 3), &mut noise)]).is_empty());
    // A vote of the new kind doesn't go together with one of the old kind.
    first.data = old(4, 3);
    first.attesting_indices = Seq::new(vec![6]);
    assert!(findings(&[renewed(&first)]).is_empty());
    // Two of the new kind do, also for who was named before.
    let one = renewed(&vote(vec![5, 6], old(1, 4), &mut noise));
    let other = renewed(&vote(vec![5, 6], old(2, 4), &mut noise));
    let found = findings(&[one.clone(), other.clone()]);
    assert_eq!(found.len(), 1);
    let both = [&found[0].attestation_1, &found[0].attestation_2];
    assert!(both.contains(&&one) && both.contains(&&other));
}

#[test]
fn cells_hold_what_was_put_in() {
    for (span, round, data) in [(1, 0, 0), (65535, 65535, u32::MAX), (7, 3, 12345)] {
        let one = cells::cell(span, round, data);
        assert_eq!(cells::span_of(one), span);
        assert_eq!(cells::round_of(one), round);
        assert_eq!(cells::data_of(one), data);
    }
    let config = Config {
        history: 8,
        epochs: 2,
        validators: 4,
        slots: 4,
    };
    let mut seen = BTreeSet::new();
    for validator in 0..12 {
        for epoch in 100..108 {
            let place = config.place(validator, epoch);
            assert!(place.at < config.size(place.file));
            assert!(seen.insert((place.file, place.at)));
            assert_eq!(config.place(validator, epoch + 8), place);
        }
        let highest = config.highest_place(validator);
        assert!(highest.at + 1 < config.size(highest.file));
        assert!(seen.insert((highest.file, highest.at)));
    }
    let _ = Kind::Cells;
}
