// The slasher takes votes and block headers that the node checked, and finds validators
// that signed two blocks for one slot, two votes for one target, or a vote that surrounds
// another. It reads and writes no files itself: it says which files it wants, takes their
// bytes, and gives the actions that write what it learned.
//
// It writes in this order, so that a crash anywhere does no harm:
//
//   1. The votes that it kept, in a file for each target epoch and writing, and the
//      headers of each epoch that changed. No later writing changes a file of votes.
//   2. The files of cells that changed.
//   3. The progress, which says up to which writing the cells on the disk have the votes.
//   4. The removal of what is too old, and of older progress.
//
// After a crash it reads the newest progress, and goes over the votes of later writings
// again. It only ever accuses a validator with two messages that it was given, and that
// the validator is in both of, so whatever was lost, what it finds is no false accusation.
// The node checks each finding by the rules of the state transition before it uses it.

use crate::cells::{Chunk, SPANS, cell, data_of, round_of, span_of};
use crate::config::Config;
use crate::files::{Progress, data_key, headers_content, read_headers, read_votes, votes_content};
use store::{Action, Kind, Name, Record, removals, writes};
use table::{Set, Table};
use transition::is_slashable_data;
use types::{
    AttesterSlashing, IndexedAttestation, ProposerSlashing, Root, SignedBeaconBlockHeader,
};

/// How many files of cells it keeps in memory, unless the votes of one step need more.
pub const MOST_CHUNKS: usize = 8192;

/// How many votes for epochs that haven't begun it keeps for later.
const MOST_EARLY: usize = 16384;

/// How many epochs ahead a vote may be, and still be kept for later.
const EARLY_EPOCHS: u64 = 2;

/// How many steps in a row the writing of a new epoch may wait for files to be read.
const MOST_DELAYS: u64 = 64;

/// How a vote conflicts with one that was kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    /// Another vote for the same target.
    Double,
    /// The new vote surrounds a kept one.
    Surrounding,
    /// A kept vote surrounds the new one.
    Surrounded,
}

/// What was found.
#[derive(Clone, PartialEq)]
pub enum Finding {
    Attester(Way, AttesterSlashing),
    Proposer(ProposerSlashing),
}

/// Numbers for metrics, since the start.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Counts {
    /// Votes that were compared with the kept ones.
    pub votes: u64,
    /// Votes that it kept, since they had validators without a vote for their target.
    pub kept: u64,
    /// Votes that were too old, too early or had a source after their target.
    pub dropped: u64,
    /// Headers of blocks that were compared.
    pub headers: u64,
    pub double_votes: u64,
    pub surrounding_votes: u64,
    pub surrounded_votes: u64,
    pub double_proposals: u64,
    /// Times that it wrote, and the files that it wrote then.
    pub writings: u64,
    pub files: u64,
}

/// What a step gives: what it found, and what to do on the disk, in this order.
pub struct Outcome {
    pub findings: Vec<Finding>,
    pub actions: Vec<Action>,
}

/// The votes of one target epoch that are in memory.
struct Target {
    epoch: u64,
    /// The number of each vote's data that was seen, by the hash of the data.
    numbers: Table<Root, u32>,
    next: u32,
    /// The votes that it kept, with the numbers of their data.
    kept: Vec<(u32, IndexedAttestation)>,
    /// How many of those are in files.
    written: usize,
    /// The writings whose files of this target it read.
    read: Vec<u64>,
}

impl Target {
    fn new(epoch: u64) -> Target {
        Target {
            epoch,
            numbers: Table::new(),
            next: 0,
            kept: Vec::new(),
            written: 0,
            read: Vec::new(),
        }
    }

    fn note(&mut self, number: u32, vote: &IndexedAttestation) {
        let key = data_key(&vote.data);
        if !self.numbers.contains(&key) {
            self.numbers.insert(key, number);
        }
        if number >= self.next {
            self.next = number.saturating_add(1);
        }
    }

    /// The number of a vote's data. A new one gets the next.
    fn number_of(&mut self, vote: &IndexedAttestation) -> u32 {
        let key = data_key(&vote.data);
        if let Some(number) = self.numbers.get(&key) {
            return *number;
        }
        let number = self.next;
        self.numbers.insert(key, number);
        self.next = number.saturating_add(1);
        number
    }

    /// A kept vote with a number that a validator is in.
    fn find(&self, number: u32, validator: u64) -> Option<&IndexedAttestation> {
        for (known, vote) in &self.kept {
            if *known == number && contains(vote, validator) {
                return Some(vote);
            }
        }
        None
    }
}

/// A conflict with a kept vote, which is looked at when that vote is in memory.
#[derive(Clone, Copy)]
struct Suspect {
    validator: u64,
    /// The kept vote's target and number.
    target: u64,
    data: u32,
    way: Way,
    /// Which of `held` the new vote is.
    held: usize,
}

struct Input {
    vote: IndexedAttestation,
    /// Whether it is from a file of votes, which it goes over again after a crash.
    again: bool,
}

pub struct Slasher {
    config: Config,
    most_chunks: usize,
    /// The epoch now. Votes for targets in the `history` epochs up to it are compared.
    epoch: u64,
    /// The epoch of the last writing.
    written_epoch: u64,
    /// The number of the last writing.
    part: u64,
    /// The progress files on the disk, and those that it didn't read yet.
    progress_files: Vec<u64>,
    progress_unread: Vec<u64>,
    progress: Option<Progress>,
    refused: Option<Config>,
    /// Whether it read the progress, and knows what to go over again.
    settled: bool,
    /// The files of votes on the disk: the writings of each target.
    vote_files: Table<u64, Vec<u64>>,
    /// Those of writings after the progress, which it goes over again.
    again: Vec<(u64, u64)>,
    proposal_files: Vec<u64>,
    proposals_unread: Vec<u64>,
    chunks: Table<(u64, u64), Chunk>,
    targets: Vec<Target>,
    /// The first header of each slot and proposer.
    proposals: Table<(u64, u64), SignedBeaconBlockHeader>,
    changed_epochs: Vec<u64>,
    waiting: Vec<Input>,
    headers: Vec<SignedBeaconBlockHeader>,
    suspects: Vec<Suspect>,
    held: Vec<IndexedAttestation>,
    /// Validators that it found something against, and with which kind of signature. No block
    /// can have what was found against someone before Izar with the old kind, so it isn't
    /// enough from Izar on.
    reported: Set<(u64, u64)>,
    reported_proposers: Set<(u64, u64)>,
    counts: Counts,
    /// Steps in a row in which votes waited for files.
    delays: u64,
}

/// Tells the signatures from Izar on from those before.
fn kind_of(vote: &IndexedAttestation) -> u64 {
    !vote.pq_signatures.is_empty() as u64
}

/// Whether a vote has a validator. Its indices go up.
fn contains(vote: &IndexedAttestation, validator: u64) -> bool {
    let indices: &[u64] = &vote.attesting_indices;
    let mut low = 0;
    let mut high = indices.len();
    // Each round halves what is left, so no list has more rounds.
    for _ in 0..usize::BITS {
        if low >= high {
            return false;
        }
        let middle = low.saturating_add(high.saturating_sub(low) / 2);
        let Some(index) = indices.get(middle) else {
            return false;
        };
        if *index == validator {
            return true;
        }
        if *index < validator {
            low = middle.saturating_add(1);
        } else {
            high = middle;
        }
    }
    false
}

/// Whether the indices of a vote go up, as in every vote that can be in a slashing.
fn goes_up(vote: &IndexedAttestation) -> bool {
    let mut last = None;
    for index in vote.attesting_indices.iter() {
        if let Some(last) = last
            && *index <= last
        {
            return false;
        }
        last = Some(*index);
    }
    last.is_some()
}

fn add_once(list: &mut Vec<u64>, number: u64) {
    if !list.contains(&number) {
        list.push(number);
    }
}

impl Slasher {
    /// A slasher for the files that are on the disk. It reads what it wants before it
    /// takes anything in. `most_chunks` is how many files of cells it may keep in memory.
    pub fn new(config: Config, names: &[Name], most_chunks: usize) -> Slasher {
        let mut slasher = Slasher {
            config,
            most_chunks,
            epoch: 0,
            written_epoch: 0,
            part: 0,
            progress_files: Vec::new(),
            progress_unread: Vec::new(),
            progress: None,
            refused: None,
            settled: false,
            vote_files: Table::new(),
            again: Vec::new(),
            proposal_files: Vec::new(),
            proposals_unread: Vec::new(),
            chunks: Table::new(),
            targets: Vec::new(),
            proposals: Table::new(),
            changed_epochs: Vec::new(),
            waiting: Vec::new(),
            headers: Vec::new(),
            suspects: Vec::new(),
            held: Vec::new(),
            reported: Set::new(),
            reported_proposers: Set::new(),
            counts: Counts::default(),
            delays: 0,
        };
        for name in names {
            match name.kind {
                Kind::Progress => add_once(&mut slasher.progress_files, name.number),
                Kind::Votes => slasher.note_file(name.slot, name.number),
                Kind::Proposals => add_once(&mut slasher.proposal_files, name.number),
                _ => {}
            }
            if matches!(name.kind, Kind::Progress | Kind::Votes) {
                slasher.part = slasher.part.max(name.number);
            }
        }
        slasher.progress_unread = slasher.progress_files.clone();
        if slasher.progress_unread.is_empty() {
            slasher.settle();
        }
        slasher
    }

    fn note_file(&mut self, target: u64, part: u64) {
        match self.vote_files.get_mut(&target) {
            Some(parts) => add_once(parts, part),
            None => self.vote_files.insert(target, vec![part]),
        }
    }

    /// Once the progress is read: what to go over again.
    fn settle(&mut self) {
        self.settled = true;
        let mut done = 0;
        if let Some(progress) = self.progress {
            done = progress.part;
            self.epoch = self.epoch.max(progress.epoch);
            self.written_epoch = progress.epoch;
        }
        for (target, parts) in self.vote_files.entries() {
            for part in parts {
                if *part > done {
                    self.again.push((*target, *part));
                }
            }
        }
        self.again.sort_by_key(|(_, part)| *part);
        self.proposals_unread = self.proposal_files.clone();
    }

    /// The setup that the files on the disk are of, if it isn't this slasher's.
    pub fn refused(&self) -> Option<Config> {
        self.refused
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// How many files of cells are in memory.
    pub fn chunks(&self) -> usize {
        self.chunks.len()
    }

    /// How many votes wait to be compared.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Takes a vote that the node checked, from gossip or from a block.
    pub fn take_vote(&mut self, vote: IndexedAttestation) {
        self.waiting.push(Input { vote, again: false });
    }

    /// Takes the header of a block whose proposer's signature the node checked.
    pub fn take_header(&mut self, header: SignedBeaconBlockHeader) {
        self.headers.push(header);
    }

    /// The first epoch whose targets are compared.
    fn start(&self) -> u64 {
        self.epoch
            .saturating_add(1)
            .saturating_sub(self.config.history)
    }

    fn target(&self, epoch: u64) -> Option<&Target> {
        for target in &self.targets {
            if target.epoch == epoch {
                return Some(target);
            }
        }
        None
    }

    /// Where the target of an epoch is among the targets. It is made if there was none.
    fn target_place(&mut self, epoch: u64) -> usize {
        let mut at = 0;
        for target in &self.targets {
            if target.epoch == epoch {
                return at;
            }
            at = at.saturating_add(1);
        }
        let at = self.targets.len();
        self.targets.push(Target::new(epoch));
        at
    }

    /// Whether all files of votes of a target are read.
    fn is_read(&self, epoch: u64) -> bool {
        let Some(parts) = self.vote_files.get(&epoch) else {
            return true;
        };
        let Some(target) = self.target(epoch) else {
            return parts.is_empty();
        };
        for part in parts {
            if !target.read.contains(part) {
                return false;
            }
        }
        true
    }

    /// Whether a vote is compared at all, or dropped.
    fn is_wanted(&self, vote: &IndexedAttestation) -> bool {
        let source = vote.data.source.epoch;
        let target = vote.data.target.epoch;
        source <= target
            && target >= self.start()
            && target <= self.epoch.saturating_add(EARLY_EPOCHS)
            && goes_up(vote)
    }

    fn cell(&self, validator: u64, epoch: u64) -> Option<u64> {
        let place = self.config.place(validator, epoch);
        Some(self.chunks.get(&place.file)?.get(place.at))
    }

    /// The highest source and target of a validator's kept votes.
    fn highest(&self, validator: u64) -> Option<(u64, u64)> {
        let place = self.config.highest_place(validator);
        let chunk = self.chunks.get(&place.file)?;
        Some((chunk.get(place.at), chunk.get(place.at.saturating_add(1))))
    }

    /// The source of the vote in a cell for a target, if the cell has one for it.
    fn source_in(&self, found: u64, epoch: u64) -> Option<u64> {
        let span = span_of(found);
        if span == 0 || round_of(found) != self.config.round(epoch) {
            return None;
        }
        epoch.saturating_add(1).checked_sub(span)
    }

    /// The epochs whose cells a vote's validator has to be compared with, after its own:
    /// those that a vote around it or within it could be for.
    fn ranges(&self, validator: u64, source: u64, target: u64) -> Option<[(u64, u64); 2]> {
        let (high_source, high_target) = self.highest(validator)?;
        let mut within = (0, 0);
        if high_source > source {
            let low = source.saturating_add(1).max(self.start());
            within = (low, target.min(high_target.saturating_add(1)));
        }
        let mut around = (0, 0);
        if high_target > target {
            let high = self.epoch.min(high_target).saturating_add(1);
            around = (target.saturating_add(1), high);
        }
        Some([within, around])
    }

    /// Adds a file of cells to those to read, unless it is in memory or added.
    fn need(&self, file: (u64, u64), list: &mut Vec<(u64, u64)>, seen: &mut Set<(u64, u64)>) {
        if !self.chunks.contains(&file) && !seen.contains(&file) {
            seen.insert(file, ());
            list.push(file);
        }
    }

    /// Adds the files of cells that a vote needs and that aren't in memory.
    fn missing(
        &self,
        vote: &IndexedAttestation,
        list: &mut Vec<(u64, u64)>,
        seen: &mut Set<(u64, u64)>,
    ) {
        let source = vote.data.source.epoch;
        let target = vote.data.target.epoch;
        let step = self.config.epochs.max(1);
        for validator in vote.attesting_indices.iter() {
            self.need(self.config.place(*validator, target).file, list, seen);
            self.need(self.config.highest_place(*validator).file, list, seen);
            let Some(ranges) = self.ranges(*validator, source, target) else {
                continue;
            };
            for (low, high) in ranges {
                // The first epoch of each file in between.
                let first = low.saturating_sub(low.checked_rem(step).unwrap_or(0));
                let files = high.saturating_sub(first).div_ceil(step);
                for file in 0..files {
                    let epoch = first.saturating_add(file.saturating_mul(step));
                    self.need(self.config.place(*validator, epoch).file, list, seen);
                }
            }
        }
    }

    /// Whether all that a vote needs is in memory.
    fn is_ready(&self, vote: &IndexedAttestation) -> bool {
        if !self.is_read(vote.data.target.epoch) {
            return false;
        }
        let mut list = Vec::new();
        let mut seen = Set::new();
        self.missing(vote, &mut list, &mut seen);
        list.is_empty()
    }

    /// The files that it wants to read now. Once all are given, `step` can go on.
    pub fn wants(&self) -> Vec<Name> {
        let mut names = Vec::new();
        if !self.settled {
            for number in &self.progress_unread {
                names.push(Name::numbered(Kind::Progress, *number));
            }
            return names;
        }
        if self.refused.is_some() {
            return names;
        }
        for epoch in &self.proposals_unread {
            names.push(Name::numbered(Kind::Proposals, *epoch));
        }
        for (target, part) in &self.again {
            names.push(Name::of_slasher(Kind::Votes, *target, *part));
        }
        let mut targets = Vec::new();
        for input in &self.waiting {
            if self.is_wanted(&input.vote) {
                add_once(&mut targets, input.vote.data.target.epoch);
            }
        }
        for suspect in &self.suspects {
            add_once(&mut targets, suspect.target);
        }
        for epoch in targets {
            let Some(parts) = self.vote_files.get(&epoch) else {
                continue;
            };
            let read = match self.target(epoch) {
                Some(target) => &target.read[..],
                None => &[],
            };
            for part in parts {
                if !read.contains(part) && !self.again.contains(&(epoch, *part)) {
                    names.push(Name::of_slasher(Kind::Votes, epoch, *part));
                }
            }
        }
        let mut files = Vec::new();
        let mut seen = Set::new();
        let budget = self.most_chunks / 2;
        for input in &self.waiting {
            if files.len() >= budget.max(1) {
                break;
            }
            if self.is_wanted(&input.vote) {
                self.missing(&input.vote, &mut files, &mut seen);
            }
        }
        for (row, column) in files {
            names.push(Name::of_slasher(Kind::Cells, row, column));
        }
        names
    }

    /// Takes the bytes of a file that it wanted, or `None` if there is none.
    pub fn give(&mut self, name: &Name, bytes: Option<Vec<u8>>) {
        let mut content = None;
        if let Some(bytes) = bytes
            && let Ok(record) = Record::read(name, bytes)
        {
            content = Some(record.content);
        }
        match name.kind {
            Kind::Progress => self.give_progress(name.number, content),
            Kind::Proposals => {
                self.proposals_unread.retain(|epoch| *epoch != name.number);
                if let Some(content) = content {
                    for header in read_headers(self.config, &content) {
                        let key = (header.message.slot, header.message.proposer_index);
                        if !self.proposals.contains(&key) {
                            self.proposals.insert(key, header);
                        }
                    }
                }
            }
            Kind::Votes => self.give_votes(name.slot, name.number, content),
            Kind::Cells => {
                let file = (name.slot, name.number);
                if !self.chunks.contains(&file) {
                    let size = self.config.size(file);
                    let chunk = match content {
                        Some(content) => Chunk::read(self.config, size, &content),
                        None => Chunk::empty(size),
                    };
                    self.chunks.insert(file, chunk);
                }
            }
            _ => {}
        }
    }

    fn give_progress(&mut self, number: u64, content: Option<Vec<u8>>) {
        if !self.progress_unread.contains(&number) {
            return;
        }
        self.progress_unread.retain(|one| *one != number);
        if let Some(progress) = content.and_then(|content| Progress::read(&content)) {
            if progress.config != self.config {
                self.refused = Some(progress.config);
            } else if self.progress.is_none_or(|best| progress.part > best.part) {
                self.progress = Some(progress);
            }
        }
        if self.progress_unread.is_empty() {
            self.settle();
        }
    }

    fn give_votes(&mut self, epoch: u64, part: u64, content: Option<Vec<u8>>) {
        let is_again = self.again.contains(&(epoch, part));
        self.again.retain(|one| *one != (epoch, part));
        let config = self.config;
        let place = self.target_place(epoch);
        let Some(target) = self.targets.get_mut(place) else {
            return;
        };
        if target.read.contains(&part) {
            return;
        }
        target.read.push(part);
        let Some(content) = content else {
            return;
        };
        let votes = read_votes(config, &content);
        let mut inputs = Vec::new();
        for (number, vote) in votes {
            if vote.data.target.epoch != epoch {
                continue;
            }
            target.note(number, &vote);
            if is_again {
                inputs.push(Input {
                    vote: vote.clone(),
                    again: true,
                });
            }
            target
                .kept
                .insert(target.written.min(target.kept.len()), (number, vote));
            target.written = target.written.saturating_add(1);
        }
        self.waiting.append(&mut inputs);
    }

    /// Compares what it took with what it kept, and writes what it learned once an epoch,
    /// or when memory is full. The epoch is the one now.
    pub fn step(&mut self, epoch: u64) -> Outcome {
        let mut findings = Vec::new();
        if !self.settled || self.refused.is_some() {
            return Outcome {
                findings,
                actions: Vec::new(),
            };
        }
        self.epoch = self.epoch.max(epoch);
        if self.proposals_unread.is_empty() {
            let headers = std::mem::take(&mut self.headers);
            for header in headers {
                self.check_header(header, &mut findings);
            }
        }
        // The largest first, so that the votes of one validator in them aren't kept again.
        self.waiting
            .sort_by_key(|input| usize::MAX - input.vote.attesting_indices.len());
        let waiting = std::mem::take(&mut self.waiting);
        let mut early = 0;
        let mut due: u64 = 0;
        for input in waiting {
            if !self.is_wanted(&input.vote) {
                self.counts.dropped = self.counts.dropped.saturating_add(1);
            } else if input.vote.data.target.epoch > self.epoch {
                if early < MOST_EARLY {
                    early = early.saturating_add(1);
                    self.waiting.push(input);
                } else {
                    self.counts.dropped = self.counts.dropped.saturating_add(1);
                }
            } else if self.is_ready(&input.vote) {
                self.check(input);
            } else {
                due = due.saturating_add(1);
                self.waiting.push(input);
            }
        }
        self.resolve(&mut findings);
        // A writing waits until no conflict waits for a kept vote: after a crash, the votes
        // that it writes aren't compared again. That of a new epoch also waits until the
        // votes that are due are compared, so that all that came before is in it. Neither
        // waits for many steps.
        let is_full = self.chunks.len() > self.most_chunks;
        let is_due = is_full || self.epoch > self.written_epoch;
        let can_write = self.suspects.is_empty() && (is_full || due == 0);
        let mut actions = Vec::new();
        if is_due && (can_write || self.delays >= MOST_DELAYS) {
            actions = self.flush();
            self.delays = 0;
        } else if is_due {
            self.delays = self.delays.saturating_add(1);
        } else {
            self.delays = 0;
        }
        Outcome { findings, actions }
    }

    fn check_header(&mut self, header: SignedBeaconBlockHeader, findings: &mut Vec<Finding>) {
        self.counts.headers = self.counts.headers.saturating_add(1);
        let slot = header.message.slot;
        let proposer = header.message.proposer_index;
        let epoch = slot.checked_div(self.config.slots).unwrap_or(0);
        if epoch < self.start() {
            return;
        }
        match self.proposals.get(&(slot, proposer)) {
            Some(first) => {
                let kind = !header.pq_signature.is_empty() as u64;
                let is_known = self.reported_proposers.contains(&(proposer, kind));
                if first.message != header.message && !is_known {
                    let slashing = ProposerSlashing {
                        signed_header_1: first.clone(),
                        signed_header_2: header,
                    };
                    findings.push(Finding::Proposer(slashing));
                    self.reported_proposers.insert((proposer, kind), ());
                    self.counts.double_proposals = self.counts.double_proposals.saturating_add(1);
                }
            }
            None => {
                self.proposals.insert((slot, proposer), header);
                add_once(&mut self.changed_epochs, epoch);
            }
        }
    }

    /// Compares a vote with the kept ones, and keeps it if it has a validator without a
    /// vote for its target.
    fn check(&mut self, input: Input) {
        self.counts.votes = self.counts.votes.saturating_add(1);
        let vote = &input.vote;
        let source = vote.data.source.epoch;
        let target = vote.data.target.epoch;
        let place = self.target_place(target);
        let Some(number) = self.targets.get_mut(place).map(|kept| kept.number_of(vote)) else {
            return;
        };
        let span = target.saturating_sub(source).saturating_add(1);
        let held = self.held.len();
        let kind = kind_of(vote);
        let mut found = Vec::new();
        let mut recorded = false;
        for validator in vote.attesting_indices.iter() {
            let validator = *validator;
            let Some(own) = self.cell(validator, target) else {
                continue;
            };
            if !self.reported.contains(&(validator, kind))
                && let Some((epoch, data, way)) =
                    self.compare(validator, source, target, number, own)
            {
                found.push(Suspect {
                    validator,
                    target: epoch,
                    data,
                    way,
                    held,
                });
            }
            let is_empty = self.source_in(own, target).is_none();
            let is_kept = is_empty && span < SPANS;
            if is_kept {
                let place = self.config.place(validator, target);
                if let Some(chunk) = self.chunks.get_mut(&place.file) {
                    chunk.set(place.at, cell(span, self.config.round(target), number));
                }
                recorded = true;
            }
            // Its cell may have this vote already: after a crash, the file of the highest
            // votes can be older than that of the cells.
            if is_kept || (!is_empty && data_of(own) == number) {
                self.raise(validator, source, target);
            }
        }
        if !found.is_empty() {
            self.held.push(vote.clone());
            self.suspects.append(&mut found);
        }
        if recorded
            && !input.again
            && let Some(kept) = self.targets.get_mut(place)
        {
            self.counts.kept = self.counts.kept.saturating_add(1);
            kept.kept.push((number, input.vote));
        }
    }

    /// The first conflict of a validator's new vote with its kept ones: the target and the
    /// number of the kept vote, and how they conflict.
    fn compare(
        &self,
        validator: u64,
        source: u64,
        target: u64,
        number: u32,
        own: u64,
    ) -> Option<(u64, u32, Way)> {
        if self.source_in(own, target).is_some() && data_of(own) != number {
            return Some((target, data_of(own), Way::Double));
        }
        let [within, around] = self.ranges(validator, source, target)?;
        for epoch in within.0..within.1 {
            let found = self.cell(validator, epoch)?;
            if let Some(theirs) = self.source_in(found, epoch)
                && theirs > source
            {
                return Some((epoch, data_of(found), Way::Surrounding));
            }
        }
        for epoch in around.0..around.1 {
            let found = self.cell(validator, epoch)?;
            if let Some(theirs) = self.source_in(found, epoch)
                && theirs < source
            {
                return Some((epoch, data_of(found), Way::Surrounded));
            }
        }
        None
    }

    /// Notes a validator's kept vote among its highest.
    fn raise(&mut self, validator: u64, source: u64, target: u64) {
        let place = self.config.highest_place(validator);
        if let Some(chunk) = self.chunks.get_mut(&place.file) {
            let high_source = chunk.get(place.at);
            let high_target = chunk.get(place.at.saturating_add(1));
            chunk.set(place.at, high_source.max(source));
            chunk.set(place.at.saturating_add(1), high_target.max(target));
        }
    }

    /// Makes slashings of the conflicts whose kept votes are in memory.
    fn resolve(&mut self, findings: &mut Vec<Finding>) {
        let suspects = std::mem::take(&mut self.suspects);
        for suspect in suspects {
            let kind = self.held.get(suspect.held).map_or(0, kind_of);
            if self.reported.contains(&(suspect.validator, kind)) {
                continue;
            }
            if !self.is_read(suspect.target) {
                self.suspects.push(suspect);
                continue;
            }
            let Some(slashing) = self.slashing(&suspect) else {
                continue;
            };
            for index in slashing.attestation_1.attesting_indices.iter() {
                if contains(&slashing.attestation_2, *index) {
                    self.reported.insert((*index, kind), ());
                }
            }
            let count = match suspect.way {
                Way::Double => &mut self.counts.double_votes,
                Way::Surrounding => &mut self.counts.surrounding_votes,
                Way::Surrounded => &mut self.counts.surrounded_votes,
            };
            *count = count.saturating_add(1);
            findings.push(Finding::Attester(suspect.way, slashing));
        }
        if self.suspects.is_empty() {
            self.held.clear();
        }
    }

    /// The slashing of a conflict, if the kept vote is there and the two votes are slashable.
    /// No block can have two votes with signatures of different kinds together.
    fn slashing(&self, suspect: &Suspect) -> Option<AttesterSlashing> {
        let new = self.held.get(suspect.held)?;
        let kept = self
            .target(suspect.target)?
            .find(suspect.data, suspect.validator)?;
        let (first, second) = match suspect.way {
            Way::Surrounding => (new, kept),
            Way::Double | Way::Surrounded => (kept, new),
        };
        let validator = suspect.validator;
        let is_slashable = is_slashable_data(&first.data, &second.data)
            && kind_of(first) == kind_of(second)
            && contains(first, validator)
            && contains(second, validator);
        if !is_slashable {
            return None;
        }
        Some(AttesterSlashing {
            attestation_1: first.clone(),
            attestation_2: second.clone(),
        })
    }

    /// Writes all that changed, and removes what is too old. After a crash in the middle,
    /// what it wrote before is still there.
    pub fn flush(&mut self) -> Vec<Action> {
        if !self.settled || self.refused.is_some() {
            return Vec::new();
        }
        let part = self.part.saturating_add(1);
        let config = self.config;
        let start = self.start();
        let mut kept = Vec::new();
        let mut written_targets = Vec::new();
        for target in &self.targets {
            // Votes of targets that are too old by now need no file.
            if let Some(fresh) = target.kept.get(target.written..)
                && !fresh.is_empty()
                && target.epoch >= start
            {
                let name = Name::of_slasher(Kind::Votes, target.epoch, part);
                kept.push(Record::slasher(name, votes_content(config, fresh)));
                written_targets.push(target.epoch);
            }
        }
        for epoch in &self.changed_epochs {
            let mut headers = Vec::new();
            for ((slot, _), header) in self.proposals.entries() {
                if slot.checked_div(config.slots) == Some(*epoch) {
                    headers.push(header.clone());
                }
            }
            if *epoch >= start && !headers.is_empty() {
                let name = Name::numbered(Kind::Proposals, *epoch);
                kept.push(Record::slasher(name, headers_content(config, &headers)));
            }
        }
        let mut cells = Vec::new();
        let mut dirty = Vec::new();
        for (file, chunk) in self.chunks.entries() {
            if chunk.dirty {
                let name = Name::of_slasher(Kind::Cells, file.0, file.1);
                cells.push(Record::slasher(name, chunk.content(config)));
                dirty.push(*file);
            }
        }
        let mut gone = Vec::new();
        for (target, parts) in self.vote_files.entries() {
            if *target < start {
                for part in parts {
                    gone.push(Name::of_slasher(Kind::Votes, *target, *part));
                }
            }
        }
        for epoch in &self.proposal_files {
            if *epoch < start {
                gone.push(Name::numbered(Kind::Proposals, *epoch));
            }
        }
        let is_new_epoch = self.epoch > self.written_epoch;
        if kept.is_empty() && cells.is_empty() && gone.is_empty() && !is_new_epoch {
            return Vec::new();
        }
        let progress = Progress {
            config,
            part,
            epoch: self.epoch,
        };
        let name = Name::numbered(Kind::Progress, part);
        let progress_record = Record::slasher(name, progress.content());
        // The newest progress before stays, in case this one is damaged.
        self.progress_files.sort_unstable();
        let older = self.progress_files.len().saturating_sub(1);
        let old_progress = self.progress_files.get(..older).unwrap_or(&[]).to_vec();
        for number in &old_progress {
            gone.push(Name::numbered(Kind::Progress, *number));
        }
        self.counts.writings = self.counts.writings.saturating_add(1);
        let files = kept.len().saturating_add(cells.len()).saturating_add(1);
        self.counts.files = self.counts.files.saturating_add(files as u64);
        let mut actions = writes(&kept);
        actions.append(&mut writes(&cells));
        actions.append(&mut writes(&[progress_record]));
        actions.append(&mut removals(&gone));
        // What the disk will have.
        for target in &mut self.targets {
            if written_targets.contains(&target.epoch) {
                target.read.push(part);
            }
            target.written = target.kept.len();
        }
        for epoch in written_targets {
            self.note_file(epoch, part);
        }
        for epoch in &self.changed_epochs {
            if *epoch >= start {
                add_once(&mut self.proposal_files, *epoch);
            }
        }
        self.changed_epochs.clear();
        for file in dirty {
            if let Some(chunk) = self.chunks.get_mut(&file) {
                chunk.dirty = false;
            }
        }
        self.progress_files
            .retain(|number| !old_progress.contains(number));
        self.progress_files.push(part);
        self.vote_files.retain(|target, _| *target >= start);
        self.proposal_files.retain(|epoch| *epoch >= start);
        self.part = part;
        self.progress = Some(progress);
        self.written_epoch = self.epoch;
        // What memory no longer needs: old headers, old targets and the cells.
        let slots = config.slots;
        self.proposals
            .retain(|(slot, _), _| slot.checked_div(slots).unwrap_or(0) >= start);
        let previous = self.epoch.saturating_sub(1);
        self.targets.retain(|target| target.epoch >= previous);
        if self.chunks.len() > self.most_chunks {
            self.chunks.clear();
        }
        actions
    }
}
