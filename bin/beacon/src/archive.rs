// The archive of old states, with --archive: the Beacon API can then ask for the state of
// any slot since the node's first state, also once it is long final.
//
// The node saves its last final state every 8 or 32 epochs anyway, to start from it again. The
// archive keeps the oldest of these in each window of 2 to the 15 slots, as a whole state,
// and all final blocks. Every 2 to the 8 slots, it also keeps how the last final state
// differs from the newest whole state before it, which `state_diff` says in a few MB where
// Hoodi's state has 248. `--hierarchy-exponents` gives other powers. A state in between is
// made from the diff before it, or else from the whole state, and the blocks after that,
// without checking their signatures again: the node checked them when it added the blocks.
// Only blocks that lead to a final block after the slot count, so those of forks that lost
// are left out, and each block's state root checks what came of it. `docs/TESTS.md` has the
// sizes and the times that led to this.
//
// All of that happens on a thread of its own, which writes its files itself, so the chain's
// thread never waits for it. The chain's thread offers it the states, and tells the
// database of the files that it wrote. A question waits until its state is made.
//
// This learns from Lighthouse, which has the option of the same name, and keeps diffs of
// several layers (`--hierarchy-exponents`). Here there are two layers.

use crate::files::{parse_block, parse_state};
use crate::locks::Mutex;
use crate::node::{Node, log};
use crate::queue::{Bell, Queue};
use crate::state_diff;
use beacon_api::StatePlace;
use database::Files;
use store::{Index, Kind, Name, Place, Record};
use table::Table;
use transition::{Shared, Step};
use types::{BeaconState, Root, Spec, Ssz};

/// The windows of the two layers, as powers of two of slots: Lighthouse's
/// `--hierarchy-exponents`, with two of them.
pub const EXPONENTS: (u32, u32) = (8, 15);

/// How long the worker sleeps at most when it has nothing to do. A job, or the chain's end
/// going away, wakes it sooner.
const PAUSE_MS: u64 = 1000;

/// Every how many slots a diff is kept, and in which windows of slots the oldest state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layers {
    pub diffs: u64,
    pub states: u64,
}

impl Layers {
    /// The layers of two exponents. `None` unless the first is lower, and both are from
    /// 5, an epoch on mainnet, to 32.
    pub fn of(first: u32, second: u32) -> Option<Layers> {
        if first < 5 || first >= second || second > 32 {
            return None;
        }
        Some(Layers {
            diffs: 1u64.checked_shl(first)?,
            states: 1u64.checked_shl(second)?,
        })
    }
}

/// A state that the archive made.
pub struct Built {
    pub slot: u64,
    pub root: Root,
    pub s: Spec,
    pub state: BeaconState,
}

enum Job {
    /// Keep how the state after a block differs from the whole state `base`.
    Keep {
        place: Place,
        base: Name,
        s: Spec,
        state: BeaconState,
    },
    /// Make the state of a slot. It begins at the first of `starts` that can be read, and
    /// adds those of `blocks` that lead from it to the final block `end`, up to the slot.
    Build {
        slot: u64,
        starts: Vec<Name>,
        end: Root,
        blocks: Vec<Name>,
    },
}

enum Done {
    Kept(Name),
    Built(Box<Built>),
    /// Why a state couldn't be made or kept, and of which slot.
    Failed(u64, String),
}

/// The archive's part on the chain's thread.
pub struct Archive {
    layers: Layers,
    jobs: Queue<Job>,
    done: Queue<Done>,
    /// The window of diffs that the last one was kept in.
    last: u64,
    /// The last final block.
    finalized: Option<Place>,
    built: Option<Built>,
    /// The slot whose state is being made, and the last one that couldn't be.
    asked: Mutex<(Option<u64>, Option<u64>)>,
}

/// The archive's own thread.
pub struct Worker {
    spec: Spec,
    files: Files,
    jobs: Queue<Job>,
    done: Queue<Done>,
    /// The last whole state that was read, and its rules.
    whole: Option<(Name, Spec, BeaconState)>,
    /// For the trees of a state that was read or made from a diff.
    threads: usize,
}

impl Archive {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    /// The archive of a node, and its worker, which has to run on a thread of its own.
    pub fn new(node: &mut Node, layers: Layers) -> (Archive, Worker) {
        node.database.keep_archive(layers.states);
        let files = node.database.files();
        let (archive, mut worker) =
            Archive::with(node.settings.spec, files, node.anchor.slot, layers);
        worker.threads = node.settings.threads;
        (archive, worker)
    }

    /// The same for a database whose first state is of a slot.
    pub fn with(spec: &Spec, files: Files, first: u64, layers: Layers) -> (Archive, Worker) {
        let (jobs, done) = (Queue::new(), Queue::new());
        let worker = Worker {
            spec: spec.clone(),
            files,
            jobs: jobs.other_end(),
            done: done.other_end(),
            whole: None,
            threads: 1,
        };
        let archive = Archive {
            layers,
            jobs,
            done,
            last: first.checked_div(layers.diffs).unwrap_or(0),
            finalized: None,
            built: None,
            asked: Mutex::new((None, None)),
        };
        (archive, worker)
    }

    /// Takes what the worker did, and offers it the last final state.
    pub fn run(&mut self, node: &mut Node) {
        let kept = self.take_done();
        if !kept.is_empty() {
            node.database.learn(&kept);
        }
        let store = &node.store;
        let Some(entry) = store
            .find(&store.finalized.root)
            .and_then(|place| store.entries.get(place))
        else {
            return;
        };
        let place = Place {
            slot: entry.slot,
            root: entry.root,
        };
        let s = node.spec_at(entry.slot);
        // That of the last final block doesn't leave the memory.
        if let Some(state) = entry.state() {
            self.offer(node.database.index(), place, s, state);
        }
    }

    /// Takes what the worker did. It gives the names of the diffs that it wrote, which the
    /// index has to learn.
    pub fn take_done(&mut self) -> Vec<Name> {
        let mut kept = Vec::new();
        for done in self.done.take() {
            match done {
                Done::Kept(name) => kept.push(name),
                Done::Built(built) => {
                    *self.asked.lock() = (None, None);
                    self.built = Some(*built);
                }
                Done::Failed(slot, reason) => {
                    log(&format!(
                        "The archive has no state of slot {slot}: {reason}"
                    ));
                    *self.asked.lock() = (None, Some(slot));
                }
            }
        }
        kept
    }

    /// Learns of the state after a final block, and keeps how it differs once its window
    /// of diffs is new.
    pub fn offer(&mut self, index: &Index, place: Place, s: Spec, state: &BeaconState) {
        self.finalized = Some(place);
        let window = place.slot.checked_div(self.layers.diffs).unwrap_or(0);
        if window <= self.last {
            return;
        }
        self.last = window;
        let Some(base) = index.whole_state_before(place.slot) else {
            return;
        };
        if base.slot == place.slot {
            return;
        }
        self.jobs.put(Job::Keep {
            place,
            base,
            s,
            state: state.clone(),
        });
    }

    /// The state of a slot, if it was made.
    pub fn built(&self, slot: u64) -> Option<&Built> {
        self.built.as_ref().filter(|built| built.slot == slot)
    }

    /// The same, by the root of the state.
    pub fn built_with(&self, root: &Root) -> Option<&Built> {
        self.built.as_ref().filter(|built| built.root == *root)
    }

    /// Where the state of a slot is, once it is made.
    pub fn place(&self, slot: u64) -> Option<StatePlace> {
        let built = self.built(slot)?;
        Some(StatePlace {
            root: built.root,
            slot,
            is_finalized: true,
            is_optimistic: false,
        })
    }

    /// Whether the state of a final slot is being made. If the archive can make it and
    /// makes nothing else, it begins to.
    pub fn is_making(&self, index: &Index, slot: u64) -> bool {
        let mut asked = self.asked.lock();
        match *asked {
            (Some(making), _) => return making == slot || self.has_start(index, slot),
            (None, Some(failed)) if failed == slot => return false,
            _ => {}
        }
        if self.built(slot).is_some() {
            return false;
        }
        let Some(start) = index.archived_before(slot) else {
            return false;
        };
        // The blocks of the final chain are those that lead to a final block after it.
        let (end, last) = match (index.archived_after(slot), self.finalized) {
            (Some(after), _) => (after.root, after.slot),
            (None, Some(finalized)) if finalized.slot >= start.slot => {
                (finalized.root, finalized.slot)
            }
            _ => return false,
        };
        let mut starts = vec![start];
        // A diff that can't be read leaves the whole state before it.
        if start.kind == Kind::Diff
            && let Some(whole) = index.whole_state_before(slot)
        {
            starts.push(whole);
        }
        let mut first = start.slot;
        for other in &starts {
            first = first.min(other.slot);
        }
        let blocks = index
            .blocks_between(first.saturating_add(1), last)
            .iter()
            .map(|place| Name::of_block(Kind::Block, place.slot, place.root))
            .collect();
        self.jobs.put(Job::Build {
            slot,
            starts,
            end,
            blocks,
        });
        *asked = (Some(slot), None);
        true
    }

    /// Whether the archive has something to make the state of a slot from.
    fn has_start(&self, index: &Index, slot: u64) -> bool {
        index.archived_before(slot).is_some()
    }
}

impl Worker {
    /// Does what the chain's thread asks for, until it is gone.
    pub fn run(mut self) {
        loop {
            let jobs = self.jobs.take();
            if jobs.is_empty() {
                if self.jobs.is_alone() {
                    return;
                }
                self.jobs.wait(PAUSE_MS);
                continue;
            }
            for job in jobs {
                let done = self.work(job);
                self.done.put(done);
            }
        }
    }

    fn work(&mut self, job: Job) -> Done {
        match job {
            Job::Keep {
                place,
                base,
                s,
                state,
            } => match self.keep(place, &base, &s, &state) {
                Ok(name) => Done::Kept(name),
                Err(reason) => Done::Failed(place.slot, reason),
            },
            Job::Build {
                slot,
                starts,
                end,
                blocks,
            } => {
                let mut reason = "nothing to begin from".to_string();
                for start in &starts {
                    match self.build(slot, start, &end, &blocks) {
                        Ok(built) => return Done::Built(Box::new(built)),
                        Err(why) => reason = why,
                    }
                }
                Done::Failed(slot, reason)
            }
        }
    }

    fn keep(
        &mut self,
        place: Place,
        base: &Name,
        s: &Spec,
        state: &BeaconState,
    ) -> Result<Name, String> {
        let (base_s, base_state) = self.whole(base)?;
        let diff = state_diff::diff(&base_s, &base_state, s, state)
            .ok_or("the diff would be too large")?;
        let mut content = Vec::with_capacity(diff.len().saturating_add(40));
        content.extend_from_slice(&base.slot.to_le_bytes());
        content.extend_from_slice(&base.root);
        content.extend_from_slice(&diff);
        let record = Record::diff(place.slot, place.root, content);
        self.files.write(std::slice::from_ref(&record))?;
        Ok(record.name)
    }

    /// A whole state that the node saved, and its rules.
    fn whole(&mut self, name: &Name) -> Result<(Spec, BeaconState), String> {
        if let Some((kept, s, state)) = &self.whole
            && kept == name
        {
            return Ok((s.clone(), state.clone()));
        }
        let record = self
            .files
            .read(name)?
            .ok_or("a whole state of the archive can't be read")?;
        let content = &record.content;
        let (s, mut state) = parse_state(&self.spec, content, "a state of the archive", 1)?;
        // So that the blocks after it hash only what they change, in each copy.
        cores::refresh_state(&s, &mut state, self.threads);
        self.whole = Some((*name, s.clone(), state.clone()));
        Ok((s, state))
    }

    /// The state after the block of a diff.
    fn of_diff(&mut self, name: &Name) -> Result<(Spec, BeaconState), String> {
        let record = self
            .files
            .read(name)?
            .ok_or("a diff of the archive can't be read")?;
        let content = &record.content;
        let (slot, rest) = content
            .split_first_chunk::<8>()
            .ok_or("a diff is too short")?;
        let (root, diff) = rest
            .split_first_chunk::<32>()
            .ok_or("a diff is too short")?;
        let base = Name::of_block(Kind::State, u64::from_le_bytes(*slot), *root);
        let (base_s, base_state) = self.whole(&base)?;
        let (s, mut state) = state_diff::apply(&self.spec, &base_s, &base_state, diff)
            .ok_or("a diff of the archive is broken")?;
        // Its block says what the state's root has to be.
        let block = self
            .files
            .read(&Name::of_block(Kind::Block, name.slot, name.root))?
            .ok_or("the block of a diff can't be read")?;
        let (_, signed) = parse_block(&self.spec, &block.content, "a block of the archive")?;
        cores::refresh_state(&s, &mut state, self.threads);
        if state.slot != name.slot || state.root(&s) != signed.message.state_root {
            return Err("a diff of the archive leads to another state".to_string());
        }
        Ok((s, state))
    }

    /// Those of the blocks that lead from the block of `start` to `end`, up to a slot, the
    /// newest first. Blocks of other forks are left out.
    fn chain(
        &self,
        slot: u64,
        start: &Name,
        end: &Root,
        blocks: &[Name],
    ) -> Result<Vec<Name>, String> {
        let mut parents: Table<Root, (usize, Root)> = Table::new();
        for (place, name) in blocks.iter().enumerate() {
            if name.slot > start.slot {
                let record = self
                    .files
                    .read(name)?
                    .ok_or("a block of the archive can't be read")?;
                parents.insert(name.root, (place, record.parent));
            }
        }
        let mut chain = Vec::new();
        let mut root = *end;
        for _ in 0..=blocks.len() {
            if root == start.root {
                return Ok(chain);
            }
            let Some((place, parent)) = parents.get(&root) else {
                break;
            };
            if let Some(name) = blocks.get(*place)
                && name.slot <= slot
            {
                chain.push(*name);
            }
            root = *parent;
        }
        Err("the blocks don't lead from where it begins to the final chain".to_string())
    }

    fn build(
        &mut self,
        slot: u64,
        start: &Name,
        end: &Root,
        blocks: &[Name],
    ) -> Result<Built, String> {
        let chain = self.chain(slot, start, end, blocks)?;
        let (mut s, mut state) = match start.kind {
            Kind::Diff => self.of_diff(start)?,
            _ => self.whole(start)?,
        };
        let mut shared = Shared::new();
        for name in chain.iter().rev() {
            // A node that stops doesn't wait for an old state.
            if self.jobs.is_alone() {
                return Err("the node stops".to_string());
            }
            let record = self
                .files
                .read(name)?
                .ok_or("a block of the archive can't be read")?;
            let (_, signed) = parse_block(&self.spec, &record.content, "a block of the archive")?;
            // Its signatures were checked when it was added.
            s.checks_signatures = false;
            let mut step = Step::new(&s, &mut state, &mut shared);
            step.apply(&signed)
                .map_err(|invalid| format!("a block of slot {}: {}", name.slot, invalid.0))?;
            s = step.s.clone();
        }
        if state.slot < slot {
            s.checks_signatures = false;
            let mut step = Step::new(&s, &mut state, &mut shared);
            step.process_slots(slot)
                .map_err(|invalid| format!("the slots up to {slot}: {}", invalid.0))?;
            s = step.s.clone();
        }
        s.checks_signatures = true;
        state.refresh(&s);
        let root = state.root(&s);
        Ok(Built {
            slot,
            root,
            s,
            state,
        })
    }
}
