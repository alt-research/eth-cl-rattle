// Makes states again that have left the memory, from an older one and the blocks after it, and
// moves states on by many epochs.
//
// While nothing is final, the fork choice only has the states of the newest blocks and a few
// older ones, as `resting.rs` there says. A block or a payload that needs another one waits
// until it is here. That can take long, so it is on a thread of its own, and goes in pieces:
// the shortest way first, so that what builds on a very old block doesn't hold up the others.
//
// This learns from Lodestar and Teku, which make states again in a queue beside the chain.

use crate::files::parse_block;
use crate::node::log;
use crate::queue::{Bell, Queue};
use fork_choice::{CheckpointState, Store, Wanted};
use json::to_hex;
use peers::without;
use store::{Kind, Name};
use transition::{Shared, Step, Totals};
use types::{BeaconState, Checkpoint, Fork, Root, Spec, Ssz};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// How many blocks are applied at most before the state is handed back.
const MOST_BLOCKS: usize = 64;

/// The same for epochs without blocks.
const MOST_EPOCHS: u64 = 8;

/// An epoch's start takes about as long as so many blocks.
const EPOCH_COST: u64 = 4;

/// So many states can be waited for at once. With more, the one that matters least and is the
/// farthest away gives way, as those that are near are here soon.
const MOST_WAITING: usize = 8;

/// What waits for a state. The later ones here go first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Need {
    /// Votes, whose signatures can only be checked with it, or questions.
    Vote,
    /// A block that a validator signed, or its payload.
    Block,
    /// The node itself: for its head, for who counts, or for a block of its validators.
    Own,
}

/// One piece of the way to a state.
pub struct Job {
    wanted: Wanted,
    fork: Fork,
    state: BeaconState,
    /// The blocks to apply, the oldest first.
    blocks: Vec<Name>,
    /// The block after which the state is then.
    root: Root,
    /// The epoch to whose start the state is moved on, if there are no blocks to apply.
    epoch: Option<u64>,
}

/// What came of a job.
pub struct Revived {
    root: Root,
    state: Option<BeaconState>,
    ahead: Option<CheckpointState>,
}

impl Revived {
    /// Gives the state to the fork choice.
    pub fn bring_back(self, store: &mut Store) {
        store.bring_back(&self.root, self.state, self.ahead);
    }
}

/// How far it is to a state that is wanted, in blocks. `None` if it can't be made.
pub fn distance(store: &Store, wanted: &Wanted) -> Option<u64> {
    let place = store.find(&wanted.root)?;
    let from = store.epoch_of(store.entries.get(place)?.slot);
    let start = wanted.epoch.checked_mul(store.s.slots_per_epoch)?;
    if wanted.epoch > from
        && let Some((_, state, _)) = store.nearest(place, start)
    {
        let epochs = wanted.epoch.saturating_sub(store.epoch_of(state.slot));
        return Some(epochs.saturating_mul(EPOCH_COST));
    }
    let (_, way) = store.way_to(place)?;
    let epochs = wanted.epoch.saturating_sub(from);
    Some((way.len() as u64).saturating_add(epochs.saturating_mul(EPOCH_COST)))
}

impl Job {
    /// The next piece of the way to a state. `None` if the state is here or can't be made.
    pub fn toward(store: &Store, wanted: &Wanted) -> Option<Job> {
        if store.is_awake(wanted) {
            return None;
        }
        let place = store.find(&wanted.root)?;
        let start = wanted.epoch.checked_mul(store.s.slots_per_epoch)?;
        if wanted.epoch > store.epoch_of(store.entries.get(place)?.slot)
            && let Some((fork, state, _)) = store.nearest(place, start)
        {
            let most = store.epoch_of(state.slot).saturating_add(MOST_EPOCHS);
            return Some(Job {
                wanted: *wanted,
                fork,
                state,
                blocks: Vec::new(),
                root: wanted.root,
                epoch: Some(wanted.epoch.min(most)),
            });
        }
        let (from, way) = store.way_to(place)?;
        let from = store.entries.get(from)?;
        let mut blocks = Vec::new();
        let mut root = from.root;
        for place in way {
            if blocks.len() >= MOST_BLOCKS {
                break;
            }
            let entry = store.entries.get(place)?;
            blocks.push(Name::of_block(Kind::Block, entry.slot, entry.root));
            root = entry.root;
        }
        Some(Job {
            wanted: *wanted,
            fork: from.fork,
            state: from.state()?.clone(),
            blocks,
            root,
            epoch: None,
        })
    }

    /// Makes the state. `read` gives the SSZ of a block, and `stops` says whether nobody waits
    /// any more.
    pub fn run(
        self,
        spec: &Spec,
        read: &impl Fn(&Name) -> Result<Option<Vec<u8>>, String>,
        stops: &impl Fn() -> bool,
    ) -> Result<Revived, String> {
        let mut state = self.state;
        let mut shared = Shared::new();
        // The signatures were checked when the blocks were added.
        let mut s = spec.at(self.fork);
        s.checks_signatures = false;
        for name in &self.blocks {
            if stops() {
                return Err("the node stops".to_string());
            }
            let ssz = read(name)?.ok_or_else(|| {
                let root = to_hex(&name.root);
                format!("block {root} of slot {} can't be read", name.slot)
            })?;
            let (_, signed) = parse_block(spec, &ssz, "a saved block")?;
            let mut step = Step::new(&s, &mut state, &mut shared);
            // This checks the state's root, too.
            step.apply(&signed)
                .map_err(|invalid| format!("a block of slot {}: {}", name.slot, invalid.0))?;
            s = step.s.clone();
        }
        let Some(epoch) = self.epoch else {
            return Ok(Revived {
                root: self.root,
                state: Some(state),
                ahead: None,
            });
        };
        let now = state.slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
        let mut next = now.saturating_add(1);
        while next <= epoch {
            if stops() {
                return Err("the node stops".to_string());
            }
            let slot = next.saturating_mul(spec.slots_per_epoch);
            let mut step = Step::new(&s, &mut state, &mut shared);
            if step.state.slot < slot {
                step.process_slots(slot)
                    .map_err(|invalid| format!("the slots up to {slot}: {}", invalid.0))?;
            }
            s = step.s.clone();
            next = next.saturating_add(1);
        }
        let fork = s.fork;
        s.checks_signatures = true;
        // The next slot needs its root.
        state.refresh(&s);
        Ok(Revived {
            root: self.root,
            state: None,
            ahead: Some(CheckpointState {
                checkpoint: Checkpoint {
                    epoch,
                    root: self.root,
                },
                fork,
                state,
                totals: Totals::unknown(),
            }),
        })
    }
}

/// The chain's side of the thread.
pub struct Reviving {
    jobs: Queue<Job>,
    done: Queue<(Wanted, Result<Revived, String>)>,
    waiting: Vec<(Wanted, Need)>,
    is_busy: bool,
}

impl Reviving {
    /// The states ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    /// Notes what the fork choice lacked since the last time, and for what.
    pub fn note(&mut self, store: &mut Store, need: Need) {
        for wanted in store.take_wanted() {
            let mut is_known = false;
            for (waiting, known) in &mut self.waiting {
                if *waiting == wanted {
                    is_known = true;
                    if *known < need {
                        *known = need;
                    }
                }
            }
            if is_known {
                continue;
            }
            if self.waiting.len() >= MOST_WAITING && !self.make_room(store, &wanted, need) {
                continue;
            }
            self.waiting.push((wanted, need));
        }
    }

    /// Lets one that waits go for this one, if there is one that matters less or is farther away.
    /// It is asked for again.
    fn make_room(&mut self, store: &Store, wanted: &Wanted, need: Need) -> bool {
        let far = |wanted: &Wanted| distance(store, wanted).unwrap_or(u64::MAX);
        let mut last: Option<(usize, Need, u64)> = None;
        for (place, (other, known)) in self.waiting.iter().enumerate() {
            let way = far(other);
            let is_later = match &last {
                Some((_, less, longest)) => *known < *less || known == less && way > *longest,
                None => true,
            };
            if is_later {
                last = Some((place, *known, way));
            }
        }
        let Some((place, known, way)) = last else {
            return false;
        };
        let gives_way = known < need || known == need && far(wanted) < way;
        if gives_way {
            self.waiting = without(std::mem::take(&mut self.waiting), &[place]);
        }
        gives_way
    }

    /// Takes the states that were made, and orders the next piece. Gives whether one is here
    /// now that something waits for.
    pub fn run(&mut self, store: &mut Store) -> bool {
        self.note(store, Need::Vote);
        let mut is_here = false;
        for (wanted, result) in self.done.take() {
            self.is_busy = false;
            match result {
                Ok(revived) => revived.bring_back(store),
                Err(reason) => {
                    log(&format!("A state can't be made again: {reason}"));
                    self.waiting.retain(|(waiting, _)| *waiting != wanted);
                }
            }
        }
        let before = self.waiting.len();
        let known: &Store = store;
        self.waiting.retain(|(wanted, _)| !known.is_awake(wanted));
        if self.waiting.len() < before {
            is_here = true;
        }
        if self.is_busy {
            return is_here;
        }
        let mut best: Option<(Need, u64, Wanted)> = None;
        for (wanted, need) in &self.waiting {
            let Some(distance) = distance(store, wanted) else {
                continue;
            };
            let is_better = match &best {
                Some((other, nearest, _)) => *need > *other || need == other && distance < *nearest,
                None => true,
            };
            if is_better {
                best = Some((*need, distance, *wanted));
            }
        }
        if let Some((_, _, wanted)) = best {
            match Job::toward(store, &wanted) {
                Some(job) => {
                    self.jobs.put(job);
                    self.is_busy = true;
                }
                None => self.waiting.retain(|(waiting, _)| *waiting != wanted),
            }
        }
        is_here
    }
}

pub struct Reviver {
    spec: Spec,
    files: database::Files,
    jobs: Queue<Job>,
    done: Queue<(Wanted, Result<Revived, String>)>,
}

impl Reviver {
    pub fn new(spec: &Spec, files: database::Files) -> (Reviver, Reviving) {
        let reviving = Reviving {
            jobs: Queue::new(),
            done: Queue::new(),
            waiting: Vec::new(),
            is_busy: false,
        };
        let reviver = Reviver {
            spec: spec.clone(),
            files,
            jobs: reviving.jobs.other_end(),
            done: reviving.done.other_end(),
        };
        (reviver, reviving)
    }

    /// Goes on until nobody listens any more.
    pub fn run(self) {
        while !self.jobs.is_alone() {
            self.work();
            self.jobs.wait(REST);
        }
    }

    /// Does all that is to do now.
    pub fn work(&self) {
        while let Some(job) = self.jobs.take_one() {
            let wanted = job.wanted;
            let read = |name: &Name| {
                let record = self.files.read(name)?;
                Ok(record.map(|record| record.content))
            };
            let result = job.run(&self.spec, &read, &|| self.jobs.is_alone());
            self.done.put((wanted, result));
        }
    }
}
