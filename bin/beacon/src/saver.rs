// A thread that writes new blocks, payloads with their columns, the final states to start from,
// and the pointers to the head. A file is synced before it counts, which takes a while when the
// disk is busy, and the chain's thread goes on meanwhile. A state is also turned into bytes
// here, since that of a large network has hundreds of megabytes.
//
// The chain's thread announces a block or a payload when it hands it over, and the database
// gives it to whoever asks before it is on the disk. The jobs are written in the order in which
// they are handed over, and pointers only once the database was told that all that they name
// is written, one at a time, since each takes the next number. So a crash can lose the newest
// blocks and payloads, which other nodes have, but what is found after it fits together.
//
// Blocks and payloads that wait at the same time are written together, since a disk syncs them
// in less time than one after the other. That happens while a node catches up, or if the disk
// is slow.
//
// This learns from Lodestar, which announces a payload before it writes it, and adds no more
// blocks while many wait to be written; from Prysm, which saves the blocks of a sync together, and
// removes a payload's envelope if the execution client finds it invalid; from Lighthouse, which
// has the newest blocks and columns in memory for those who ask; and from Teku, whose storage
// has a thread of its own.

use crate::node::Start;
use crate::queue::{Bell, Queue};
use database::Files;
use follow::Place;
use std::sync::Arc;
use store::{Name, Record};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// With so many jobs that aren't done, no more blocks are added. They are in memory until
/// then, and a node that is catching up would fill it if the disk is slow.
const MOST_WAITING: usize = 32;

/// What the chain does once a job is written.
pub enum After {
    /// Nothing: a block can be added before it is saved.
    Block,
    /// Lets the payload of this block be added, unless it already was, as while the node catches
    /// up.
    Payload(Place),
    Pointers,
    /// Lets the pointers name this state as the one to start from.
    Start(store::Place),
    /// Nothing: the job removed a payload that is invalid.
    Removal,
}

pub struct Job {
    pub records: Arc<Vec<Record>>,
    /// A state to write instead of records.
    pub start: Option<Box<Start>>,
    /// Then these go.
    pub removals: Vec<Name>,
    pub after: After,
}

/// A job that was done, or why it failed.
pub struct Saved {
    pub records: Arc<Vec<Record>>,
    pub removals: Vec<Name>,
    pub after: After,
    pub trouble: Option<String>,
}

/// The chain's side of the thread.
pub struct Saving {
    jobs: Queue<Job>,
    done: Queue<Saved>,
    /// How many jobs aren't done.
    waiting: usize,
    /// Whether pointers are being written.
    pub is_pointing: bool,
}

impl Saving {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    pub fn give(&mut self, job: Job) {
        if let After::Pointers = job.after {
            self.is_pointing = true;
        }
        self.waiting = self.waiting.saturating_add(1);
        self.jobs.put(job);
    }

    /// Whether the disk has so much left to do that new blocks have to wait.
    pub fn is_behind(&self) -> bool {
        self.waiting >= MOST_WAITING
    }

    /// The jobs that are done, in their order.
    pub fn take(&mut self) -> Vec<Saved> {
        let done = self.done.take();
        for saved in &done {
            self.waiting = self.waiting.saturating_sub(1);
            if let After::Pointers = saved.after {
                self.is_pointing = false;
            }
        }
        done
    }
}

pub struct Saver {
    files: Files,
    jobs: Queue<Job>,
    done: Queue<Saved>,
}

impl Saver {
    pub fn new(files: Files) -> (Saver, Saving) {
        let saving = Saving {
            jobs: Queue::new(),
            done: Queue::new(),
            waiting: 0,
            is_pointing: false,
        };
        let saver = Saver {
            files,
            jobs: saving.jobs.other_end(),
            done: saving.done.other_end(),
        };
        (saver, saving)
    }

    /// Writes the jobs until the chain's end is gone, and then those that are left.
    pub fn run(self) {
        loop {
            let jobs = self.jobs.take();
            if jobs.is_empty() {
                if self.jobs.is_alone() {
                    return;
                }
                self.jobs.wait(REST);
                continue;
            }
            let mut group = Vec::new();
            for mut job in jobs {
                if let Some(start) = job.start.take() {
                    self.write(std::mem::take(&mut group));
                    self.write_start(&start);
                    continue;
                }
                // Pointers come after all that they name, and what is removed is there before.
                let is_alone = match job.after {
                    After::Block | After::Payload(_) => !job.removals.is_empty(),
                    After::Pointers | After::Start(_) | After::Removal => true,
                };
                if is_alone {
                    self.write(std::mem::take(&mut group));
                    self.write(vec![job]);
                } else {
                    group.push(job);
                }
            }
            self.write(group);
        }
    }

    fn write_start(&self, start: &Start) {
        let mut records = Vec::new();
        let trouble = match start.record() {
            Ok(record) => {
                records.push(record);
                self.files.write_together(&[&records]).err()
            }
            Err(reason) => Some(reason),
        };
        self.done.put(Saved {
            records: Arc::new(records),
            removals: Vec::new(),
            after: After::Start(start.place),
            trouble,
        });
    }

    /// Writes some jobs together, and then removes what they want removed.
    fn write(&self, jobs: Vec<Job>) {
        if jobs.is_empty() {
            return;
        }
        let mut all: Vec<&[Record]> = Vec::new();
        for job in &jobs {
            all.push(&job.records);
        }
        let mut trouble = self.files.write_together(&all).err();
        for job in jobs {
            let Job {
                records,
                removals,
                after,
                ..
            } = job;
            if trouble.is_none() {
                trouble = self.files.remove(&removals).err();
            }
            self.done.put(Saved {
                records,
                removals,
                after,
                trouble: trouble.clone(),
            });
        }
    }
}
