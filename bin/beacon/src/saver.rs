// A thread that writes new blocks, payloads with their columns, and the pointers to the head. A
// file is synced before it counts, which takes a while when the disk is busy, and the chain's
// thread goes on meanwhile.
//
// The chain's thread announces a block or a payload when it hands it over, and the database
// gives it to whoever asks before it is on the disk. The jobs are written in the order in which
// they are handed over, and pointers only once the database was told that all that they name
// is written, one at a time, since each takes the next number. So a crash can lose the newest
// blocks and payloads, which other nodes have, but what is found after it fits together.
//
// This learns from Lodestar, which announces a payload before it writes it, and adds no more
// blocks while many wait to be written; from Prysm, which
// removes a payload's envelope if the execution client finds it invalid; from Lighthouse, which
// has the newest blocks and columns in memory for those who ask; and from Teku, whose storage
// has a thread of its own.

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
    /// Lets the payload of this block be added.
    Payload(Place),
    Pointers,
    /// Nothing: the job removed a payload that is invalid.
    Removal,
}

pub struct Job {
    pub records: Arc<Vec<Record>>,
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
            for job in jobs {
                let Job {
                    records,
                    removals,
                    after,
                } = job;
                let trouble = match self.files.write(&records) {
                    Ok(()) => self.files.remove(&removals).err(),
                    Err(trouble) => Some(trouble),
                };
                self.done.put(Saved {
                    records,
                    removals,
                    after,
                    trouble,
                });
            }
        }
    }
}
