// A thread that writes new blocks, payloads with their columns, and the pointers to the head. A
// file is synced before it counts, which takes a while when the disk is busy, and the chain's
// thread goes on meanwhile.
//
// The jobs are written in the order in which they are handed over. Only once a job is done does
// the chain's thread tell the database of its records, and say that a block or a payload is
// here. So what was announced outlasts a crash. Pointers are only written once the database
// knows all that they name, and one at a time, since each takes the next number.
//
// This learns from Prysm, which writes a payload's envelope before it says that the payload is
// there, and removes it if the execution client finds it invalid; from Lighthouse, which writes
// a block with its columns before it announces them; and from Teku, whose storage has a thread
// of its own.

use crate::queue::{Bell, Queue};
use database::Files;
use follow::Place;
use store::{Name, Record};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// What the chain does once a job is written.
pub enum After {
    /// Announces a block, and the columns that came with it.
    Block(Place, Vec<u64>),
    /// Says that a payload and its columns are here.
    Payload(Place),
    Pointers,
    /// Nothing: the job removed a payload that is invalid.
    Removal,
}

pub struct Job {
    pub records: Vec<Record>,
    /// Then these go.
    pub removals: Vec<Name>,
    pub after: After,
}

/// A job that was done, or why it failed.
pub struct Saved {
    pub records: Vec<Record>,
    pub removals: Vec<Name>,
    pub after: After,
    pub trouble: Option<String>,
}

/// The chain's side of the thread.
pub struct Saving {
    jobs: Queue<Job>,
    done: Queue<Saved>,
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
        self.jobs.put(job);
    }

    /// The jobs that are done, in their order.
    pub fn take(&mut self) -> Vec<Saved> {
        let done = self.done.take();
        for saved in &done {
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
