// A thread that writes new blocks, payloads with their columns, and the pointers to the head. A
// file is synced before it counts, which takes a while when the disk is busy, and the chain's
// thread goes on meanwhile. The columns of a block become one record here, too, since that hashes
// each of them, megabytes in all, on several threads.
//
// The jobs are written in the order in which they are handed over. Only once a job is done does
// the chain's thread tell the database of its records, and say that a block or a payload is
// here. So what was announced outlasts a crash. Pointers are only written once the database
// knows all that they name, and one at a time, since each takes the next number. A payload's
// columns are written once all are here, which is often before the payload is, so that then
// only its envelope is left to write.
//
// This learns from Prysm, which writes a payload's envelope before it says that the payload is
// there, and removes it if the execution client finds it invalid; from Lighthouse, which writes
// a block with its columns before it announces them; from Teku, whose storage has a thread of
// its own; and from Prysm and Teku, which write each column once it passed its checks.

use crate::clock::pause;
use crate::queue::Queue;
use crate::threads::both;
use database::Files;
use follow::Place;
use hashes::sha256;
use store::{Name, Record};

/// How long the thread rests if there is nothing to do, in milliseconds.
const REST: u64 = 1;

/// With fewer columns than this for a thread, hashing them elsewhere saves too little. With
/// 128 columns of a dozen blobs, 8 threads took 2.6 ms on an idle machine of 32 cores, and 32
/// took 4.9 ms.
const FEWEST_COLUMNS: usize = 16;

/// What the chain does once a job is written.
pub enum After {
    /// Announces a block, and the columns that came with it.
    Block(Place, Vec<u64>),
    /// Says that a payload and its columns are here.
    Payload(Place),
    Pointers,
    /// Nothing: the job wrote the columns of a payload, before the payload.
    Columns,
    /// Nothing: the job removed a payload that is invalid.
    Removal,
}

/// The columns of a block, to be made into one record.
pub struct Columns {
    pub place: Place,
    pub columns: Vec<(u64, Vec<u8>)>,
}

pub struct Job {
    pub records: Vec<Record>,
    /// They are written with the records, if there are any.
    pub columns: Option<Columns>,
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
    /// How many threads may hash columns at once.
    threads: usize,
}

impl Saver {
    pub fn new(files: Files, threads: usize) -> (Saver, Saving) {
        let saving = Saving {
            jobs: Queue::new(),
            done: Queue::new(),
            is_pointing: false,
        };
        let saver = Saver {
            files,
            jobs: saving.jobs.other_end(),
            done: saving.done.other_end(),
            threads,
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
                pause(REST);
                continue;
            }
            for job in jobs {
                let Job {
                    mut records,
                    columns,
                    removals,
                    after,
                } = job;
                let mut trouble = None;
                if let Some(Columns { place, columns }) = columns
                    && !columns.is_empty()
                {
                    let sums = sums(&columns, self.threads);
                    let mut summed = Vec::with_capacity(columns.len());
                    for ((column, ssz), sum) in columns.into_iter().zip(sums) {
                        summed.push((column, sum, ssz));
                    }
                    match Record::summed_columns(place.slot, place.root, summed) {
                        Some(record) => records.push(record),
                        None => {
                            trouble = Some("a block has two columns with one number".to_string())
                        }
                    }
                }
                if trouble.is_none() {
                    trouble = match self.files.write(&records) {
                        Ok(()) => self.files.remove(&removals).err(),
                        Err(trouble) => Some(trouble),
                    };
                }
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

/// The SHA-256 of each column's SSZ, in their order, on up to `threads` threads.
pub fn sums(columns: &[(u64, Vec<u8>)], threads: usize) -> Vec<[u8; 32]> {
    let half = columns.len() / 2;
    if threads >= 2
        && half >= FEWEST_COLUMNS
        && let (Some(left), Some(right)) = (columns.get(..half), columns.get(half..))
    {
        let (mut all, more) = both(
            || sums(left, threads / 2),
            || sums(right, threads - threads / 2),
        );
        all.extend_from_slice(&more);
        return all;
    }
    let mut all = Vec::with_capacity(columns.len());
    for (_, ssz) in columns {
        all.push(sha256(ssz));
    }
    all
}
