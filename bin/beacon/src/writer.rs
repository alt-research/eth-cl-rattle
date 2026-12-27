// A thread that writes what older blocks bring: the blocks, their payloads, blobs and columns,
// and the notes of how far back they go. A file is synced before it counts, which can take a
// second or more when the disk is busy, and the chain's thread mustn't wait for that, or the
// head would come late.
//
// The chain's thread gives the writer one job at a time and goes on. Each job is written in
// order: first its records, then, once they outlast a crash, what names them, such as the
// history. The columns of whole packs go straight into these, so that they are written once and
// synced together. Only when the job is done does the chain's thread tell the database of the
// records, so that nothing is said to be there before it is. With one job at a time, the
// number that a history takes is still the next one when it is written. Until then, what
// was fetched waits in its plan, so a slow disk slows the fetching, not the head.
//
// This learns from Lighthouse, which writes a batch of older blocks on a worker of its
// beacon processor and notes the oldest after the blocks, and from Teku, whose storage
// takes final blocks on a thread of its own.

use crate::join::keep_beginning;
use crate::node::Node;
use crate::queue::Queue;
use database::Files;
use store::{Loose, Name, Record};

/// How long the writer sleeps at most when it has nothing to do. A job, or the chain's end
/// going away, wakes it sooner.
const PAUSE_MS: u64 = 1000;

/// What the writer writes, in this order.
pub struct Job {
    /// The columns for each of these packs, which have no files yet.
    pub packs: Vec<(Name, Vec<Loose>)>,
    pub records: Vec<Record>,
    /// Once the records are on the disk: such as the history, which names them.
    pub then: Vec<Record>,
    /// Then, for columns, the first slot from which the node has all that it keeps, and
    /// which those are.
    pub beginning: Option<(u64, Vec<u64>)>,
}

/// What came of a job.
pub enum Outcome {
    /// All of it is on the disk.
    Written,
    /// The records are, but what names them isn't, for this reason.
    Unnoted(String),
    /// None counts, for this reason.
    Failed(String),
}

/// The records that are on the disk, and what came of the job.
struct Written {
    /// The packs that got columns, with the names of all that is in them now.
    packs: Vec<(Name, Vec<Name>)>,
    records: Vec<Record>,
    outcome: Outcome,
}

/// The end of the chain's thread.
pub struct Writes {
    jobs: Queue<Job>,
    done: Queue<Written>,
    is_busy: bool,
}

/// The end of the writer's thread.
pub struct Writer {
    files: Files,
    folder: String,
    jobs: Queue<Job>,
    done: Queue<Written>,
}

impl Writes {
    /// Both ends. The writer has to run on a thread of its own.
    pub fn new(node: &Node) -> (Writes, Writer) {
        let (jobs, done) = (Queue::new(), Queue::new());
        let writer = Writer {
            files: node.database.files(),
            folder: node.settings.folder.to_string(),
            jobs: jobs.other_end(),
            done: done.other_end(),
        };
        let writes = Writes {
            jobs,
            done,
            is_busy: false,
        };
        (writes, writer)
    }

    /// Whether a job isn't done yet. Then no other may be given.
    pub fn is_busy(&self) -> bool {
        self.is_busy
    }

    pub fn give(&mut self, job: Job) {
        self.jobs.put(job);
        self.is_busy = true;
    }

    /// Once the job is done, tells the database of what it wrote, and gives what came of
    /// it. `None` while it isn't done.
    pub fn take(&mut self, node: &mut Node) -> Option<Outcome> {
        let mut outcome = None;
        for written in self.done.take() {
            for (pack, names) in &written.packs {
                node.database.learn_columns(pack, names);
            }
            node.database.learn_records(&written.records);
            outcome = Some(written.outcome);
            self.is_busy = false;
        }
        outcome
    }
}

impl Writer {
    /// Writes jobs until the chain's end is gone.
    pub fn run(self) {
        loop {
            if self.work() {
                continue;
            }
            if self.jobs.is_alone() {
                return;
            }
            self.jobs.wait(PAUSE_MS);
        }
    }

    /// Writes the jobs that are there. Gives whether there were any.
    pub fn work(&self) -> bool {
        let jobs = self.jobs.take();
        let any = !jobs.is_empty();
        for job in jobs {
            let written = self.write(job);
            self.done.put(written);
        }
        any
    }

    fn write(&self, job: Job) -> Written {
        // Some may be on the disk, but none counts, as with the database itself.
        let failed = |trouble: String| Written {
            packs: Vec::new(),
            records: Vec::new(),
            outcome: Outcome::Failed(trouble),
        };
        let mut packs = Vec::new();
        let mut records = Vec::new();
        for (pack, columns) in job.packs {
            match self.files.write_columns(&pack, &columns) {
                Ok(Some(names)) => packs.push((pack, names)),
                // There is a pack that can't be read, so these get files of their own.
                Ok(None) => {
                    for loose in columns {
                        records.extend(loose.record());
                    }
                }
                Err(trouble) => return failed(trouble),
            }
        }
        records.extend(job.records);
        if let Err(trouble) = self.files.write(&records) {
            return failed(trouble);
        }
        if let Err(trouble) = self.files.write(&job.then) {
            return Written {
                packs,
                records,
                outcome: Outcome::Unnoted(trouble),
            };
        }
        records.extend(job.then);
        let outcome = match job.beginning {
            Some((earliest, columns)) => match keep_beginning(&self.folder, earliest, &columns) {
                Ok(()) => Outcome::Written,
                Err(trouble) => Outcome::Unnoted(trouble),
            },
            None => Outcome::Written,
        };
        Written {
            packs,
            records,
            outcome,
        }
    }
}
