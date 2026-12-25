// Puts old, final blocks and blinded payloads into packs, one file for each 64 slots. In files of
// their own they take twice the room, since a disk gives each file whole blocks of 4 KiB, and
// neighbours compress much better together.
//
// It works on a thread of its own, a few packs at a time, the oldest first, and the chain's
// thread goes on meanwhile. So a folder of an older version gets smaller while the node follows
// the chain. A pack is written and synced before the files go whose records it has, and it is
// only made once it gave all of them back. Only the slots before the oldest anchor that the
// pointers keep are packed, so a restart never needs a pack, and only once all their payloads are
// blinded. A whole payload is so large that the rest of its last 4 KiB doesn't matter.
//
// This learns from Nimbus, whose era files have the final blocks of 8192 slots, from Teku, whose
// database compresses neighbours together, and from Prysm, which keeps blocks in Snappy's
// format.

use crate::clock::milliseconds;
use crate::node::{Node, log};
use crate::queue::{Bell, Queue};
use database::Files;
use store::{Kind, Name};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// The thread gets so many packs at once. For each time, the chain's thread looks through the
/// names of all blocks.
const AT_ONCE: usize = 64;

/// After them, the next ones wait so long, in milliseconds, so that the disk has time for others.
const PAUSE_MS: u64 = 100;

/// Once no pack is left to make, the chain looks again after so long.
const LOOK_AGAIN_MS: u64 = 60_000;

/// If the disk refuses a pack, all is left as it is for so long.
const TROUBLE_MS: u64 = 600_000;

/// A pack, and the names of all records that belong into it.
type Job = (Name, Vec<Name>);

/// What came of a job: the names of the records that are in the pack now, or why it failed.
struct Packed {
    pack: Name,
    names: Result<Vec<Name>, String>,
    /// The files of columns that are gone since.
    gone: Vec<Name>,
}

/// The chain's side of the thread.
pub struct Packing {
    jobs: Queue<Job>,
    done: Queue<Packed>,
    /// How many packs are with the thread.
    waiting: usize,
    /// When to look for more.
    next_ms: u64,
}

impl Packing {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    /// Tells the database of the packs that the thread made, and hands it more. From a slot on,
    /// all columns that the node keeps are here.
    pub fn run(&mut self, node: &mut Node, settled_from: u64) {
        self.run_at(milliseconds(), node, settled_from);
    }

    /// The same at some time.
    pub fn run_at(&mut self, now: u64, node: &mut Node, settled_from: u64) {
        for Packed { pack, names, gone } in self.done.take() {
            self.waiting = self.waiting.saturating_sub(1);
            if self.waiting == 0 {
                self.next_ms = self.next_ms.max(now.saturating_add(PAUSE_MS));
            }
            match names {
                Ok(names) => node.database.learn_packed(&pack, &names, &gone),
                Err(reason) => {
                    // All records are still where they were.
                    self.next_ms = now.saturating_add(TROUBLE_MS);
                    log(&format!("Old blocks aren't packed: {reason}"));
                }
            }
        }
        if self.waiting > 0 || now < self.next_ms {
            return;
        }
        let index = node.database.index();
        let mut jobs = index.packable(AT_ONCE);
        jobs.append(&mut index.columns_packable(settled_from, AT_ONCE));
        if jobs.is_empty() {
            self.next_ms = now.saturating_add(LOOK_AGAIN_MS);
        }
        for job in jobs {
            self.waiting = self.waiting.saturating_add(1);
            self.jobs.put(job);
        }
    }
}

/// The thread's side.
pub struct Packer {
    files: Files,
    jobs: Queue<Job>,
    done: Queue<Packed>,
}

impl Packer {
    pub fn new(files: Files) -> (Packer, Packing) {
        let packing = Packing {
            jobs: Queue::new(),
            done: Queue::new(),
            waiting: 0,
            next_ms: 0,
        };
        let packer = Packer {
            files,
            jobs: packing.jobs.other_end(),
            done: packing.done.other_end(),
        };
        (packer, packing)
    }

    /// Goes on until the chain's end is gone.
    pub fn run(self) {
        while !self.jobs.is_alone() {
            for (pack, names) in self.jobs.take() {
                if self.jobs.is_alone() {
                    return;
                }
                let packed = match pack.kind {
                    Kind::ColumnPack => self.files.pack_columns(&pack, &names),
                    _ => self
                        .files
                        .pack(&pack, &names)
                        .map(|names| (names, Vec::new())),
                };
                let (names, gone) = match packed {
                    Ok((names, gone)) => (Ok(names), gone),
                    Err(reason) => (Err(reason), Vec::new()),
                };
                self.done.put(Packed { pack, names, gone });
            }
            self.jobs.wait(REST);
        }
    }
}
