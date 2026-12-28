// Puts old, final blocks and payloads into packs, one file for each 64 slots. In files of their own
// they take twice the room, since a disk gives each file whole blocks of 4 KiB, and neighbours
// compress much better together. On the way, blocks from before Gloas lose the transactions and
// withdrawals that the execution client keeps, too, which `bodies.rs` does.
//
// It works on a thread of its own, a few packs at a time, the oldest first, and the chain's
// thread goes on meanwhile. So a folder of an older version gets smaller while the node follows
// the chain. A pack is written and synced before the files go whose records it has, and it is
// only made once it gave all of them back. Only the slots before the oldest anchor that the
// pointers keep are packed, so a restart never needs a pack, and only once all their payloads are
// blinded, or it's clear that they stay whole.
//
// Packs that have whole blocks are looked at again once nothing else is to do, the newest first,
// as an execution client that drops old bodies still has those of the newest ones.
//
// This learns from Nimbus, whose era files have the final blocks of 8192 slots, from Teku, whose
// database compresses neighbours together, and from Prysm, which keeps blocks in Snappy's
// format.

use crate::bodies::{AWAY_MS, BlockBlinder, Outcome};
use crate::clock::milliseconds;
use crate::node::{Node, log};
use crate::queue::{Bell, Queue};
use database::{Files, Whole};
use store::{Kind, Name};
use table::Table;
use types::Fork;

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

/// The thread gets so few packs at once whose blocks may be blinded now, as each is read for that,
/// and whether the execution client has any of them is only known then.
const AGAIN_AT_ONCE: usize = 8;

/// If it had none of the bodies for so many packs in a row, it has none of the older ones either,
/// or it still fetches them itself. Then nobody asks it for so long, an hour.
const MOST_REFUSED: u32 = 8;
const ASK_AGAIN_MS: u64 = 3_600_000;

/// A pack, and the names of all records that belong into it.
struct Job {
    pack: Name,
    names: Vec<Name>,
    /// Whether old blocks may be blinded. An archive needs them whole.
    may_blind: bool,
    /// When the thread got it.
    now: u64,
}

/// What came of a job: the names of the records that are in the pack now, or why it failed.
struct Packed {
    pack: Name,
    names: Result<Vec<Name>, String>,
    /// The files of columns that are gone since.
    gone: Vec<Name>,
    outcome: Outcome,
    /// The execution client can't give bodies at all.
    is_unable: bool,
}

/// The chain's side of the thread.
pub struct Packing {
    jobs: Queue<Job>,
    done: Queue<Packed>,
    /// How many packs are with the thread.
    waiting: usize,
    /// When to look for more.
    next_ms: u64,
    /// Whether there is an execution client that may give bodies.
    can_blind: bool,
    /// When to look for packs again whose blocks may be blinded.
    blind_ms: u64,
    /// For how many packs in a row it had no body.
    refused: u32,
    /// Packs that were looked at and still have whole blocks, and whether that is for good, since
    /// those have nothing that can be taken out.
    looked: Table<u64, bool>,
}

impl Packing {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    /// Whether the thread still has something to do.
    #[cfg(test)]
    pub fn is_busy(&self) -> bool {
        self.waiting > 0
    }

    /// Tells the database of the packs that the thread made, and hands it more. From a slot on,
    /// all columns that the node keeps are here, and whole payloads from before `stay_before`
    /// aren't blinded any more for now.
    pub fn run(&mut self, node: &mut Node, settled_from: u64, stay_before: u64) {
        self.run_at(milliseconds(), node, settled_from, stay_before);
    }

    /// The same at some time.
    pub fn run_at(&mut self, now: u64, node: &mut Node, settled_from: u64, stay_before: u64) {
        for packed in self.done.take() {
            self.learn_outcome(now, &packed);
            let Packed {
                pack, names, gone, ..
            } = packed;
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
        let may_blind = self.can_blind && !index.has_archive();
        let mut found = index.packable(stay_before, AT_ONCE);
        found.append(&mut index.columns_packable(settled_from, AT_ONCE));
        if found.is_empty() && may_blind && now >= self.blind_ms {
            let spec = node.settings.spec;
            let gloas = spec
                .start_of(Fork::Gloas)
                .saturating_mul(spec.slots_per_epoch);
            for pack in index.packs_with_wholes(gloas) {
                if found.len() < AGAIN_AT_ONCE && !self.looked.contains(&pack.number) {
                    found.push((pack, Vec::new()));
                }
            }
            if found.is_empty() {
                self.stop_asking(now);
            }
        }
        if found.is_empty() {
            self.next_ms = now.saturating_add(LOOK_AGAIN_MS);
        }
        for (pack, names) in found {
            self.waiting = self.waiting.saturating_add(1);
            self.jobs.put(Job {
                pack,
                names,
                may_blind,
                now,
            });
        }
    }

    /// Notes which packs still have whole blocks, and when to ask for bodies again.
    fn learn_outcome(&mut self, now: u64, packed: &Packed) {
        let Outcome {
            asked,
            blinded,
            waiting,
        } = packed.outcome;
        if packed.is_unable && self.can_blind {
            self.can_blind = false;
            log("The execution client doesn't give the bodies of old blocks, which stay whole");
        }
        if packed.pack.kind != Kind::Pack {
            return;
        }
        if waiting > 0 {
            self.blind_ms = self.blind_ms.max(now.saturating_add(AWAY_MS));
            return;
        }
        // If it was asked for none, or gave all, the blocks that are whole stay so.
        self.looked.insert(packed.pack.number, asked == blinded);
        if blinded > 0 {
            self.refused = 0;
        } else if asked > 0 {
            self.refused = self.refused.saturating_add(1);
            if self.refused == MOST_REFUSED {
                log("The execution client has no bodies of older blocks, which stay whole");
            }
            if self.refused >= MOST_REFUSED {
                self.stop_asking(now);
            }
        }
    }

    /// Asks for no more bodies for a while. After that, all packs are looked at again that have
    /// blocks which may be blinded.
    fn stop_asking(&mut self, now: u64) {
        self.blind_ms = self.blind_ms.max(now.saturating_add(ASK_AGAIN_MS));
        self.looked.retain(|_, is_over| *is_over);
    }
}

/// The thread's side.
pub struct Packer {
    files: Files,
    /// What blinds old blocks, if there is an execution client.
    blinder: Option<BlockBlinder>,
    jobs: Queue<Job>,
    done: Queue<Packed>,
}

impl Packer {
    pub fn new(files: Files, blinder: Option<BlockBlinder>) -> (Packer, Packing) {
        let packing = Packing {
            jobs: Queue::new(),
            done: Queue::new(),
            waiting: 0,
            next_ms: 0,
            can_blind: blinder.is_some(),
            blind_ms: 0,
            refused: 0,
            looked: Table::new(),
        };
        let packer = Packer {
            files,
            blinder,
            jobs: packing.jobs.other_end(),
            done: packing.done.other_end(),
        };
        (packer, packing)
    }

    /// Goes on until the chain's end is gone.
    pub fn run(mut self) {
        while !self.jobs.is_alone() {
            for job in self.jobs.take() {
                if self.jobs.is_alone() {
                    return;
                }
                let packed = self.pack(&job);
                self.done.put(packed);
            }
            self.jobs.wait(REST);
        }
    }

    fn pack(&mut self, job: &Job) -> Packed {
        let Job {
            pack,
            names,
            may_blind,
            now,
        } = job;
        let mut gone = Vec::new();
        let mut outcome = Outcome::default();
        let mut is_unable = false;
        let names = if pack.kind == Kind::ColumnPack {
            match self.files.pack_columns(pack, names) {
                Ok((names, others)) => {
                    gone = others;
                    Ok(names)
                }
                Err(reason) => Err(reason),
            }
        } else if let Some(blinder) = &mut self.blinder
            && *may_blind
        {
            blinder.begin(*now);
            let packed = self.files.pack(pack, names, blinder);
            outcome = blinder.take_outcome();
            is_unable = blinder.is_unable();
            packed
        } else {
            self.files.pack(pack, names, &mut Whole)
        };
        Packed {
            pack: *pack,
            names,
            gone,
            outcome,
            is_unable,
        }
    }
}
