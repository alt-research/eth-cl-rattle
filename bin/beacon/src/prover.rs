// Checks the columns that other nodes gave as answers on a thread of its own. That takes longer
// than most other work for a block, and doesn't depend on the chain. So the chain's thread goes
// on with blocks meanwhile, which matters most while a node catches up. Older columns and
// payloads, from before the state that the node started with, have a thread of their own, so
// that the columns of the head never wait for them.

use crate::proving::{BlockColumns, which_of_blocks_are_proved};
use crate::queue::{Bell, Queue};
use bls::{SignatureSet, verify_batch};
use kzg::Setup;
use std::sync::Arc;
use types::{Root, encode};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// Columns or payloads that came in one answer. They are checked together.
pub struct Job {
    /// The number of the request that this answers.
    pub number: u64,
    pub from: u64,
    pub blocks: Vec<BlockColumns>,
    pub payloads: Vec<SignedPayload>,
}

/// The envelope of an older payload, which is all right if its signature is.
pub struct SignedPayload {
    /// The root of its block.
    pub root: Root,
    pub ssz: Vec<u8>,
    /// Its signature, or nothing if the key isn't known any more.
    pub signatures: Vec<SignatureSet>,
}

/// The columns of a block that are right.
pub struct RightColumns {
    pub root: Root,
    /// Their numbers, and their SSZ.
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// A job that was done.
pub struct Proved {
    pub number: u64,
    pub from: u64,
    pub blocks: Vec<RightColumns>,
    /// The payloads that are right: the roots of their blocks, and the envelopes' SSZ.
    pub payloads: Vec<(Root, Vec<u8>)>,
    /// Whether nothing else came with them.
    pub are_all_right: bool,
}

impl Job {
    pub fn run(self, setup: &Setup, threads: usize) -> Proved {
        let proved = which_of_blocks_are_proved(setup, &self.blocks, threads);
        let mut blocks = Vec::with_capacity(self.blocks.len());
        let mut are_all_right = true;
        for (block, proved) in self.blocks.iter().zip(proved) {
            let mut columns = Vec::with_capacity(block.sidecars.len());
            for (sidecar, is_proved) in block.sidecars.iter().zip(proved) {
                if is_proved {
                    columns.push((sidecar.index, encode(&block.s, sidecar)));
                } else {
                    are_all_right = false;
                }
            }
            blocks.push(RightColumns {
                root: block.root,
                columns,
            });
        }
        let are_signed = which_payloads_are_signed(&self.payloads);
        let mut payloads = Vec::with_capacity(self.payloads.len());
        for (payload, is_signed) in self.payloads.into_iter().zip(are_signed) {
            if is_signed {
                payloads.push((payload.root, payload.ssz));
            } else {
                are_all_right = false;
            }
        }
        Proved {
            number: self.number,
            from: self.from,
            blocks,
            payloads,
            are_all_right,
        }
    }
}

/// Which payloads have a right signature. If all do, as usual, one check of all shows it, which
/// takes less time than one for each.
fn which_payloads_are_signed(payloads: &[SignedPayload]) -> Vec<bool> {
    let mut all = Vec::with_capacity(payloads.len());
    for payload in payloads {
        all.extend_from_slice(&payload.signatures);
    }
    if verify_batch(&all) {
        return vec![true; payloads.len()];
    }
    let mut out = Vec::with_capacity(payloads.len());
    for payload in payloads {
        out.push(verify_batch(&payload.signatures));
    }
    out
}

/// The end of an answer, some of whose columns are still being checked.
pub struct Ended {
    pub number: u64,
    pub is_good: bool,
    /// When it ended, in milliseconds.
    pub at: u64,
}

/// The chain's side of the thread.
pub struct Proving {
    jobs: Queue<Job>,
    done: Queue<Proved>,
    /// The number of the request of each job that isn't back yet.
    running: Vec<u64>,
    ended: Vec<Ended>,
}

impl Proving {
    /// The bell to ring once a job is done.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    pub fn start(&mut self, job: Job) {
        self.running.push(job.number);
        self.jobs.put(job);
    }

    /// Notes that an answer has ended, if some of its columns are still being checked. If not,
    /// gives it back.
    pub fn end(&mut self, ended: Ended) -> Option<Ended> {
        if !self.running.contains(&ended.number) {
            return Some(ended);
        }
        self.ended.push(ended);
        None
    }

    /// The jobs that were done since.
    pub fn take(&mut self) -> Vec<Proved> {
        let done = self.done.take();
        for proved in &done {
            let at = self.running.iter().position(|it| *it == proved.number);
            if let Some(at) = at
                && at < self.running.len()
            {
                self.running.swap_remove(at);
            }
        }
        done
    }

    /// The answers that have ended and whose columns are all checked now.
    pub fn take_ended(&mut self) -> Vec<Ended> {
        let mut out = Vec::new();
        for ended in std::mem::take(&mut self.ended) {
            if self.running.contains(&ended.number) {
                self.ended.push(ended);
            } else {
                out.push(ended);
            }
        }
        out
    }
}

pub struct Prover {
    setup: Arc<Setup>,
    threads: usize,
    jobs: Queue<Job>,
    done: Queue<Proved>,
}

impl Prover {
    pub fn new(setup: Arc<Setup>, threads: usize) -> (Prover, Proving) {
        let proving = Proving {
            jobs: Queue::new(),
            done: Queue::new(),
            running: Vec::new(),
            ended: Vec::new(),
        };
        let prover = Prover {
            setup,
            threads,
            jobs: proving.jobs.other_end(),
            done: proving.done.other_end(),
        };
        (prover, proving)
    }

    /// Goes on until nobody listens any more.
    pub fn run(self) {
        while !self.jobs.is_alone() {
            while let Some(job) = self.jobs.take_one() {
                if self.jobs.is_alone() {
                    return;
                }
                self.done.put(job.run(&self.setup, self.threads));
            }
            self.jobs.wait(REST);
        }
    }
}
