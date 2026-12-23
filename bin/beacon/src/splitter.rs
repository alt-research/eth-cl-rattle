// Makes the columns of the blocks and payloads that validators sign through this node, and
// publishes them. With many blobs that takes long, and validators need answers meanwhile, so it
// is on a thread of its own.
//
// This learns from Lighthouse, which has a task of its own for it, and from Prysm, which
// computes the cells as soon as a block is built, while it still has to be signed, and those of
// all blobs at the same time.

use crate::network::Order;
use crate::node::log;
use crate::proving::cells_of;
use crate::queue::{Bell, Queue};
use engine::BlobsBundle;
use follow::Place;
use gossip::Topic;
use kzg::Setup;
use produce::{column_sidecars, late_column_sidecars};
use std::sync::Arc;
use transition::math::remainder;
use types::{Fork, Root, SignedBeaconBlock, Spec, encode};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// Of how many blocks that nobody has signed yet the cells are kept.
const MOST_EARLY: usize = 2;

/// The cells of each blob.
pub type Cells = Vec<Vec<Vec<u8>>>;

/// A block or a payload that is published, whose columns have to be, too.
pub struct Split {
    pub s: Spec,
    pub epoch: u64,
    pub place: Place,
    /// Only in Fulu, whose columns have parts of their block.
    pub signed: Option<SignedBeaconBlock>,
    pub bundle: BlobsBundle,
    /// The blobs' cells, if they were computed already.
    pub cells: Option<Cells>,
    /// The columns that this node keeps.
    pub kept: Vec<u64>,
}

enum Job {
    /// The blobs of a block that was built here, and that a validator will probably sign.
    Early(Root, Vec<Vec<u8>>),
    Publish(Split),
}

/// The columns of a block or of its payload that this node keeps. All were published.
pub struct Columns {
    pub root: Root,
    pub kept: Vec<(u64, Vec<u8>)>,
}

/// The chain's side of the thread.
pub struct Splitting {
    jobs: Queue<Job>,
    done: Queue<Columns>,
}

impl Splitting {
    /// Another one for the same thread. Only one of them should take what was published.
    #[cfg(test)]
    pub fn other_end(&self) -> Splitting {
        Splitting {
            jobs: self.jobs.other_end(),
            done: self.done.other_end(),
        }
    }

    /// The columns ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    /// Has the cells of a block's blobs computed before it is signed.
    pub fn begin(&self, root: Root, blobs: &[Vec<u8>]) {
        self.jobs.put(Job::Early(root, blobs.to_vec()));
    }

    /// Has the columns published.
    pub fn publish(&self, split: Split) {
        self.jobs.put(Job::Publish(split));
    }

    /// What was published since the last time.
    pub fn take(&self) -> Vec<Columns> {
        self.done.take()
    }
}

pub struct Splitter {
    setup: Arc<Setup>,
    threads: usize,
    orders: Queue<Order>,
    jobs: Queue<Job>,
    done: Queue<Columns>,
    /// The cells of blocks that weren't published yet, the oldest first.
    early: Vec<(Root, Cells)>,
}

impl Splitter {
    pub fn new(setup: Arc<Setup>, threads: usize, orders: Queue<Order>) -> (Splitter, Splitting) {
        let splitting = Splitting {
            jobs: Queue::new(),
            done: Queue::new(),
        };
        let splitter = Splitter {
            setup,
            threads,
            orders,
            jobs: splitting.jobs.other_end(),
            done: splitting.done.other_end(),
            early: Vec::new(),
        };
        (splitter, splitting)
    }

    /// Goes on until nobody listens any more.
    pub fn run(mut self) {
        while !self.jobs.is_alone() {
            self.work();
            self.jobs.wait(REST);
        }
    }

    /// Does all that is to do now.
    pub fn work(&mut self) {
        while let Some(job) = self.jobs.take_one() {
            match job {
                Job::Early(root, blobs) => self.prepare(root, &blobs),
                Job::Publish(mut split) => {
                    let root = split.place.root;
                    let early = self.take_early(&root);
                    if split.cells.is_none() {
                        split.cells = early;
                    }
                    match publish_columns(&self.setup, self.threads, &self.orders, split) {
                        Some(kept) => self.done.put(Columns { root, kept }),
                        None => log("The blobs of a block that was made here have no columns"),
                    }
                }
            }
        }
    }

    fn prepare(&mut self, root: Root, blobs: &[Vec<u8>]) {
        if self.early.iter().any(|(known, _)| *known == root) {
            return;
        }
        let Some(cells) = cells_of(&self.setup, blobs, self.threads) else {
            return;
        };
        if self.early.len() >= MOST_EARLY && !self.early.is_empty() {
            self.early.remove(0);
        }
        self.early.push((root, cells));
    }

    fn take_early(&mut self, root: &Root) -> Option<Cells> {
        match self.early.iter().position(|(known, _)| known == root) {
            Some(place) if place < self.early.len() => Some(self.early.swap_remove(place).1),
            _ => None,
        }
    }
}

/// Publishes the columns of a block or of its payload. Gives those that this node keeps, or
/// `None` if the blobs have none.
pub fn publish_columns(
    setup: &Setup,
    threads: usize,
    orders: &Queue<Order>,
    split: Split,
) -> Option<Vec<(u64, Vec<u8>)>> {
    let Split {
        s, place, bundle, ..
    } = &split;
    let computed;
    let cells = match &split.cells {
        Some(cells) => cells,
        None => {
            computed = cells_of(setup, &bundle.blobs, threads)?;
            &computed
        }
    };
    let sidecars = if s.has(Fork::Gloas) {
        late_column_sidecars(s, place.slot, &place.root, cells, &bundle.proofs)?
    } else {
        column_sidecars(s, split.signed.as_ref()?, cells, &bundle.proofs)?
    };
    let mut kept = Vec::with_capacity(split.kept.len());
    for sidecar in sidecars {
        let subnet = remainder(sidecar.index, s.data_column_sidecar_subnet_count);
        let ssz = encode(s, &sidecar);
        if split.kept.contains(&sidecar.index) {
            kept.push((sidecar.index, ssz.clone()));
        }
        orders.put(Order::Publish {
            topic: Topic::Column(subnet),
            epoch: split.epoch,
            data: ssz,
        });
    }
    Some(kept)
}
