// Gets the blobs of new blocks from the execution client, which mostly has had them since their
// transactions were sent. So a payload needn't wait until all columns have come from other nodes
// and are proved. The answers have megabytes, so this is on a thread of its own.

use crate::clock::milliseconds;
use crate::execution::{Engine, Trouble};
use crate::proving::cells_of;
use crate::queue::Queue;
use engine::{BlobsBundle, GET_BLOBS};
use follow::Place;
use kzg::Setup;
use produce::{column_sidecars, late_column_sidecars};
use std::sync::Arc;
use types::network::DataColumnSidecar;
use types::{Fork, Pubkey, SignedBeaconBlock, Spec};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// After how long a client that lacked the method is asked again whether it has it, in
/// milliseconds. It may have been replaced by a newer one.
const ASK_AGAIN: u64 = 300_000;

/// A block whose columns are wanted.
pub struct Wish {
    pub s: Spec,
    pub place: Place,
    /// Only up to Fulu, whose columns have parts of their block.
    pub signed: Option<SignedBeaconBlock>,
    pub commitments: Vec<Pubkey>,
    pub columns: Vec<u64>,
}

/// The wanted columns of a block. Whether they are what its commitments stand for wasn't
/// checked, as the specs advise.
pub struct Find {
    pub place: Place,
    pub sidecars: Vec<DataColumnSidecar>,
}

/// The chain's side of the thread.
pub struct Fetching {
    pub wishes: Queue<Wish>,
    /// `None` stands for blobs that the client didn't have.
    pub finds: Queue<Option<Find>>,
    /// How often the client was asked, and how often it had the blobs.
    pub asked: u64,
    pub found: u64,
}

pub struct Fetcher {
    engine: Engine,
    setup: Arc<Setup>,
    threads: usize,
    wishes: Queue<Wish>,
    finds: Queue<Option<Find>>,
    /// Whether the client has the method, and until when that isn't asked again.
    is_able: bool,
    known_until: u64,
}

impl Fetcher {
    pub fn new(engine: Engine, setup: Arc<Setup>, threads: usize) -> (Fetcher, Fetching) {
        let fetching = Fetching {
            wishes: Queue::new(),
            finds: Queue::new(),
            asked: 0,
            found: 0,
        };
        let fetcher = Fetcher {
            engine,
            setup,
            threads,
            wishes: fetching.wishes.other_end(),
            finds: fetching.finds.other_end(),
            is_able: false,
            known_until: 0,
        };
        (fetcher, fetching)
    }

    /// Goes on until nobody listens any more.
    pub fn run(mut self) {
        while !self.wishes.is_alone() {
            for wish in self.wishes.take() {
                self.look_for(wish);
            }
            self.wishes.wait(REST);
        }
    }

    fn look_for(&mut self, wish: Wish) {
        let now = milliseconds();
        if now >= self.known_until {
            let Ok(is_able) = self.engine.has(GET_BLOBS) else {
                return;
            };
            self.is_able = is_able;
            self.known_until = now.saturating_add(ASK_AGAIN);
        }
        if !self.is_able {
            return;
        }
        match self.engine.blobs(&wish.s, &wish.commitments) {
            Ok(Some(bundle)) => self.finds.put(self.split(wish, &bundle)),
            Ok(None) | Err(Trouble::Call(_)) => self.finds.put(None),
            // It may be another client when it's there again.
            Err(Trouble::Away(_)) => {
                self.known_until = 0;
                self.finds.put(None);
            }
        }
    }

    /// Makes the wanted columns out of the blobs.
    fn split(&self, wish: Wish, bundle: &BlobsBundle) -> Option<Find> {
        let Wish {
            s, place, signed, ..
        } = &wish;
        let cells = cells_of(&self.setup, &bundle.blobs, self.threads)?;
        let all = if s.has(Fork::Gloas) {
            late_column_sidecars(s, place.slot, &place.root, &cells, &bundle.proofs)?
        } else {
            column_sidecars(s, signed.as_ref()?, &cells, &bundle.proofs)?
        };
        let mut sidecars = Vec::with_capacity(wish.columns.len());
        for sidecar in all {
            if wish.columns.contains(&sidecar.index) {
                sidecars.push(sidecar);
            }
        }
        Some(Find {
            place: *place,
            sidecars,
        })
    }
}
