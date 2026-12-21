// What to believe after a restart. A file counts if all of it is there: others are as good
// as missing. Then the newest pointers win for which all is there that they need.

use crate::index::{Index, Place};
use crate::names::{Kind, Name, Root};
use crate::pointers::Pointers;
use crate::record::{Record, network_of};

/// Where a node can go on from.
#[derive(Clone, PartialEq, Debug)]
pub struct Found {
    pub pointers: Pointers,
    /// Whether every block from the anchor to the head is there. If not, the head can't be
    /// reached, and the anchor has to be the head until the missing blocks came again.
    pub is_whole: bool,
    /// The anchor's state in SSZ.
    pub state: Vec<u8>,
}

/// What a restart begins with.
pub struct Recovered {
    pub index: Index,
    /// `None` for a new folder, or if no state can be read. Then a state has to come from
    /// elsewhere.
    pub found: Option<Found>,
    /// The blocks from the anchor on, in the order of their slots, for fork choice.
    pub blocks: Vec<Place>,
    /// The files that can't be read. The index doesn't have them.
    pub broken: Vec<Name>,
    /// Whether the pointers are of another network. Then nothing may be written here.
    pub is_foreign: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Pointers,
    Blocks,
    States,
    Done,
}

/// Asks for one file after another until it knows enough.
pub struct Recovery {
    network: Root,
    index: Index,
    stage: Stage,
    /// What is still to be read in this stage, with the next one at the end.
    waiting: Vec<Name>,
    /// The pointers whose state is tried, with the best at the end.
    candidates: Vec<(Pointers, bool)>,
    found: Option<Found>,
    broken: Vec<Name>,
    is_foreign: bool,
}

impl Recovery {
    /// Starts with the names of all files. The network is the root of its genesis validators.
    pub fn new(network: Root, names: &[Name]) -> Recovery {
        let mut index = Index::new();
        for name in names {
            index.add(name);
        }
        let waiting = index.pointer_files();
        let mut recovery = Recovery {
            network,
            index,
            stage: Stage::Pointers,
            waiting,
            candidates: Vec::new(),
            found: None,
            broken: Vec::new(),
            is_foreign: false,
        };
        recovery.advance();
        recovery
    }

    /// Which file it needs to see next. `None` once it's done.
    pub fn next(&self) -> Option<Name> {
        self.waiting.last().copied()
    }

    /// Takes the bytes of the file that `next` asked for, or `None` if it can't be read.
    pub fn take(&mut self, bytes: Option<Vec<u8>>) {
        let Some(name) = self.waiting.pop() else {
            return;
        };
        let record = match bytes {
            Some(bytes) => Record::read(&name, bytes).ok(),
            None => None,
        };
        let is_good = match record {
            Some(record) => self.take_record(record),
            None => false,
        };
        if !is_good {
            self.broken.push(name);
            self.index.remove(&name);
            if name.kind == Kind::Pointers {
                // Its number stays taken, and pruning removes the file.
                self.index.add(&name);
            }
        }
        self.advance();
    }

    /// Whether a record is what it should be.
    fn take_record(&mut self, record: Record) -> bool {
        match record.name.kind {
            Kind::Pointers => match Pointers::read(&record.content) {
                Some(pointers) => {
                    if pointers.network != self.network {
                        self.is_foreign = true;
                    }
                    self.index.add_record(&record);
                    true
                }
                None => false,
            },
            Kind::Block => {
                self.index.add_record(&record);
                true
            }
            Kind::State => {
                if network_of(&record.content) != Some(self.network) {
                    return false;
                }
                if let Some((pointers, is_whole)) = self.candidates.pop() {
                    self.found = Some(Found {
                        pointers,
                        is_whole,
                        state: record.content,
                    });
                }
                true
            }
            _ => false,
        }
    }

    /// Goes to the next stage if this one is over.
    fn advance(&mut self) {
        if self.is_foreign {
            self.waiting.clear();
            self.stage = Stage::Done;
        }
        if self.stage == Stage::Pointers && self.waiting.is_empty() {
            self.stage = Stage::Blocks;
            self.ask_for_blocks();
        }
        if self.stage == Stage::Blocks && self.waiting.is_empty() {
            self.stage = Stage::States;
            self.rank();
        }
        if self.stage == Stage::States {
            if self.found.is_some() {
                self.waiting.clear();
                self.stage = Stage::Done;
            } else if self.waiting.is_empty() {
                self.ask_for_state();
            }
        }
    }

    /// All blocks that may be after an anchor. Older ones needn't be read.
    fn ask_for_blocks(&mut self) {
        let mut first = None;
        for (_, pointers) in self.index.pointers() {
            let slot = self.index.first_slot(&pointers.anchor);
            first = match first {
                Some(first) if first < slot => Some(first),
                _ => Some(slot),
            };
        }
        if let Some(first) = first {
            for place in self.index.blocks_between(first, u64::MAX).iter().rev() {
                self.waiting
                    .push(Name::of_block(Kind::Block, place.slot, place.root));
            }
        }
    }

    /// Those with all blocks come first, and the newest first among equals.
    fn rank(&mut self) {
        for is_whole in [false, true] {
            for (_, pointers) in self.index.pointers() {
                if self.index.check(pointers).is_ok() == is_whole {
                    self.candidates.push((*pointers, is_whole));
                }
            }
        }
    }

    /// Asks for the state of the best pointers that are left, unless it's known to be bad.
    fn ask_for_state(&mut self) {
        while let Some((pointers, _)) = self.candidates.last() {
            let anchor = &pointers.anchor;
            if self.index.has_state(anchor) {
                let name = Name::of_block(Kind::State, anchor.slot, anchor.root);
                self.waiting.push(name);
                return;
            }
            self.candidates.pop();
        }
        self.stage = Stage::Done;
    }

    /// What came out. Before `next` gives `None`, that is less than there is.
    pub fn finish(self) -> Recovered {
        let mut blocks = Vec::new();
        if let Some(found) = &self.found {
            let first = self.index.first_slot(&found.pointers.anchor);
            blocks = self.index.blocks_between(first, u64::MAX);
        }
        Recovered {
            index: self.index,
            found: self.found,
            blocks,
            broken: self.broken,
            is_foreign: self.is_foreign,
        }
    }
}
