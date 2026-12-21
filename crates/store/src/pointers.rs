// What a node has to know first when it starts. The pointers are written after all that
// they point to, so whoever finds them finds the rest too.

use crate::index::Place;
use crate::names::{Kind, Name, Root};
use crate::record::{Record, number_at};

/// The start of an epoch, and the last block before or at it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: Root,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pointers {
    /// The root of the genesis validators, which no two networks share.
    pub network: Root,
    /// The state to start from: its slot, and the root of the last block in it. It is
    /// final, but it may be older than the finalized checkpoint, since a state is large
    /// and needn't be written in each epoch.
    pub anchor: Place,
    pub head: Place,
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
}

const SIZE: usize = 32 + 4 * 40;

impl Pointers {
    pub(crate) fn to_record(self, number: u64) -> Record {
        let mut content = Vec::with_capacity(SIZE);
        content.extend_from_slice(&self.network);
        for (number, root) in [
            (self.anchor.slot, self.anchor.root),
            (self.head.slot, self.head.root),
            (self.justified.epoch, self.justified.root),
            (self.finalized.epoch, self.finalized.root),
        ] {
            content.extend_from_slice(&number.to_le_bytes());
            content.extend_from_slice(&root);
        }
        Record::plain(Name::numbered(Kind::Pointers, number), content)
    }

    pub(crate) fn read(content: &[u8]) -> Option<Pointers> {
        if content.len() != SIZE {
            return None;
        }
        let (network, rest) = content.split_first_chunk::<32>()?;
        let mut pairs = [(0, [0; 32]); 4];
        let mut place: usize = 0;
        for pair in &mut pairs {
            let root = rest.get(place.saturating_add(8)..)?;
            let (root, _) = root.split_first_chunk::<32>()?;
            *pair = (number_at(rest, place)?, *root);
            place = place.saturating_add(40);
        }
        let [anchor, head, justified, finalized] = pairs;
        Some(Pointers {
            network: *network,
            anchor: Place {
                slot: anchor.0,
                root: anchor.1,
            },
            head: Place {
                slot: head.0,
                root: head.1,
            },
            justified: Checkpoint {
                epoch: justified.0,
                root: justified.1,
            },
            finalized: Checkpoint {
                epoch: finalized.0,
                root: finalized.1,
            },
        })
    }
}
