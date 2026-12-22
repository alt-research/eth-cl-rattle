// How far back the blocks go that a node has from before the state that it started with.
// Blocks are fetched backwards from there, and this is written after them, so it never says
// more than the disk has.

use crate::index::Place;
use crate::names::{Kind, Name, Root};
use crate::record::{Record, number_at};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct History {
    /// The oldest block of the chain such that all after it are on the disk, up to the
    /// anchor's block. That one counts as the oldest before the first is fetched.
    pub oldest: Place,
    /// The root of its parent, which comes next. Zeros once there is nothing before it.
    pub parent: Root,
}

const SIZE: usize = 8 + 32 + 32;

impl History {
    pub(crate) fn to_record(self, number: u64) -> Record {
        let mut content = Vec::with_capacity(SIZE);
        content.extend_from_slice(&self.oldest.slot.to_le_bytes());
        content.extend_from_slice(&self.oldest.root);
        content.extend_from_slice(&self.parent);
        Record::plain(Name::numbered(Kind::History, number), content)
    }

    pub(crate) fn read(content: &[u8]) -> Option<History> {
        if content.len() != SIZE {
            return None;
        }
        let slot = number_at(content, 0)?;
        let (root, rest) = content.get(8..)?.split_first_chunk::<32>()?;
        let (parent, _) = rest.split_first_chunk::<32>()?;
        Some(History {
            oldest: Place { slot, root: *root },
            parent: *parent,
        })
    }
}
