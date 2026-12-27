// What a node keeps on disk so that a restart doesn't start over: how the files look, in
// which order they are written, and what to believe after a crash. It touches no files
// itself. `database` does what this says.

mod actions;
mod column_pack;
mod columns;
pub mod era;
mod history;
mod index;
mod names;
mod pack;
mod pointers;
mod record;
mod recovery;

pub use actions::{Action, opening, removals, writes, writes_together};
pub use column_pack::{ColumnPack, Loose, Packed, Section, unpack_column};
pub use columns::Part;
pub use history::History;
pub use index::{Index, Keep, Missing, Place};
pub use names::{FOLDERS, Kind, Name, Root, SLASHER_FOLDERS, is_unfinished};
pub use pack::{MOST_GROUP, MOST_PACKED, PACK_SLOTS, Pack};
pub use pointers::{Checkpoint, Pointers};
pub use record::{Fault, KeyPair, Record, blinded_parts, block_place};
pub use recovery::{Found, Recovered, Recovery};

#[cfg(test)]
mod tests;
