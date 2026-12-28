// The names of the files. All that a listing has to say about a record is in its name:
// blocks/000004627609-<block root>.block, for example.

use crate::columns::bit_of;
use crate::pack::window_of;

/// The root of a block, or of what else has one.
pub type Root = [u8; 32];

/// What a file holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A beacon state after a block, whose root it goes by.
    State,
    Block,
    /// A payload that came apart from its block, as from Gloas on.
    Envelope,
    /// One data column of a block. Older versions saved each one alone.
    Column,
    /// What is head, justified and finalized.
    Pointers,
    /// Public keys that were decompressed.
    Keys,
    /// One blob of a block, as in Deneb and Electra.
    Blob,
    /// How far back the blocks from before the first state go.
    History,
    /// What a light client gets to know of a final block that begins an epoch.
    Light,
    /// What light clients get for a period of the sync committee, by its number.
    Period,
    /// Data columns of a block that were saved together.
    Columns,
    /// How the state after a block differs from an older state, which the archive keeps.
    Diff,
    /// A final payload without its transactions and withdrawals, which the execution client
    /// has. `Record::blinded` says what else is in it.
    Blinded,
    /// An old block without the transactions and withdrawals of its payload. It has no file of its
    /// own, but is always in a pack.
    BlindedBlock,
    /// Final blocks and payloads of 64 slots, by which 64 they are.
    Pack,
    /// The old columns of 64 slots, by which 64 they are.
    ColumnPack,
    /// The slasher keeps these four in a folder of its own. A part of its table of votes,
    /// by the number of its validators and of its epochs.
    Cells,
    /// The votes that the slasher kept for one target epoch since it last wrote, by the
    /// epoch and the number of that writing.
    Votes,
    /// The first header that the slasher saw of each proposer and slot in an epoch, by the
    /// epoch.
    Proposals,
    /// How far the slasher got, and how it was set up.
    Progress,
}

/// One folder for each kind.
pub const FOLDERS: [&str; 15] = [
    "states",
    "blocks",
    "envelopes",
    "columns",
    "pointers",
    "keys",
    "blobs",
    "history",
    "light",
    "periods",
    "column_sets",
    "diffs",
    "blinded_envelopes",
    "packs",
    "column_packs",
];

/// The folders of the slasher, which are in another folder than the node's.
pub const SLASHER_FOLDERS: [&str; 4] = ["cells", "votes", "proposals", "progress"];

const KINDS: [Kind; 19] = [
    Kind::State,
    Kind::Block,
    Kind::Envelope,
    Kind::Column,
    Kind::Pointers,
    Kind::Keys,
    Kind::Blob,
    Kind::History,
    Kind::Light,
    Kind::Period,
    Kind::Columns,
    Kind::Diff,
    Kind::Blinded,
    Kind::Pack,
    Kind::ColumnPack,
    Kind::Cells,
    Kind::Votes,
    Kind::Proposals,
    Kind::Progress,
];

/// What the name of a file ends in until all of it is on the disk.
const UNFINISHED: &str = ".part";

impl Kind {
    pub fn folder(self) -> &'static str {
        match self {
            Kind::State => "states",
            Kind::Block => "blocks",
            Kind::Envelope => "envelopes",
            Kind::Column => "columns",
            Kind::Pointers => "pointers",
            Kind::Keys => "keys",
            Kind::Blob => "blobs",
            Kind::History => "history",
            Kind::Light => "light",
            Kind::Period => "periods",
            Kind::Columns => "column_sets",
            Kind::Diff => "diffs",
            Kind::Blinded => "blinded_envelopes",
            Kind::BlindedBlock => "blinded_blocks",
            Kind::Pack => "packs",
            Kind::ColumnPack => "column_packs",
            Kind::Cells => "cells",
            Kind::Votes => "votes",
            Kind::Proposals => "proposals",
            Kind::Progress => "progress",
        }
    }

    fn ending(self) -> &'static str {
        match self {
            Kind::State => "state",
            Kind::Block => "block",
            Kind::Envelope => "envelope",
            Kind::Column => "column",
            Kind::Pointers => "pointers",
            Kind::Keys => "keys",
            Kind::Blob => "blob",
            Kind::History => "history",
            Kind::Light => "light",
            Kind::Period => "period",
            Kind::Columns => "columns",
            Kind::Diff => "diff",
            Kind::Blinded => "blinded",
            Kind::BlindedBlock => "blindedblock",
            Kind::Pack => "pack",
            Kind::ColumnPack => "columnpack",
            Kind::Cells => "cells",
            Kind::Votes => "votes",
            Kind::Proposals => "proposals",
            Kind::Progress => "progress",
        }
    }

    /// The number that stands for it in a file.
    pub(crate) fn number(self) -> u8 {
        match self {
            Kind::State => 1,
            Kind::Block => 2,
            Kind::Envelope => 3,
            Kind::Column => 4,
            Kind::Pointers => 5,
            Kind::Keys => 6,
            Kind::Blob => 7,
            Kind::History => 8,
            Kind::Light => 9,
            Kind::Period => 10,
            Kind::Columns => 11,
            Kind::Diff => 12,
            Kind::Blinded => 13,
            Kind::Pack => 14,
            Kind::ColumnPack => 15,
            Kind::Cells => 16,
            Kind::Votes => 17,
            Kind::Proposals => 18,
            Kind::Progress => 19,
            Kind::BlindedBlock => 20,
        }
    }
}

/// What tells a record from all others.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name {
    pub kind: Kind,
    /// The slot and the root of the block that it belongs to, or zeros. The slasher's cells
    /// and votes have the first number of their names in place of the slot.
    pub slot: u64,
    pub root: Root,
    /// Which column or blob it is, or which of the pointers, keys or histories. Later ones
    /// have higher numbers. For a period or a pack it is the period's or the pack's. For the
    /// slasher's files it is the second number of their names, or the only one. For all others it
    /// is zero.
    pub number: u64,
    /// Which columns were saved together, with a bit for each. For all others it is zero.
    pub columns: u128,
}

impl Name {
    /// The name of something that belongs to a block.
    pub fn of_block(kind: Kind, slot: u64, root: Root) -> Name {
        Name {
            kind,
            slot,
            root,
            number: 0,
            columns: 0,
        }
    }

    pub fn of_column(slot: u64, root: Root, column: u64) -> Name {
        Name {
            kind: Kind::Column,
            slot,
            root,
            number: column,
            columns: 0,
        }
    }

    pub fn of_columns(slot: u64, root: Root, columns: u128) -> Name {
        Name {
            kind: Kind::Columns,
            slot,
            root,
            number: 0,
            columns,
        }
    }

    pub fn of_blob(slot: u64, root: Root, index: u64) -> Name {
        Name {
            kind: Kind::Blob,
            slot,
            root,
            number: index,
            columns: 0,
        }
    }

    /// Whether the record has a column of a block, alone or with others.
    pub fn has_column(&self, block: &Root, column: u64) -> bool {
        self.root == *block
            && match self.kind {
                Kind::Columns => self.columns & bit_of(column) != 0,
                Kind::Column => self.number == column,
                _ => false,
            }
    }

    /// The pack that a record may be in instead of a file of its own.
    pub fn pack(&self) -> Option<Name> {
        match self.kind {
            Kind::Block | Kind::Envelope | Kind::Blinded | Kind::BlindedBlock => {
                Some(Name::numbered(Kind::Pack, window_of(self.slot)))
            }
            Kind::Column | Kind::Columns => {
                Some(Name::numbered(Kind::ColumnPack, window_of(self.slot)))
            }
            _ => None,
        }
    }

    /// The name of a file of the slasher with two numbers: cells or votes.
    pub fn of_slasher(kind: Kind, first: u64, second: u64) -> Name {
        Name {
            kind,
            slot: first,
            root: [0; 32],
            number: second,
            columns: 0,
        }
    }

    /// The name of pointers, keys, a history, a period or a pack.
    pub fn numbered(kind: Kind, number: u64) -> Name {
        Name {
            kind,
            slot: 0,
            root: [0; 32],
            number,
            columns: 0,
        }
    }

    /// The file's name within the folder of its kind.
    fn file(&self) -> String {
        let ending = self.kind.ending();
        match self.kind {
            Kind::State
            | Kind::Block
            | Kind::Envelope
            | Kind::Light
            | Kind::Diff
            | Kind::Blinded
            | Kind::BlindedBlock => {
                format!("{:012}-{}.{ending}", self.slot, to_hex(&self.root))
            }
            Kind::Column | Kind::Blob => format!(
                "{:012}-{}-{:03}.{ending}",
                self.slot,
                to_hex(&self.root),
                self.number
            ),
            Kind::Columns => format!(
                "{:012}-{}-{}.{ending}",
                self.slot,
                to_hex(&self.root),
                to_hex(&self.columns.to_be_bytes())
            ),
            Kind::Cells => format!("{:012}-{:012}.{ending}", self.slot, self.number),
            Kind::Votes => format!("{:012}-{:020}.{ending}", self.slot, self.number),
            Kind::Pointers
            | Kind::Keys
            | Kind::History
            | Kind::Period
            | Kind::Pack
            | Kind::ColumnPack
            | Kind::Proposals
            | Kind::Progress => {
                format!("{:020}.{ending}", self.number)
            }
        }
    }

    /// The path from the database's folder on.
    pub fn path(&self) -> String {
        format!("{}/{}", self.kind.folder(), self.file())
    }

    /// Where it is while it's written.
    pub fn unfinished_path(&self) -> String {
        format!("{}{UNFINISHED}", self.path())
    }

    /// Reads the name of a file in one of the folders. Only what `file` writes is a name,
    /// so no two files have the same.
    pub fn read(folder: &str, file: &str) -> Option<Name> {
        let mut kind = None;
        for one in KINDS {
            if one.folder() == folder {
                kind = Some(one);
            }
        }
        let kind = kind?;
        let (stem, _) = file.split_once('.')?;
        let mut parts = stem.split('-');
        let first = number(parts.next()?)?;
        let name = match kind {
            Kind::State
            | Kind::Block
            | Kind::Envelope
            | Kind::Light
            | Kind::Diff
            | Kind::Blinded
            | Kind::BlindedBlock => Name::of_block(kind, first, from_hex(parts.next()?)?),
            Kind::Column | Kind::Blob => {
                let root = from_hex(parts.next()?)?;
                let mut name = Name::of_column(first, root, number(parts.next()?)?);
                name.kind = kind;
                name
            }
            Kind::Columns => {
                let root = from_hex(parts.next()?)?;
                Name::of_columns(first, root, u128::from_be_bytes(from_hex(parts.next()?)?))
            }
            Kind::Cells | Kind::Votes => Name::of_slasher(kind, first, number(parts.next()?)?),
            Kind::Pointers
            | Kind::Keys
            | Kind::History
            | Kind::Period
            | Kind::Pack
            | Kind::ColumnPack
            | Kind::Proposals
            | Kind::Progress => Name::numbered(kind, first),
        };
        if name.file() == file {
            Some(name)
        } else {
            None
        }
    }
}

/// Whether a file in one of the folders was being written when the node stopped.
pub fn is_unfinished(file: &str) -> bool {
    file.ends_with(UNFINISHED)
}

fn number(text: &str) -> Option<u64> {
    let mut number: u64 = 0;
    for digit in text.as_bytes() {
        let digit = digit.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        number = number.checked_mul(10)?.checked_add(digit as u64)?;
    }
    Some(number)
}

const DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        for digit in [byte >> 4, byte & 15] {
            if let Some(digit) = DIGITS.get(digit as usize) {
                text.push(*digit as char);
            }
        }
    }
    text
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.as_bytes();
    if text.len() != N.saturating_mul(2) {
        return None;
    }
    let mut bytes = [0; N];
    let mut place: usize = 0;
    for byte in &mut bytes {
        let high = digit(*text.get(place)?)?;
        let low = digit(*text.get(place.saturating_add(1))?)?;
        *byte = high << 4 | low;
        place = place.saturating_add(2);
    }
    Some(bytes)
}
