// The names of the files. All that a listing has to say about a record is in its name:
// blocks/000004627609-<block root>.block, for example.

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
    /// One data column of a block.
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
}

/// One folder for each kind.
pub const FOLDERS: [&str; 10] = [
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
];

const KINDS: [Kind; 10] = [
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
        }
    }
}

/// What tells a record from all others.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name {
    pub kind: Kind,
    /// The slot and the root of the block that it belongs to, or zeros.
    pub slot: u64,
    pub root: Root,
    /// Which column or blob it is, or which of the pointers, keys or histories. Later ones
    /// have higher numbers. For a period it is the period's. For all others it is zero.
    pub number: u64,
}

impl Name {
    /// The name of something that belongs to a block.
    pub fn of_block(kind: Kind, slot: u64, root: Root) -> Name {
        Name {
            kind,
            slot,
            root,
            number: 0,
        }
    }

    pub fn of_column(slot: u64, root: Root, column: u64) -> Name {
        Name {
            kind: Kind::Column,
            slot,
            root,
            number: column,
        }
    }

    pub fn of_blob(slot: u64, root: Root, index: u64) -> Name {
        Name {
            kind: Kind::Blob,
            slot,
            root,
            number: index,
        }
    }

    /// The name of pointers, keys or a history.
    pub fn numbered(kind: Kind, number: u64) -> Name {
        Name {
            kind,
            slot: 0,
            root: [0; 32],
            number,
        }
    }

    /// The file's name within the folder of its kind.
    fn file(&self) -> String {
        let ending = self.kind.ending();
        match self.kind {
            Kind::State | Kind::Block | Kind::Envelope | Kind::Light => {
                format!("{:012}-{}.{ending}", self.slot, to_hex(&self.root))
            }
            Kind::Column | Kind::Blob => format!(
                "{:012}-{}-{:03}.{ending}",
                self.slot,
                to_hex(&self.root),
                self.number
            ),
            Kind::Pointers | Kind::Keys | Kind::History | Kind::Period => {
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
            Kind::State | Kind::Block | Kind::Envelope | Kind::Light => {
                Name::of_block(kind, first, from_hex(parts.next()?)?)
            }
            Kind::Column | Kind::Blob => {
                let root = from_hex(parts.next()?)?;
                let mut name = Name::of_column(first, root, number(parts.next()?)?);
                name.kind = kind;
                name
            }
            Kind::Pointers | Kind::Keys | Kind::History | Kind::Period => {
                Name::numbered(kind, first)
            }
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

fn from_hex(text: &str) -> Option<Root> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let mut root = [0; 32];
    let mut place: usize = 0;
    for byte in &mut root {
        let high = digit(*text.get(place)?)?;
        let low = digit(*text.get(place.saturating_add(1))?)?;
        *byte = high << 4 | low;
        place = place.saturating_add(2);
    }
    Some(root)
}
