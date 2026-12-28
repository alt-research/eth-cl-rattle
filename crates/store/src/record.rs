// What is in a file: a head of 136 bytes, and then the content as it came, which is SSZ
// for all that comes from the network. All numbers are little-endian, as in SSZ.
//
//      0  8  "ethstore"
//      8  1  the version of this format, 1
//      9  1  the kind
//     10  6  zeros
//     16  8  the slot
//     24 32  the block's root
//     56 32  the root of the block's parent, or zeros
//     88  8  the number
//     96  8  how many bytes of content there are
//    104 32  the SHA-256 of the 104 bytes before, followed by that of the content
//    136     the content
//
// `columns.rs`, `pack.rs` and `column_pack.rs` say what is different for the columns of a block
// and for packs.

use crate::column_pack::{check_sections, column_pack_table};
use crate::columns::{check_columns, table};
use crate::history::History;
use crate::names::{Kind, Name, Root};
use crate::pack::{check_groups, pack_table};
use hashes::{Hasher, sha256};

const MAGIC: &[u8; 8] = b"ethstore";
const VERSION: u8 = 1;
const CHECKED: usize = 104;
pub(crate) const HEAD: usize = 136;

/// A public key as it is in the state, and its two coordinates, each with the highest byte
/// first.
pub type KeyPair = ([u8; 48], [u8; 96]);

const PAIR: usize = 48 + 96;

/// Why a file isn't the record that its name says. Then it counts as missing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// It is shorter or longer than it says.
    Length,
    /// It is no file of this program, or of another version.
    Format,
    /// It is another record than its name says.
    Name,
    /// Some of its bytes changed.
    Checksum,
}

/// Something to keep.
#[derive(Clone, PartialEq, Debug)]
pub struct Record {
    pub name: Name,
    /// The root of a block's parent. It is zero for all else.
    pub parent: Root,
    pub content: Vec<u8>,
}

pub(crate) fn root_at(bytes: &[u8], place: usize) -> Option<Root> {
    let (root, _) = bytes.get(place..)?.split_first_chunk::<32>()?;
    Some(*root)
}

pub(crate) fn number_at(bytes: &[u8], place: usize) -> Option<u64> {
    let (number, _) = bytes.get(place..)?.split_first_chunk::<8>()?;
    Some(u64::from_le_bytes(*number))
}

/// The slot and the parent's root of a signed block in SSZ, of any fork. It starts with the
/// place of the block, after the signature, whose size differs from Izar on. In the block, the
/// slot comes first, then the proposer, and then the parent's root.
pub fn block_place(ssz: &[u8]) -> Option<(u64, Root)> {
    let (start, _) = ssz.split_first_chunk::<4>()?;
    let block = ssz.get(u32::from_le_bytes(*start) as usize..)?;
    Some((number_at(block, 0)?, root_at(block, 16)?))
}

/// In a state of any fork, the root of the genesis validators comes after the time of the
/// genesis, and then the slot.
const STATE_NETWORK: usize = 8;
const STATE_SLOT: usize = STATE_NETWORK + 32;

/// Which network a state is of: the root of its genesis validators.
pub(crate) fn network_of(state: &[u8]) -> Option<Root> {
    root_at(state, STATE_NETWORK)
}

impl Record {
    /// A signed block in SSZ, with the root of the block. `None` if it's too short to be one.
    pub fn block(root: Root, ssz: Vec<u8>) -> Option<Record> {
        let (slot, parent) = block_place(&ssz)?;
        Some(Record {
            name: Name::of_block(Kind::Block, slot, root),
            parent,
            content: ssz,
        })
    }

    /// A state in SSZ, with the root of the last block in it. `None` if it's too short to
    /// be one.
    pub fn state(block: Root, ssz: Vec<u8>) -> Option<Record> {
        let slot = number_at(&ssz, STATE_SLOT)?;
        Some(Record::plain(Name::of_block(Kind::State, slot, block), ssz))
    }

    /// A signed payload envelope in SSZ, with the slot and the root of its block.
    pub fn envelope(slot: u64, block: Root, ssz: Vec<u8>) -> Record {
        Record::plain(Name::of_block(Kind::Envelope, slot, block), ssz)
    }

    /// A final payload envelope without its transactions and withdrawals, with the slot and the
    /// root of its block. It has the SHA-256 of the whole envelope's SSZ, and then the SSZ of
    /// the blinded one, in which those two lists are empty. The whole one
    /// is given out again only if it has that SHA-256, so byte for byte as it came.
    pub fn blinded(slot: u64, block: Root, whole: &[u8], blinded: &[u8]) -> Record {
        let mut content = Vec::with_capacity(blinded.len().saturating_add(32));
        content.extend_from_slice(&sha256(whole));
        content.extend_from_slice(blinded);
        Record::plain(Name::of_block(Kind::Blinded, slot, block), content)
    }

    /// An old block without the transactions and withdrawals of its payload, with the root of the
    /// block. `blinded_block_parts` says what it has. Only packs have such records. `None` if it's
    /// too short to be a block.
    pub fn blinded_block(block: Root, whole: &[u8], blinded: &[u8]) -> Option<Record> {
        let (slot, parent) = block_place(blinded)?;
        let mut content = Vec::with_capacity(blinded.len().saturating_add(40));
        content.extend_from_slice(&sha256(whole));
        content.extend_from_slice(&(whole.len() as u64).to_le_bytes());
        content.extend_from_slice(blinded);
        Some(Record {
            name: Name::of_block(Kind::BlindedBlock, slot, block),
            parent,
            content,
        })
    }

    /// A data column in SSZ, with the slot and the root of its block, as older versions saved
    /// it. `Record::columns` has all of a block.
    pub fn column(slot: u64, block: Root, column: u64, ssz: Vec<u8>) -> Record {
        Record::plain(Name::of_column(slot, block, column), ssz)
    }

    /// A blob sidecar in SSZ, with the slot and the root of its block, and its index.
    pub fn blob(slot: u64, block: Root, index: u64, ssz: Vec<u8>) -> Record {
        Record::plain(Name::of_blob(slot, block, index), ssz)
    }

    /// How far back the blocks go.
    pub fn history(number: u64, history: &History) -> Record {
        history.to_record(number)
    }

    /// What a light client gets to know of a block, with the block's slot and root.
    pub fn light(slot: u64, block: Root, content: Vec<u8>) -> Record {
        Record::plain(Name::of_block(Kind::Light, slot, block), content)
    }

    /// What light clients get for a period of the sync committee. A newer record of the
    /// same period takes the place of the old one.
    pub fn period(period: u64, content: Vec<u8>) -> Record {
        Record::plain(Name::numbered(Kind::Period, period), content)
    }

    /// How the state after a block differs from an older one, with the block's slot and root.
    pub fn diff(slot: u64, block: Root, content: Vec<u8>) -> Record {
        Record::plain(Name::of_block(Kind::Diff, slot, block), content)
    }

    /// Public keys that were decompressed.
    pub fn keys(number: u64, pairs: &[KeyPair]) -> Record {
        let mut content = Vec::with_capacity(pairs.len().saturating_mul(PAIR));
        for (key, point) in pairs {
            content.extend_from_slice(key);
            content.extend_from_slice(point);
        }
        Record::plain(Name::numbered(Kind::Keys, number), content)
    }

    /// One of the slasher's files, which says itself what is in it.
    pub fn slasher(name: Name, content: Vec<u8>) -> Record {
        Record::plain(name, content)
    }

    pub(crate) fn plain(name: Name, content: Vec<u8>) -> Record {
        Record {
            name,
            parent: [0; 32],
            content,
        }
    }

    /// The keys, if that is what it holds.
    pub fn pairs(&self) -> Vec<KeyPair> {
        let mut pairs = Vec::with_capacity(self.content.len() / PAIR);
        let mut rest = &self.content[..];
        while let Some((pair, after)) = rest.split_first_chunk::<PAIR>() {
            if let (Some((key, _)), Some((_, point))) = (
                pair.split_first_chunk::<48>(),
                pair.split_last_chunk::<96>(),
            ) {
                pairs.push((*key, *point));
            }
            rest = after;
        }
        pairs
    }

    /// The bytes of the file.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.content.len().saturating_add(HEAD));
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        bytes.push(self.name.kind.number());
        bytes.extend_from_slice(&[0; 6]);
        bytes.extend_from_slice(&self.name.slot.to_le_bytes());
        bytes.extend_from_slice(&self.name.root);
        bytes.extend_from_slice(&self.parent);
        bytes.extend_from_slice(&self.name.number.to_le_bytes());
        bytes.extend_from_slice(&(self.content.len() as u64).to_le_bytes());
        let sum = checksum(&bytes, checked_part(self.name.kind, &self.content));
        bytes.extend_from_slice(&sum);
        bytes.extend_from_slice(&self.content);
        bytes
    }

    /// Reads the file with a name, and checks all of it.
    pub fn read(name: &Name, mut bytes: Vec<u8>) -> Result<Record, Fault> {
        let Some((head, content)) = bytes.split_first_chunk::<HEAD>() else {
            return Err(Fault::Length);
        };
        let parent = match root_at(head, 56) {
            Some(parent) => parent,
            None => return Err(Fault::Length),
        };
        if number_at(head, 96) != Some(content.len() as u64) {
            return Err(Fault::Length);
        }
        check_head(name, head, checked_part(name.kind, content))?;
        match name.kind {
            Kind::Columns => check_columns(name, content)?,
            Kind::Pack => check_groups(name, content)?,
            Kind::ColumnPack => check_sections(name, content)?,
            _ => {}
        }
        // The content moves to the front, so that a large state isn't there twice.
        bytes.drain(..HEAD);
        Ok(Record {
            name: *name,
            parent,
            content: bytes,
        })
    }
}

/// What a blinded envelope has: the SHA-256 of the whole envelope's SSZ, and the blinded one's
/// SSZ. `None` if it is too short.
pub fn blinded_parts(content: &[u8]) -> Option<(Root, &[u8])> {
    let (sum, blinded) = content.split_first_chunk::<32>()?;
    Some((*sum, blinded))
}

/// What `Record::blinded_block` has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlindedBlock<'a> {
    /// The SHA-256 of the whole block's SSZ, by which it is known again byte for byte.
    pub sum: Root,
    /// How many bytes that has.
    pub size: u64,
    /// The block in SSZ, whose lists of transactions and withdrawals are empty.
    pub ssz: &'a [u8],
}

/// `None` if the content is too short.
pub fn blinded_block_parts(content: &[u8]) -> Option<BlindedBlock<'_>> {
    let (sum, rest) = content.split_first_chunk::<32>()?;
    let (size, ssz) = rest.split_first_chunk::<8>()?;
    Some(BlindedBlock {
        sum: *sum,
        size: u64::from_le_bytes(*size),
        ssz,
    })
}

/// The part of a record's content that the checksum in its head is of.
fn checked_part(kind: Kind, content: &[u8]) -> &[u8] {
    match kind {
        Kind::Columns => table(content),
        Kind::Pack => pack_table(content),
        Kind::ColumnPack => column_pack_table(content),
        _ => content,
    }
}

/// Checks that a head goes with a name and with the part of the content that it has the
/// checksum of.
pub(crate) fn check_head(name: &Name, head: &[u8; HEAD], part: &[u8]) -> Result<(), Fault> {
    let (checked, sum) = head.split_at(CHECKED);
    if !checked.starts_with(MAGIC) || checked.get(8) != Some(&VERSION) {
        return Err(Fault::Format);
    }
    let is_named = checked.get(9) == Some(&name.kind.number())
        && number_at(head, 16) == Some(name.slot)
        && root_at(head, 24) == Some(name.root)
        && number_at(head, 88) == Some(name.number);
    if !is_named {
        return Err(Fault::Name);
    }
    if checksum(checked, part)[..] != *sum {
        return Err(Fault::Checksum);
    }
    Ok(())
}

fn checksum(head: &[u8], content: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(head);
    hasher.update(&sha256(content));
    hasher.finish()
}
