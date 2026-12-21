// Era files, in which clients share the history of a chain. Each group in one has the
// blocks of 8,192 slots and the state after them. The format is Nimbus's, as in
// `docs/e2store.md` of its repository. Blocks and states are in Snappy's framed format
// there, and are taken and given as they are.

use crate::names::{Root, to_hex};
use crate::record::number_at;

type Tag = [u8; 2];

const VERSION: Tag = *b"e2";
const BLOCK: Tag = [1, 0];
const STATE: Tag = [2, 0];
const INDEX: Tag = *b"i2";

/// A tag, the length of what follows, and two zeros.
const HEAD: usize = 8;

/// Why a file is no era file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadEra {
    /// It ends within an entry.
    Truncated,
    /// A group doesn't start with the version, or has something out of place.
    Order,
    /// An index doesn't fit the entries before it.
    Index,
}

/// A block or a state, as Snappy frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Item<'a> {
    pub slot: u64,
    pub framed: &'a [u8],
}

/// The blocks of some slots, and the state after them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Group<'a> {
    /// Which slots the blocks are from. The first group of a chain has none.
    pub first_slot: u64,
    pub slots: u64,
    pub blocks: Vec<Item<'a>>,
    pub state: Item<'a>,
}

/// The name that others look for a file under. `root` is the last historical root in its
/// state, or the root of the genesis validators for era 0.
pub fn file_name(network: &str, era: u64, root: &Root) -> String {
    let (short, _) = root.split_at(4);
    format!("{network}-{era:05}-{}.era", to_hex(short))
}

/// An entry's tag, its data, and what comes after it.
fn split_entry(bytes: &[u8]) -> Option<(Tag, &[u8], &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<HEAD>()?;
    let [first, second, a, b, c, d, _, _] = *head;
    let length = u32::from_le_bytes([a, b, c, d]) as usize;
    let (data, rest) = rest.split_at_checked(length)?;
    Some(([first, second], data, rest))
}

/// An index says where the entry of each slot is, counted from the index's own start. For
/// an empty slot, the format's description has a zero there. The files that are published
/// lead to the start of the file instead, where no block can be. Either gives zero here.
fn read_index(data: &[u8], place: usize) -> Option<(u64, Vec<usize>)> {
    let first = number_at(data, 0)?;
    let mut entries = Vec::new();
    let mut rest = data.get(8..)?;
    while rest.len() > 8 {
        let offset = number_at(rest, 0)?;
        entries.push(if offset == 0 {
            0
        } else {
            place.wrapping_add(offset as usize)
        });
        rest = rest.get(8..)?;
    }
    if number_at(rest, 0)? != entries.len() as u64 {
        return None;
    }
    Some((first, entries))
}

/// Reads all groups of a file, and checks that the indices fit. It doesn't look into the
/// blocks and the states.
pub fn read(bytes: &[u8]) -> Result<Vec<Group<'_>>, BadEra> {
    let mut groups = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (group, after) = read_group(rest)?;
        groups.push(group);
        if after.len() >= rest.len() {
            return Err(BadEra::Truncated);
        }
        rest = after;
    }
    Ok(groups)
}

fn read_group(bytes: &[u8]) -> Result<(Group<'_>, &[u8]), BadEra> {
    let mut blocks: Vec<(usize, &[u8])> = Vec::new();
    let mut state: Option<(usize, &[u8])> = None;
    let mut of_blocks = None;
    let mut rest = bytes;
    while let Some((tag, data, after)) = split_entry(rest) {
        let place = bytes.len().saturating_sub(rest.len());
        if after.len() >= rest.len() {
            return Err(BadEra::Truncated);
        }
        rest = after;
        if (place == 0) != (tag == VERSION) {
            return Err(BadEra::Order);
        }
        if tag == BLOCK {
            if state.is_some() {
                return Err(BadEra::Order);
            }
            blocks.push((place, data));
        } else if tag == STATE {
            if state.is_some() {
                return Err(BadEra::Order);
            }
            state = Some((place, data));
        } else if tag == INDEX {
            let Some((state_place, framed)) = state else {
                return Err(BadEra::Order);
            };
            let Some((first, places)) = read_index(data, place) else {
                return Err(BadEra::Index);
            };
            if places.len() != 1 || places.first() != Some(&state_place) {
                if of_blocks.is_some() {
                    return Err(BadEra::Index);
                }
                let slots = places.len() as u64;
                of_blocks = Some((first, slots, match_blocks(&blocks, first, &places)?));
                continue;
            }
            let (first_slot, slots, items) = match of_blocks {
                Some(found) => found,
                None if blocks.is_empty() => (first, 0, Vec::new()),
                None => return Err(BadEra::Index),
            };
            let group = Group {
                first_slot,
                slots,
                blocks: items,
                state: Item {
                    slot: first,
                    framed,
                },
            };
            return Ok((group, rest));
        }
        // Others are for later versions, and may be skipped.
    }
    Err(BadEra::Truncated)
}

/// Gives each block its slot. The index has to name all of them in order.
fn match_blocks<'a>(
    blocks: &[(usize, &'a [u8])],
    first: u64,
    places: &[usize],
) -> Result<Vec<Item<'a>>, BadEra> {
    let mut items = Vec::with_capacity(blocks.len());
    let mut slot = first;
    for place in places {
        if *place != 0 {
            match blocks.get(items.len()) {
                Some((known, framed)) if known == place => items.push(Item { slot, framed }),
                _ => return Err(BadEra::Index),
            }
        }
        slot = slot.saturating_add(1);
    }
    if items.len() != blocks.len() {
        return Err(BadEra::Index);
    }
    Ok(items)
}

fn put_entry(tag: Tag, data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&tag);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    out.extend_from_slice(data);
}

/// Writes an index as the published files have it: see `read_index`.
fn put_index(first: u64, places: &[usize], out: &mut Vec<u8>) {
    let start = out.len();
    let mut data = Vec::with_capacity(places.len().saturating_mul(8).saturating_add(16));
    data.extend_from_slice(&first.to_le_bytes());
    for place in places {
        let offset = (*place as u64).wrapping_sub(start as u64);
        data.extend_from_slice(&offset.to_le_bytes());
    }
    data.extend_from_slice(&(places.len() as u64).to_le_bytes());
    put_entry(INDEX, &data, out);
}

/// Writes a group, which is an era file by itself. The blocks have to be in the order of
/// their slots and from the group's slots, and each shorter than 4 GiB. Otherwise it gives
/// `None`.
pub fn write(group: &Group) -> Option<Vec<u8>> {
    let mut size = group.state.framed.len();
    for block in &group.blocks {
        size = size.saturating_add(block.framed.len());
    }
    let mut out = Vec::with_capacity(size);
    put_entry(VERSION, &[], &mut out);
    let mut places = Vec::new();
    let mut blocks = group.blocks.iter().peekable();
    for i in 0..group.slots {
        let slot = group.first_slot.checked_add(i)?;
        let mut place = 0;
        if let Some(block) = blocks.next_if(|block| block.slot == slot) {
            place = out.len();
            u32::try_from(block.framed.len()).ok()?;
            put_entry(BLOCK, block.framed, &mut out);
        }
        places.push(place);
    }
    if blocks.next().is_some() {
        return None;
    }
    let place = out.len();
    u32::try_from(group.state.framed.len()).ok()?;
    put_entry(STATE, group.state.framed, &mut out);
    if group.slots > 0 {
        put_index(group.first_slot, &places, &mut out);
    }
    put_index(group.state.slot, &[place], &mut out);
    Some(out)
}
