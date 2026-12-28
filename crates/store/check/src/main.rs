// Puts the saved blocks of a real network into a database, as a node would:
//
//     store_check CHAIN FOLDER
//
// CHAIN is a folder of `tools/check_network.py`, with `config.yaml`, `blocks` and
// `states`. Its `envelopes` and `columns` are used too, if it has them. FOLDER is the
// database. If it has blocks already, they are compared with CHAIN's, byte for byte, and
// the rest comes after them. So this can be killed at any time and started again, which
// `kill.py` does.

use database::{Blind, Database, Whole};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Write, stderr, stdout};
use std::process::ExitCode;
use std::time::Instant;
use store::{Checkpoint, Keep, Place, Pointers, Record, Root, block_place};
use types::{SignedBeaconBlock, Spec, Ssz};

/// How far the anchor is behind the head, and how far it moves at once. Blocks before the anchor
/// stay, blinded and in packs.
const DISTANCE: usize = 32;

/// A block of the chain, with the files that belong to it.
#[derive(Clone)]
struct Block {
    place: Place,
    ssz: Vec<u8>,
    /// Its state's file, if there is one.
    state: Option<String>,
    envelope: Option<Vec<u8>>,
    columns: Vec<(u64, Vec<u8>)>,
}

fn say(text: &str) -> Result<(), String> {
    let line = format!("{text}\n");
    stdout()
        .write_all(line.as_bytes())
        .map_err(|error| format!("can't print: {error}"))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{path}: {error}"))
}

fn number_at(bytes: &[u8], place: usize) -> Option<u64> {
    let (number, _) = bytes.get(place..)?.split_first_chunk::<8>()?;
    Some(u64::from_le_bytes(*number))
}

fn root_at(bytes: &[u8], place: usize) -> Option<Root> {
    let (root, _) = bytes.get(place..)?.split_first_chunk::<32>()?;
    Some(*root)
}

fn hex(root: &Root) -> String {
    let mut text = String::new();
    for byte in root {
        text += &format!("{byte:02x}");
    }
    text
}

/// The files in a folder, in order. There are none if there is no folder.
fn list(folder: &str) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(folder) {
        for entry in entries.flatten() {
            if let Ok(file) = entry.file_name().into_string() {
                files.push(file);
            }
        }
    }
    files.sort();
    files
}

/// The root of a signed block, which its bytes alone don't say.
fn root_of(spec: &Spec, slot: u64, ssz: &[u8]) -> Result<Root, String> {
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let s = spec.at(spec.fork_at(epoch));
    match SignedBeaconBlock::read(&s, ssz) {
        Ok(signed) => Ok(signed.message.root(&s)),
        Err(fault) => Err(format!("slot {slot}: {}", fault.name())),
    }
}

/// Splits the list of columns that the Beacon API gives. Each begins with its number.
fn split_columns(list: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let offset = |i: usize| -> Option<usize> {
        let (offset, _) = list.get(4 * i..)?.split_first_chunk::<4>()?;
        Some(u32::from_le_bytes(*offset) as usize)
    };
    let mut columns = Vec::new();
    if list.is_empty() {
        return Some(columns);
    }
    let count = offset(0)? / 4;
    for i in 0..count {
        let end = if i + 1 < count {
            offset(i + 1)?
        } else {
            list.len()
        };
        let column = list.get(offset(i)?..end)?;
        columns.push((number_at(column, 0)?, column.to_vec()));
    }
    Some(columns)
}

/// All blocks of the chain in the order of their slots.
fn blocks_of(chain: &str) -> Result<Vec<Block>, String> {
    let text = read(&format!("{chain}/config.yaml"))?;
    let spec = config::read(&text).map_err(|error| format!("config.yaml: {error}"))?;
    let states: HashMap<String, ()> = list(&format!("{chain}/states"))
        .into_iter()
        .map(|file| (file, ()))
        .collect();
    let mut blocks = Vec::new();
    for file in list(&format!("{chain}/blocks")) {
        let ssz = read(&format!("{chain}/blocks/{file}"))?;
        let (slot, _) = block_place(&ssz).ok_or_else(|| format!("{file} is too short"))?;
        let root = root_of(&spec, slot, &ssz)?;
        let state = format!("0x{}.ssz", hex(&root));
        let columns = match fs::read(format!("{chain}/columns/{file}")) {
            Ok(list) => split_columns(&list).ok_or_else(|| format!("{file}: bad columns"))?,
            Err(_) => Vec::new(),
        };
        blocks.push(Block {
            place: Place { slot, root },
            ssz,
            state: states
                .contains_key(&state)
                .then(|| format!("{chain}/states/{state}")),
            envelope: fs::read(format!("{chain}/envelopes/{file}")).ok(),
            columns,
        });
    }
    Ok(blocks)
}

/// The state before all blocks: that of the parent of the first one.
fn first_state(chain: &str, blocks: &[Block]) -> Result<(Root, Vec<u8>), String> {
    let first = blocks.first().ok_or("there are no blocks")?;
    let (_, parent) = block_place(&first.ssz).ok_or("a block is too short")?;
    if let Ok(state) = fs::read(format!("{chain}/states/0x{}.ssz", hex(&parent))) {
        if number_at(&state, 40).is_some_and(|slot| slot < first.place.slot) {
            return Ok((parent, state));
        }
    }
    // The genesis has no block, so its state goes by another name.
    for file in list(&format!("{chain}/states")) {
        let state = read(&format!("{chain}/states/{file}"))?;
        if number_at(&state, 40) == Some(0) {
            return Ok((parent, state));
        }
    }
    Err("the state before the first block isn't there".to_string())
}

/// Whether nothing builds on a block, so that it isn't of the final chain once it is old.
fn is_lost(blocks: &[Block], block: &Block) -> bool {
    !blocks
        .iter()
        .any(|other| block_place(&other.ssz).is_some_and(|(_, parent)| parent == block.place.root))
}

fn compare(what: &str, slot: u64, there: Option<Vec<u8>>, wanted: &[u8]) -> Result<(), String> {
    match there {
        Some(bytes) if bytes == wanted => Ok(()),
        Some(_) => Err(format!("WRONG: the {what} of slot {slot} is another")),
        None => Err(format!("WRONG: the {what} of slot {slot} isn't there")),
    }
}

/// An envelope, whole or blinded, in the form in which it is there.
fn envelope_of(database: &Database, root: &Root, whole: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if let Some(there) = database.envelope(root)? {
        return Ok(Some(there));
    }
    let wanted = blind(0, *root, whole).content;
    // It stands for the whole one, and isn't compared as such if it's another.
    Ok(database.blinded(root)?.map(|there| match there == wanted {
        true => whole.to_vec(),
        false => there,
    }))
}

/// The same for a block.
fn block_of(database: &Database, root: &Root, whole: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if let Some(there) = database.block(root)? {
        return Ok(Some(there));
    }
    let wanted = blind_block(*root, whole).map(|record| record.content);
    Ok(database
        .blinded_block(root)?
        .map(|there| match Some(&there) == wanted.as_ref() {
            true => whole.to_vec(),
            false => there,
        }))
}

/// Compares a block and all that belongs to it with what the database has.
fn compare_block(database: &Database, block: &Block) -> Result<usize, String> {
    let Place { slot, root } = block.place;
    let there = block_of(database, &root, &block.ssz)?;
    compare("block", slot, there, &block.ssz)?;
    let mut count = 1;
    if let Some(envelope) = &block.envelope {
        let there = envelope_of(database, &root, envelope)?;
        compare("envelope", slot, there, envelope)?;
        count += 1;
    }
    for (column, ssz) in &block.columns {
        compare("column", slot, database.column(&root, *column)?, ssz)?;
        count += 1;
    }
    Ok(count)
}

/// What stands for a blinded envelope here. The first bytes of the whole one are enough, since
/// nothing here fills it again.
fn blind(slot: u64, root: Root, whole: &[u8]) -> Record {
    let size = whole.len().min(4096);
    Record::blinded(slot, root, whole, &whole[..size])
}

/// The same for a block. Its first bytes have its slot and its parent.
fn blind_block(root: Root, whole: &[u8]) -> Option<Record> {
    let size = whole.len().min(4096);
    Record::blinded_block(root, whole, &whole[..size])
}

/// Blinds all blocks so.
struct Short;

impl Blind for Short {
    fn blind(&mut self, blocks: &[Record]) -> Vec<Option<Record>> {
        let mut blinded = Vec::new();
        for block in blocks {
            blinded.push(blind_block(block.name.root, &block.content));
        }
        blinded
    }
}

/// Blinds the old envelopes, and puts old records into packs, as the threads of a node do it.
/// Blocks that are in packs are blinded there the next time. Gives how many packs were written.
fn tidy(database: &mut Database) -> Result<usize, String> {
    let files = database.files();
    let wholes = database.index().blindable(None, usize::MAX);
    let mut blinded = Vec::new();
    for name in &wholes {
        let whole = files.read(name)?.ok_or("an envelope can't be read")?;
        blinded.push(blind(name.slot, name.root, &whole.content));
    }
    files.write(&blinded)?;
    database.learn_records(&blinded);
    database.forget(&wholes);
    files.remove(&wholes)?;
    let mut packs = 0;
    for pack in database.index().packs_with_wholes(u64::MAX) {
        let names = files.pack(&pack, &[], &mut Short)?;
        database.learn_packed(&pack, &names, &[]);
        packs += 1;
    }
    for (pack, names) in database.index().packable(0, usize::MAX) {
        let names = files.pack(&pack, &names, &mut Whole)?;
        database.learn_packed(&pack, &names, &[]);
        packs += 1;
    }
    for (pack, names) in database.index().columns_packable(0, usize::MAX) {
        let (names, gone) = files.pack_columns(&pack, &names)?;
        database.learn_packed(&pack, &names, &gone);
        packs += 1;
    }
    Ok(packs)
}

fn run(chain: &str, folder: &str) -> Result<(), String> {
    let blocks = blocks_of(chain)?;
    let (first, state) = first_state(chain, &blocks)?;
    let network = root_at(&state, 8).ok_or("the first state is too short")?;
    let start = Instant::now();
    let restart = Database::open(folder, network)?;
    let mut database = restart.database;
    let opened = start.elapsed().as_millis();
    if !restart.broken.is_empty() {
        return Err(format!("WRONG: {} files are broken", restart.broken.len()));
    }
    let spec_epoch = |slot: u64| slot / 32;
    let checkpoint = |place: &Place| Checkpoint {
        epoch: spec_epoch(place.slot),
        root: place.root,
    };
    // The anchor's place among the blocks, if it's one of them.
    let mut anchor = None;
    let mut pointers = match restart.found {
        Some(found) => {
            if !found.is_whole {
                return Err("WRONG: a block is missing".to_string());
            }
            let place = found.pointers.anchor;
            anchor = blocks
                .iter()
                .position(|block| block.place.root == place.root);
            let wanted = match anchor.and_then(|i| blocks.get(i)) {
                Some(block) => read(block.state.as_ref().ok_or("the anchor has no state")?)?,
                None => state,
            };
            compare("state", place.slot, Some(found.state), &wanted)?;
            let mut count = 0;
            for block in &blocks {
                let Place { slot, root } = block.place;
                // Those before the anchor may be in packs. Of them, blocks and envelopes stay,
                // and columns until they are too old.
                if restart.blocks.contains(&block.place) && slot <= found.pointers.head.slot {
                    count += compare_block(&database, block)?;
                } else if slot < found.pointers.anchor.slot {
                    if database.slot_of_block(&root).is_none() && is_lost(&blocks, block) {
                        continue;
                    }
                    let mut old = block.clone();
                    old.columns
                        .retain(|(column, _)| database.index().column(&root, *column).is_some());
                    count += compare_block(&database, &old)?;
                }
            }
            say(&format!(
                "found {} after {opened} ms, {count} records are as they were",
                found.pointers.head.slot
            ))?;
            found.pointers
        }
        None => {
            let record = Record::state(first, state).ok_or("the first state is too short")?;
            let place = Place {
                slot: record.name.slot,
                root: first,
            };
            let start = Instant::now();
            // The anchor's block isn't among the saved ones. An empty one stands for it.
            let mut stand_in = vec![0; 148];
            stand_in.splice(..4, 100u32.to_le_bytes());
            stand_in.splice(100..108, place.slot.to_le_bytes());
            let block = Record::block(first, stand_in).ok_or("no block")?;
            database.save(&[record, block])?;
            let pointers = Pointers {
                network,
                anchor: place,
                head: place,
                justified: checkpoint(&place),
                finalized: checkpoint(&place),
            };
            database.point(pointers)?;
            say(&format!(
                "new: the first state took {} ms",
                start.elapsed().as_millis()
            ))?;
            pointers
        }
    };
    let from = pointers.head.slot;
    if blocks
        .last()
        .is_none_or(|last| last.place.slot < pointers.anchor.slot)
    {
        return Err("all blocks are before the anchor".to_string());
    }
    let start = Instant::now();
    let mut saved = 0;
    let mut lost = 0;
    let mut pruned = 0;
    let mut packed = 0;
    for (i, block) in blocks.iter().enumerate() {
        let Place { slot, root } = block.place;
        if slot <= from {
            continue;
        }
        let mut records =
            vec![Record::block(root, block.ssz.clone()).ok_or("a block is too short")?];
        if let Some(envelope) = &block.envelope {
            records.push(Record::envelope(slot, root, envelope.clone()));
        }
        if !block.columns.is_empty() {
            let columns = Record::columns(slot, root, block.columns.clone());
            records.push(columns.ok_or("the columns can't all be of one block")?);
        }
        saved += records.len();
        database.save(&records)?;
        let Some(path) = database.index().chain(&pointers.anchor.root, &root) else {
            // It builds on a block that isn't there, or on one before the anchor.
            lost += 1;
            continue;
        };
        pointers.head = block.place;
        // Something far enough back becomes final, if its state was saved.
        let mut moved = false;
        if let Some(place) = path.get(DISTANCE) {
            let next = blocks[..i].iter().position(|block| block.place == *place);
            let is_far = match (next, anchor) {
                (Some(next), Some(anchor)) => next >= anchor + DISTANCE,
                (next, _) => next.is_some(),
            };
            if let Some(final_block) = next.and_then(|next| blocks.get(next)) {
                if let (true, Some(file)) = (is_far, &final_block.state) {
                    let state = Record::state(place.root, read(file)?).ok_or("a bad state")?;
                    pointers.anchor = Place {
                        slot: state.name.slot,
                        root: place.root,
                    };
                    database.save(&[state])?;
                    anchor = next;
                    moved = true;
                }
            }
        }
        pointers.finalized = checkpoint(&pointers.anchor);
        pointers.justified = pointers.finalized;
        database.point(pointers)?;
        say(&format!("done {slot}"))?;
        if moved {
            pruned += database.prune(&Keep {
                blocks_from: 0,
                columns_from: u64::MAX,
                periods_from: u64::MAX,
            })?;
            packed += tidy(&mut database)?;
        }
    }
    let time = start.elapsed().as_millis();
    say(&format!(
        "finished: {saved} records in {time} ms, {lost} blocks without a parent, {pruned} files pruned, \
         {packed} packs written"
    ))
}

fn main() -> ExitCode {
    let mut arguments = env::args().skip(1);
    let (Some(chain), Some(folder)) = (arguments.next(), arguments.next()) else {
        let _ = stderr().write_all(b"usage: store_check CHAIN FOLDER\n");
        return ExitCode::FAILURE;
    };
    match run(&chain, &folder) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::FAILURE
        }
    }
}
