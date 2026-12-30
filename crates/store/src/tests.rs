// A disk that can crash at any moment, and what has to be there afterwards.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

const NETWORK: Root = [9; 32];

/// Numbers that look random, and are the same in each run.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ x >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ x >> 31
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

#[derive(Clone, Default)]
struct File {
    bytes: Vec<u8>,
    is_synced: bool,
}

/// A change to a folder's names that may not have reached the disk.
#[derive(Clone)]
enum Change {
    Set(String, usize),
    Move(String, String, usize),
    Remove(String),
}

fn change(names: &mut BTreeMap<String, usize>, change: &Change) {
    match change {
        Change::Set(name, file) => {
            names.insert(name.clone(), *file);
        }
        Change::Move(from, to, file) => {
            names.remove(from);
            names.insert(to.clone(), *file);
        }
        Change::Remove(name) => {
            names.remove(name);
        }
    }
}

fn folder_of(path: &str) -> &str {
    path.split_once('/').unwrap().0
}

/// How much of what wasn't synced a crash takes with it.
#[derive(Clone, Copy, PartialEq)]
enum Loss {
    Everything,
    Nothing,
    /// The names are there, and the bytes aren't.
    Bytes,
    Random,
}

#[derive(Clone, Default)]
struct Disk {
    files: Vec<File>,
    /// What a program sees.
    names: BTreeMap<String, usize>,
    /// What is on the disk for sure, and what may be.
    synced: BTreeMap<String, usize>,
    changes: Vec<Change>,
    /// Whether a start leaves out the syncs of `opening`, as a control.
    skips_opening: bool,
}

impl Disk {
    fn note(&mut self, made: Change) {
        change(&mut self.names, &made);
        self.changes.push(made);
    }

    fn perform(&mut self, action: &Action) {
        match action {
            Action::Create { path, bytes } => {
                self.files.push(File {
                    bytes: bytes.clone(),
                    is_synced: false,
                });
                self.note(Change::Set(path.clone(), self.files.len() - 1));
            }
            Action::Sync { path } => {
                let file = self.names[path];
                self.files[file].is_synced = true;
            }
            Action::Rename { from, to } => {
                assert_eq!(folder_of(from), folder_of(to));
                self.note(Change::Move(from.clone(), to.clone(), self.names[from]));
            }
            Action::SyncFolder { path } => {
                for made in std::mem::take(&mut self.changes) {
                    let name = match &made {
                        Change::Set(name, _) | Change::Move(name, _, _) | Change::Remove(name) => {
                            name
                        }
                    };
                    if folder_of(name) == path {
                        change(&mut self.synced, &made);
                    } else {
                        self.changes.push(made);
                    }
                }
            }
            Action::Remove { path } => {
                if self.names.contains_key(path) {
                    self.note(Change::Remove(path.clone()));
                }
            }
        }
    }

    /// The power fails, maybe while `during` is done. What wasn't synced may be lost, all
    /// of it or some, in any order.
    fn crash(&mut self, during: Option<&Action>, loss: Loss, noise: &mut Noise) {
        if let Some(action) = during {
            self.perform_part(action, noise);
        }
        for made in std::mem::take(&mut self.changes) {
            let stays = match loss {
                Loss::Everything => false,
                Loss::Nothing | Loss::Bytes => true,
                Loss::Random => noise.below(2) == 0,
            };
            if stays {
                change(&mut self.synced, &made);
            }
        }
        for file in &mut self.files {
            if file.is_synced {
                continue;
            }
            let size = file.bytes.len();
            match loss {
                Loss::Nothing => {}
                Loss::Everything => file.bytes.clear(),
                Loss::Bytes => file.bytes = vec![0; size],
                Loss::Random => match noise.below(4) {
                    0 => file.bytes.clear(),
                    1 => file.bytes.truncate(noise.below(size + 1)),
                    2 => {
                        let from = noise.below(size + 1);
                        file.bytes[from..].fill(0);
                    }
                    _ => {}
                },
            }
            file.is_synced = true;
        }
        self.names = self.synced.clone();
    }

    /// The start of an action. Only writing bytes has one.
    fn perform_part(&mut self, action: &Action, noise: &mut Noise) {
        if let Action::Create { path, bytes } = action {
            self.perform(&Action::Create {
                path: path.clone(),
                bytes: bytes[..noise.below(bytes.len() + 1)].to_vec(),
            });
        }
    }

    fn read(&self, name: &Name) -> Option<Vec<u8>> {
        let file = *self.names.get(&name.path())?;
        Some(self.files[file].bytes.clone())
    }

    fn list(&mut self) -> Vec<Name> {
        let mut names = Vec::new();
        let mut unfinished = Vec::new();
        for path in self.names.keys() {
            let (folder, file) = path.split_once('/').unwrap();
            if is_unfinished(file) {
                unfinished.push(Action::Remove { path: path.clone() });
            } else {
                names.push(Name::read(folder, file).unwrap());
            }
        }
        for action in unfinished {
            self.perform(&action);
        }
        names
    }

    fn recover(&mut self) -> Recovered {
        // As `Folder::open` does.
        if !self.skips_opening {
            for action in opening(&FOLDERS) {
                self.perform(&action);
            }
        }
        let mut recovery = Recovery::new(NETWORK, &self.list());
        while let Some(name) = recovery.next() {
            recovery.take(self.read(&name));
        }
        let mut recovered = recovery.finish();
        // As `Database` does it, with the start of each pack.
        for pack in recovered.index.packs() {
            let bytes = self.read(&pack).unwrap();
            let names = match pack.kind {
                Kind::ColumnPack => column_table_of(&pack, &bytes).map(|table| table.names()),
                _ => table_of(&pack, &bytes).map(|table| table.names()),
            };
            match names {
                Some(names) => recovered.index.add_packed(&pack, &names),
                None => recovered.broken.push(pack),
            }
        }
        recovered
    }
}

/// The table of a pack, from the first bytes of its file.
fn table_of(pack: &Name, bytes: &[u8]) -> Option<Pack> {
    let end = Pack::table_end(bytes.get(..Pack::START as usize)?)?;
    Pack::read(pack, bytes.get(..end as usize)?).ok()
}

fn column_table_of(pack: &Name, bytes: &[u8]) -> Option<ColumnPack> {
    let end = ColumnPack::table_end(bytes.get(..ColumnPack::START as usize)?)?;
    ColumnPack::read(pack, bytes.get(..end as usize)?).ok()
}

/// A column from a pack, with only the rows of its block, as `Database` reads it.
fn one_packed_column(pack: &Name, bytes: &[u8], block: &Root, column: u64) -> Option<Vec<u8>> {
    let section = column_table_of(pack, bytes)?.section(block)?;
    let (offset, size) = section.rows();
    let rows = bytes.get(offset as usize..(offset + size) as usize)?;
    let part = section.find(rows, column)?;
    let packed = bytes.get(part.offset as usize..part.offset.checked_add(part.size)? as usize)?;
    part.is_whole(packed)
        .then(|| unpack_column(packed).unwrap())
}

/// The records of a pack that was read whole.
fn records_in(pack: &Record) -> Result<Vec<Record>, Fault> {
    let table = Pack::of(pack)?;
    let mut records = Vec::new();
    for group in 0..table.groups() {
        records.extend(table.records_in(group, &pack.content)?);
    }
    Ok(records)
}

/// A pack of all these records, if there can be one.
fn pack_of(number: u64, records: Vec<Record>) -> Option<Record> {
    let mut maker = Maker::new(number);
    for record in records {
        if !maker.add(record) {
            return None;
        }
    }
    maker.finish()
}

/// What stands for a block without its transactions here: its first bytes.
fn blinded_block_of(block: &Record) -> Record {
    let size = block.content.len().min(150);
    Record::blinded_block(block.name.root, &block.content, &block.content[..size]).unwrap()
}

/// A record from a pack, with only the group that it is in, as `Database` reads it.
fn one_packed(pack: &Name, bytes: &[u8], name: &Name) -> Option<Record> {
    let table = table_of(pack, bytes)?;
    let group = table.group_of(name)?;
    let (offset, size) = table.place(group)?;
    let group_bytes = bytes.get(offset as usize..(offset + size) as usize)?;
    table.record(name, &table.open(group, group_bytes).ok()?)
}

fn root_of(seed: u64) -> Root {
    hashes::sha256(&seed.to_le_bytes())
}

/// The start of a signed block is all that the store looks at.
fn block_ssz(slot: u64, parent: &Root, size: usize) -> Vec<u8> {
    signed_ssz(96, slot, parent, size)
}

/// A signed block, whose signature has so many bytes.
fn signed_ssz(signature: usize, slot: u64, parent: &Root, size: usize) -> Vec<u8> {
    let mut ssz = (4 + signature as u32).to_le_bytes().to_vec();
    ssz.resize(4 + signature, 1);
    ssz.extend_from_slice(&slot.to_le_bytes());
    ssz.extend_from_slice(&[2; 8]);
    ssz.extend_from_slice(parent);
    ssz.resize(ssz.len() + size, slot as u8);
    ssz
}

fn state_ssz(network: &Root, slot: u64) -> Vec<u8> {
    let mut ssz = vec![3; 8];
    ssz.extend_from_slice(network);
    ssz.extend_from_slice(&slot.to_le_bytes());
    ssz.resize(300, slot as u8);
    ssz
}

/// What a node does with its database, in the order in which it does it.
enum Deed {
    Save(Vec<Record>),
    /// Saves the records of several jobs at once.
    Together(Vec<Vec<Record>>),
    Point(Pointers),
    Prune(Keep),
    /// Blinds at most so many envelopes that may be: writes the blinded ones, and then removes
    /// the whole ones.
    Blind(usize),
}

/// What the blinded envelope of an envelope of `deeds` is.
fn blinded_of(name: &Name) -> Record {
    let whole = vec![name.slot as u8; 30];
    Record::blinded(name.slot, name.root, &whole, &whole[..10])
}

/// A chain with a fork every few slots, whose anchor moves every 8 slots.
fn deeds(slots: u64, keep: &Keep) -> Vec<Deed> {
    let mut deeds = Vec::new();
    let mut chain = vec![Place {
        slot: 0,
        root: root_of(0),
    }];
    let mut anchor = chain[0];
    let genesis = Record::state(anchor.root, state_ssz(&NETWORK, 0)).unwrap();
    deeds.push(Deed::Save(vec![genesis]));
    let checkpoint = |place: &Place| Checkpoint {
        epoch: place.slot / 4,
        root: place.root,
    };
    deeds.push(Deed::Point(Pointers {
        network: NETWORK,
        anchor,
        head: anchor,
        justified: checkpoint(&anchor),
        finalized: checkpoint(&anchor),
    }));
    for slot in 1..=slots {
        if slot % 7 == 3 {
            // Nobody proposed.
            continue;
        }
        let parent = chain[chain.len() - 1];
        let root = root_of(slot);
        let mut records =
            vec![Record::block(root, block_ssz(slot, &parent.root, 40 + slot as usize)).unwrap()];
        if slot % 5 == 0 && chain.len() > 2 {
            let other = chain[chain.len() - 2].root;
            let lost = root_of(1000 + slot);
            records.push(Record::block(lost, block_ssz(slot, &other, 9)).unwrap());
            records.push(Record::column(slot, lost, 5, vec![5; 20]));
        }
        records.push(Record::envelope(slot, root, vec![slot as u8; 30]));
        // Older versions gave each column a file.
        if slot % 2 == 0 {
            let columns = vec![(17, vec![slot as u8; 50]), (3, vec![slot as u8; 40])];
            records.push(Record::columns(slot, root, columns).unwrap());
        } else {
            records.push(Record::column(slot, root, 17, vec![slot as u8; 50]));
        }
        if slot % 6 == 0 {
            records.push(Record::keys(
                10_000 + slot,
                &[([slot as u8; 48], [slot as u8; 96])],
            ));
        }
        deeds.push(Deed::Save(records));
        chain.push(Place { slot, root });
        let final_place = chain[chain.len().saturating_sub(6)];
        if final_place.slot >= anchor.slot + 8 {
            anchor = final_place;
            let state = Record::state(anchor.root, state_ssz(&NETWORK, anchor.slot)).unwrap();
            deeds.push(Deed::Save(vec![state]));
        }
        let pointers = Pointers {
            network: NETWORK,
            anchor,
            head: chain[chain.len() - 1],
            justified: checkpoint(&chain[chain.len().saturating_sub(3)]),
            finalized: checkpoint(&final_place),
        };
        deeds.push(Deed::Point(pointers));
        if slot % 4 == 0 {
            deeds.push(Deed::Prune(*keep));
        }
    }
    deeds
}

/// The same deeds as a node does them that catches up, or whose disk is slow: what is to be
/// saved piles up, and is then saved together, with only the last pointers after it.
fn together(deeds: Vec<Deed>) -> Vec<Deed> {
    let mut all = Vec::new();
    let mut jobs = Vec::new();
    let mut points = 0;
    for deed in deeds {
        match deed {
            Deed::Save(records) => jobs.push(records),
            Deed::Point(_) => {
                points += 1;
                if points == 1 || points % 5 == 0 {
                    all.push(Deed::Together(std::mem::take(&mut jobs)));
                    all.push(deed);
                }
            }
            Deed::Prune(_) if jobs.is_empty() => all.push(deed),
            Deed::Prune(_) | Deed::Blind(_) | Deed::Together(_) => {}
        }
    }
    all
}

/// The actions of a deed, what it writes, and what it removes.
fn deed_actions(index: &Index, deed: &Deed) -> (Vec<Action>, Vec<Record>, Vec<Name>) {
    match deed {
        Deed::Save(records) => (writes(records), records.clone(), Vec::new()),
        Deed::Together(jobs) => {
            let slices: Vec<&[Record]> = jobs.iter().map(|job| &job[..]).collect();
            (writes_together(&slices), jobs.concat(), Vec::new())
        }
        Deed::Point(pointers) => {
            let record = index.point(*pointers).unwrap();
            (writes(std::slice::from_ref(&record)), vec![record], vec![])
        }
        Deed::Prune(keep) => {
            let names = index.prunable(keep);
            (removals(&names), Vec::new(), names)
        }
        Deed::Blind(most) => {
            let wholes = index.blindable(None, *most);
            let blinded: Vec<Record> = wholes.iter().map(blinded_of).collect();
            let mut actions = writes(&blinded);
            actions.extend(removals(&wholes));
            (actions, blinded, wholes)
        }
    }
}

/// All actions of the deeds, each with the last pointers that were done before it.
fn actions_of(deeds: &[Deed]) -> Vec<(Action, Option<Pointers>)> {
    actions_with(deeds, None)
}

/// The same for a node that keeps an archive with windows of so many slots.
fn actions_with(deeds: &[Deed], archive: Option<u64>) -> Vec<(Action, Option<Pointers>)> {
    let mut index = Index::new();
    if let Some(window) = archive {
        index.keep_archive(window);
    }
    let mut all = Vec::new();
    let mut last = None;
    for deed in deeds {
        let (actions, records, names) = deed_actions(&index, deed);
        for action in actions {
            all.push((action, last));
        }
        for record in &records {
            index.add_record(record);
        }
        index.remove_all(&names);
        if let Deed::Point(pointers) = deed {
            last = Some(*pointers);
        }
    }
    all
}

/// Everything that was ever written, by its path.
fn written(deeds: &[Deed]) -> BTreeMap<String, Record> {
    let mut all = BTreeMap::new();
    for deed in deeds {
        let records = match deed {
            Deed::Save(records) => records.clone(),
            Deed::Together(jobs) => jobs.concat(),
            Deed::Point(_) | Deed::Prune(_) | Deed::Blind(_) => Vec::new(),
        };
        for record in records {
            all.insert(record.name.path(), record);
        }
    }
    all
}

/// What has to hold after a crash. `least` are the last pointers that were done before it.
fn check(
    disk: &mut Disk,
    least: &Option<Pointers>,
    written: &BTreeMap<String, Record>,
) -> Result<(), String> {
    let recovered = disk.recover();
    if !recovered.broken.is_empty() {
        return Err(format!("{:?} are broken", recovered.broken));
    }
    let Some(least) = least else {
        return Ok(());
    };
    let Some(found) = recovered.found else {
        return Err("nothing was found".to_string());
    };
    if !found.is_whole {
        return Err("a block is missing".to_string());
    }
    let pointers = found.pointers;
    if pointers.head.slot < least.head.slot || pointers.anchor.slot < least.anchor.slot {
        return Err("older pointers came back".to_string());
    }
    if found.state != state_ssz(&NETWORK, pointers.anchor.slot) {
        return Err("another state came back".to_string());
    }
    let index = &recovered.index;
    let chain = index.chain(&pointers.anchor.root, &pointers.head.root);
    for place in chain.unwrap() {
        for name in [
            index.block(&place.root),
            index.envelope(&place.root),
            index.column(&place.root, 17),
        ] {
            let name = name.ok_or("a part of a block is missing")?;
            let record = Record::read(&name, disk.read(&name).unwrap());
            if record.as_ref() != Ok(&written[&name.path()]) {
                return Err(format!("{} came back wrong", name.path()));
            }
        }
        if !recovered.blocks.contains(&place) {
            return Err("fork choice wouldn't get a block".to_string());
        }
    }
    Ok(())
}

const NOTHING_MORE: Keep = Keep {
    blocks_from: u64::MAX,
    columns_from: u64::MAX,
    periods_from: u64::MAX,
};

/// Crashes before, during and after each action, and gives how often that was, and what
/// went wrong.
fn crash_everywhere(deeds: &[Deed], keeps: impl Fn(&Action) -> bool) -> (usize, Vec<String>) {
    let written = written(deeds);
    let mut actions = actions_of(deeds);
    actions.retain(|(action, _)| keeps(action));
    let mut noise = Noise(1);
    let mut disk = Disk::default();
    let mut crashes = 0;
    let mut wrong = Vec::new();
    for (action, least) in &actions {
        for during in [None, Some(action)] {
            for loss in [Loss::Everything, Loss::Nothing, Loss::Bytes]
                .into_iter()
                .chain([Loss::Random; 8])
            {
                let mut copy = disk.clone();
                copy.crash(during, loss, &mut noise);
                crashes += 1;
                if let Err(error) = check(&mut copy, least, &written) {
                    wrong.push(error);
                }
            }
        }
        disk.perform(action);
    }
    (crashes, wrong)
}

#[test]
fn a_crash_at_any_step_loses_nothing_that_was_done() {
    for keep in [
        NOTHING_MORE,
        Keep {
            blocks_from: 0,
            columns_from: 20,
            periods_from: 0,
        },
    ] {
        let (crashes, wrong) = crash_everywhere(&deeds(48, &keep), |_| true);
        assert!(
            wrong.is_empty(),
            "{} of {crashes}: {}",
            wrong.len(),
            wrong[0]
        );
        assert!(crashes > 5_000, "only {crashes}");
        println!("{crashes} crashes");
    }
}

#[test]
fn a_crash_while_much_is_saved_together_loses_nothing_that_was_done() {
    let keep = Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    };
    let deeds = together(deeds(60, &keep));
    let most = deeds.iter().map(|deed| match deed {
        Deed::Together(jobs) => jobs.len(),
        _ => 0,
    });
    assert!(most.max() >= Some(5));
    assert!(deeds.iter().any(|deed| matches!(deed, Deed::Prune(_))));
    let (crashes, wrong) = crash_everywhere(&deeds, |_| true);
    assert!(
        wrong.is_empty(),
        "{} of {crashes}: {}",
        wrong.len(),
        wrong[0]
    );
    assert!(crashes > 5_000, "only {crashes}");
    // Each folder is synced once for all jobs of a group.
    let mut synced = Vec::new();
    for (action, _) in actions_of(&deeds[2..3]) {
        if let Action::SyncFolder { path } = action {
            assert!(!synced.contains(&path));
            synced.push(path);
        }
    }
    assert!(synced.len() >= 3);
    for left_out in [false, true] {
        let (_, wrong) = crash_everywhere(&deeds, |action| match action {
            Action::Sync { .. } => left_out,
            Action::SyncFolder { .. } => !left_out,
            _ => true,
        });
        assert!(!wrong.is_empty());
    }
}

/// The disk above has to notice if a step is left out, or it would show nothing.
#[test]
fn leaving_out_a_sync_is_noticed() {
    let deeds = deeds(30, &NOTHING_MORE);
    let without_files = crash_everywhere(&deeds, |action| !matches!(action, Action::Sync { .. }));
    assert!(!without_files.1.is_empty());
    let without_folders = crash_everywhere(&deeds, |action| {
        !matches!(action, Action::SyncFolder { .. })
    });
    assert!(!without_folders.1.is_empty());
}

/// Pointers before what they point to are refused, and would be a mistake.
#[test]
fn data_comes_before_pointers() {
    let mut deeds = deeds(15, &NOTHING_MORE);
    let mut index = Index::new();
    for deed in &deeds[..4] {
        match deed {
            Deed::Save(records) => records.iter().for_each(|record| index.add_record(record)),
            Deed::Point(pointers) => index.add_record(&index.point(*pointers).unwrap()),
            Deed::Together(_) | Deed::Prune(_) | Deed::Blind(_) => {}
        }
    }
    let Some(Deed::Point(last)) = deeds.pop() else {
        panic!("the last deed is no pointers");
    };
    assert_eq!(index.check(&last), Err(Missing::State));
    let known = index.pointers().last().unwrap().1;
    for (pointers, missing) in [
        (
            Pointers {
                head: last.head,
                ..known
            },
            Missing::Chain,
        ),
        (
            Pointers {
                justified: last.justified,
                ..known
            },
            Missing::Justified,
        ),
        (
            Pointers {
                finalized: last.finalized,
                ..known
            },
            Missing::Finalized,
        ),
    ] {
        assert_eq!(index.check(&pointers), Err(missing));
    }
    // A state without its block isn't enough, except for the genesis.
    let place = Place {
        slot: 40,
        root: root_of(40),
    };
    index.add(&Name::of_block(Kind::State, place.slot, place.root));
    let alone = Pointers {
        anchor: place,
        head: place,
        ..known
    };
    assert_eq!(index.check(&alone), Err(Missing::AnchorBlock));
}

/// Goes on after each crash with what came back, thousands of times.
#[test]
fn a_node_that_crashes_again_and_again_gets_on() {
    let deeds = deeds(400, &NOTHING_MORE);
    let written = written(&deeds);
    let mut noise = Noise(7);
    let mut disk = Disk::default();
    let mut index = Index::new();
    let mut least = None;
    let mut crashes = 0;
    let mut place = 0;
    while place < deeds.len() {
        let (actions, records, names) = deed_actions(&index, &deeds[place]);
        // Often enough that many crashes come soon after one another.
        let stop = noise.below(actions.len() * 3 / 2 + 1);
        for action in actions.iter().take(stop) {
            disk.perform(action);
        }
        if stop < actions.len() {
            let loss = [Loss::Everything, Loss::Nothing, Loss::Bytes, Loss::Random][noise.below(4)];
            disk.crash(Some(&actions[stop]), loss, &mut noise);
            crashes += 1;
            check(&mut disk, &least, &written).unwrap();
            // It does again what came after the head that it finds.
            let recovered = disk.recover();
            index = recovered.index;
            let head = recovered.found.map(|found| found.pointers);
            place = match head {
                Some(head) => {
                    1 + deeds
                        .iter()
                        .position(|deed| matches!(deed, Deed::Point(p) if *p == head))
                        .unwrap()
                }
                None => 0,
            };
            least = head;
            continue;
        }
        records.iter().for_each(|record| index.add_record(record));
        index.remove_all(&names);
        if let Deed::Point(pointers) = &deeds[place] {
            least = Some(*pointers);
        }
        place += 1;
    }
    println!("{crashes} crashes");
    assert!(crashes > 500, "only {crashes}");
    // Nothing piles up: the last pointers, one state before, and their blocks.
    let left: BTreeSet<String> = disk.names.keys().cloned().collect();
    let count = |folder: &str| left.iter().filter(|path| folder_of(path) == folder).count();
    assert!(count("pointers") <= 4 && count("states") <= 3 && count("blocks") < 60);
}

/// Does all deeds, and gives the disk.
fn done(deeds: &[Deed]) -> Disk {
    let mut disk = Disk::default();
    for (action, _) in actions_of(deeds) {
        disk.perform(&action);
    }
    disk
}

fn damage(disk: &mut Disk, name: &Name) {
    let file = disk.names[&name.path()];
    let last = disk.files[file].bytes.len() - 1;
    disk.files[file].bytes[last] ^= 1;
}

#[test]
fn a_damaged_file_leads_to_the_next_best() {
    let disk = done(&deeds(50, &NOTHING_MORE));
    let whole = disk.clone().recover();
    let newest = whole.found.unwrap().pointers;
    let sets = whole.index.pointers().to_vec();
    assert_eq!(sets[sets.len() - 2].1.anchor, newest.anchor);

    // The newest pointers: those before them, with the same anchor.
    let mut copy = disk.clone();
    let name = Name::numbered(Kind::Pointers, sets[sets.len() - 1].0);
    damage(&mut copy, &name);
    let recovered = copy.recover();
    let found = recovered.found.unwrap();
    assert!(found.is_whole && found.pointers.anchor == newest.anchor);
    assert!(found.pointers.head.slot < newest.head.slot);
    assert_eq!(recovered.broken, [name]);
    // New ones get a higher number than any before, and pruning removes the bad file.
    assert_eq!(recovered.index.next_number(), whole.index.next_number());
    assert!(recovered.index.prunable(&NOTHING_MORE).contains(&name));

    // The newest state: the anchor before, with all blocks up to its head.
    let mut copy = disk.clone();
    let anchor = newest.anchor;
    damage(
        &mut copy,
        &Name::of_block(Kind::State, anchor.slot, anchor.root),
    );
    let found = copy.recover().found.unwrap();
    assert!(found.is_whole && found.pointers.anchor.slot < anchor.slot);

    // The head: the pointers before it are still whole.
    let mut copy = disk.clone();
    damage(&mut copy, &whole.index.block(&newest.head.root).unwrap());
    let found = copy.recover().found.unwrap();
    assert!(found.is_whole && found.pointers.head.slot < newest.head.slot);

    // A block that all newer sets need: the older set has a head before it.
    let first = whole.blocks.iter().find(|place| place.slot > anchor.slot);
    let mut copy = disk.clone();
    damage(&mut copy, &whole.index.block(&first.unwrap().root).unwrap());
    let recovered = copy.recover();
    assert_eq!(recovered.broken.len(), 1);
    assert!(recovered.found.is_some());

    // All blocks: a state is still there.
    let mut copy = disk.clone();
    for place in &whole.blocks {
        damage(&mut copy, &whole.index.block(&place.root).unwrap());
    }
    let found = copy.recover().found.unwrap();
    assert!(!found.is_whole && found.pointers == newest);

    // All states: nothing is.
    let mut copy = disk.clone();
    for (_, pointers) in &sets {
        let state = Name::of_block(Kind::State, pointers.anchor.slot, pointers.anchor.root);
        if copy.recover().index.has_state(&pointers.anchor) {
            damage(&mut copy, &state);
        }
    }
    assert!(copy.recover().found.is_none());
}

#[test]
fn another_network_is_refused() {
    let mut disk = done(&deeds(9, &NOTHING_MORE));
    let mut recovery = Recovery::new([8; 32], &disk.list());
    while let Some(name) = recovery.next() {
        recovery.take(disk.read(&name));
    }
    let recovered = recovery.finish();
    assert!(recovered.is_foreign && recovered.found.is_none());
}

#[test]
fn pruning_keeps_what_is_asked_for() {
    let blocks_of = |keep: &Keep| {
        let mut disk = done(&deeds(56, keep));
        let index = disk.recover().index;
        let newest = index.pointers().last().unwrap().1;
        (index, newest)
    };
    let (index, newest) = blocks_of(&NOTHING_MORE);
    let left = index.blocks_between(0, u64::MAX);
    assert_eq!(Index::new().oldest_block(), None);
    assert_eq!(index.oldest_block().unwrap().slot, left[0].slot);
    assert!(left[0].slot > 0 && left[0].slot <= newest.anchor.slot);
    // One state for the newest anchor, and one for that before.
    assert_eq!(index.pointers().len(), 3);

    let (index, newest) = blocks_of(&Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    });
    let final_slot = index.block(&newest.finalized.root).unwrap().slot;
    for slot in 1..=56 {
        let root = root_of(slot);
        let is_there = slot % 7 != 3;
        assert_eq!(index.block(&root).is_some(), is_there);
        assert_eq!(index.envelope(&root).is_some(), is_there);
        assert_eq!(index.column(&root, 17).is_some(), is_there && slot >= 20);
        // Blocks that lost to a fork go as soon as a later one is final.
        let lost = index.block(&root_of(1000 + slot));
        if slot <= final_slot {
            assert_eq!(lost, None);
        }
    }
    // The last one may still win.
    assert!(index.block(&root_of(1055)).is_some());
}

#[test]
fn records_come_back_and_changes_are_noticed() {
    let record = Record::block([4; 32], block_ssz(77, &[5; 32], 60)).unwrap();
    assert_eq!((record.name.slot, record.parent), (77, [5; 32]));
    each_change_is_noticed(&record);
    let diff = Record::diff(78, [6; 32], vec![7; 90]);
    assert_eq!(diff.name, Name::of_block(Kind::Diff, 78, [6; 32]));
    each_change_is_noticed(&diff);
    let other = Name::of_block(Kind::State, 78, [6; 32]);
    assert_eq!(Record::read(&other, diff.to_bytes()), Err(Fault::Name));
    // From Izar on, a signature is longer.
    let izar = signed_ssz(2264, 78, &[6; 32], 60);
    assert_eq!(block_place(&izar), Some((78, [6; 32])));
    let record = Record::block([4; 32], izar).unwrap();
    assert_eq!((record.name.slot, record.parent), (78, [6; 32]));
    let mut short = block_ssz(77, &[5; 32], 0);
    short.pop();
    assert_eq!(Record::block([4; 32], short), None);
    assert_eq!(block_place(&[255; 200]), None);
    assert_eq!(block_place(&[0; 3]), None);

    let pairs: Vec<KeyPair> = (0..5).map(|i| ([i; 48], [i + 1; 96])).collect();
    assert_eq!(Record::keys(3, &pairs).pairs(), pairs);
}

/// Every bit that is flipped, and every byte that is cut off or added, makes a record
/// one that can't be read.
fn each_change_is_noticed(record: &Record) {
    let bytes = record.to_bytes();
    assert_eq!(
        Record::read(&record.name, bytes.clone()),
        Ok(record.clone())
    );
    for bit in 0..bytes.len() * 8 {
        let mut changed = bytes.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(Record::read(&record.name, changed).is_err(), "bit {bit}");
    }
    for size in 0..bytes.len() {
        let cut = bytes[..size].to_vec();
        assert_eq!(Record::read(&record.name, cut), Err(Fault::Length));
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Record::read(&record.name, longer), Err(Fault::Length));
    let mut other = record.name;
    other.slot += 1;
    assert_eq!(Record::read(&other, bytes), Err(Fault::Name));
}

/// Takes one column out of a file, as `Database` does it.
fn one_column(name: &Name, bytes: &[u8], column: u64) -> Option<Vec<u8>> {
    let start = bytes.get(..Part::start(name) as usize)?;
    let part = Part::find(name, start, column).ok()?;
    let bytes = bytes.get(part.offset as usize..(part.offset + part.size) as usize)?;
    part.is_whole(bytes).then(|| bytes.to_vec())
}

#[test]
fn each_column_can_be_read_without_the_others() {
    let root = root_of(6);
    let columns = vec![
        (127, vec![7; 9]),
        (0, vec![1; 12]),
        (64, Vec::new()),
        (63, vec![3; 11]),
    ];
    let record = Record::columns(77, root, columns.clone()).unwrap();
    let name = record.name;
    assert_eq!(name.columns, 1 | 1 << 63 | 1 << 64 | 1 << 127);
    let bytes = record.to_bytes();
    assert_eq!(Record::read(&name, bytes.clone()), Ok(record));
    for (column, ssz) in &columns {
        assert_eq!(one_column(&name, &bytes, *column).as_ref(), Some(ssz));
    }
    for column in [1, 62, 128, 192, u64::MAX] {
        assert_eq!(one_column(&name, &bytes, column), None);
    }

    // A changed bit spoils the column that it is in, and no other one gets wrong bytes. In the
    // file's head and its table, it spoils all.
    let start = Part::start(&name) as usize;
    for bit in 0..bytes.len() * 8 {
        let mut changed = bytes.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(Record::read(&name, changed.clone()).is_err(), "bit {bit}");
        let mut spoiled = 0;
        for (column, ssz) in &columns {
            match one_column(&name, &changed, *column) {
                Some(found) => assert_eq!(found, *ssz, "bit {bit}"),
                None => spoiled += 1,
            }
        }
        let wanted = if bit / 8 < start { 4 } else { 1 };
        assert_eq!(spoiled, wanted, "bit {bit}");
    }
    for size in 0..bytes.len() {
        let cut = bytes[..size].to_vec();
        assert_eq!(Record::read(&name, cut), Err(Fault::Length));
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Record::read(&name, longer), Err(Fault::Length));
    for other in [
        Name::of_columns(78, root, name.columns),
        Name::of_columns(77, root_of(7), name.columns),
        Name::of_columns(77, root, name.columns ^ 2),
        Name::of_columns(77, root, name.columns ^ 1),
    ] {
        assert!(Record::read(&other, bytes.clone()).is_err());
        assert_eq!(one_column(&other, &bytes, 127), None);
    }

    for wrong in [vec![], vec![128], vec![u64::MAX, 1], vec![5, 6, 5]] {
        let columns = wrong.iter().map(|column| (*column, vec![1])).collect();
        assert_eq!(Record::columns(77, root, columns), None, "{wrong:?}");
    }
}

#[test]
fn the_index_knows_the_columns_of_all_files() {
    let (root, other) = (root_of(1), root_of(2));
    let mut index = Index::new();
    index.add(&Name::of_column(5, root, 9));
    let first = Name::of_columns(5, root, 0b110);
    let second = Name::of_columns(5, root, 1 << 100);
    for name in [first, second, first, Name::of_columns(6, other, 0b1)] {
        index.add(&name);
    }
    assert_eq!(
        index.columns(&root, &[0, 1, 2, 9, 100, 128, 129]),
        [1, 2, 9, 100]
    );
    assert_eq!(index.column(&root, 2), Some(first));
    assert_eq!(index.column(&root, 100), Some(second));
    assert_eq!(index.column(&root, 9), Some(Name::of_column(5, root, 9)));
    index.remove(&first);
    assert_eq!(index.columns(&root, &[1, 2, 9, 100]), [9, 100]);
    index.remove(&second);
    assert_eq!(index.columns(&root, &[1, 2, 9, 100]), [9]);
    assert_eq!(index.columns(&other, &[0, 1]), [0]);
}

#[test]
fn only_the_names_that_it_writes_are_names() {
    let mut noise = Noise(3);
    for number in [0, 1, 999, 1000, u64::MAX] {
        let root = root_of(noise.next());
        for name in [
            Name::of_block(Kind::State, number, root),
            Name::of_block(Kind::Block, number, root),
            Name::of_block(Kind::Envelope, number, root),
            Name::of_column(number, root, number),
            Name::of_blob(number, root, number),
            Name::of_columns(number, root, noise.next() as u128 * noise.next() as u128),
            Name::numbered(Kind::Pointers, number),
            Name::numbered(Kind::Keys, number),
            Name::numbered(Kind::History, number),
            Name::of_block(Kind::Light, number, root),
            Name::numbered(Kind::Period, number),
            Name::of_block(Kind::Diff, number, root),
            Name::of_block(Kind::Blinded, number, root),
            Name::numbered(Kind::Pack, number),
            Name::of_slasher(Kind::Cells, number, noise.next()),
            Name::of_slasher(Kind::Votes, noise.next(), number),
            Name::numbered(Kind::Proposals, number),
            Name::numbered(Kind::Progress, number),
        ] {
            let path = name.path();
            let (folder, file) = path.split_once('/').unwrap();
            assert_eq!(Name::read(folder, file), Some(name));
            assert!(is_unfinished(&name.unfinished_path()));
            assert_eq!(Name::read(folder, &format!("{file}.part")), None);
            assert_eq!(Name::read(folder, &format!("0{file}")), None);
            assert_eq!(Name::read(folder, &file.to_uppercase()), None);
        }
    }
    for file in [
        "",
        ".",
        "..",
        "-.block",
        "1.pointers",
        "1-2-3-4.column",
        "1-2-3.columns",
        "é.keys",
        "1.cells",
        "1-2-3.votes",
    ] {
        for folder in FOLDERS.into_iter().chain(SLASHER_FOLDERS) {
            assert_eq!(Name::read(folder, file), None);
        }
    }
}

#[test]
fn an_era_file_comes_back() {
    let blocks: Vec<(u64, Vec<u8>)> = [64, 65, 70, 127]
        .map(|slot| (slot, vec![slot as u8; slot as usize]))
        .into();
    let mut items = Vec::new();
    for (slot, framed) in &blocks {
        items.push(era::Item {
            slot: *slot,
            framed,
        });
    }
    let group = era::Group {
        first_slot: 64,
        slots: 64,
        blocks: items,
        state: era::Item {
            slot: 128,
            framed: &[7; 99],
        },
    };
    let genesis = era::Group {
        first_slot: 0,
        slots: 0,
        blocks: Vec::new(),
        state: era::Item {
            slot: 0,
            framed: &[6; 50],
        },
    };
    let bytes = era::write(&group).unwrap();
    assert_eq!(era::read(&bytes).unwrap(), std::slice::from_ref(&group));
    // Files can be joined.
    let mut both = era::write(&genesis).unwrap();
    both.extend_from_slice(&bytes);
    assert_eq!(era::read(&both).unwrap(), [genesis, group.clone()]);
    for size in 1..bytes.len() {
        assert!(era::read(&bytes[..size]).is_err(), "{size}");
    }
    // Nothing that is changed can be read as something with other slots.
    for place in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[place] ^= 1;
        let _ = era::read(&changed);
    }
    let mut swapped = group;
    swapped.blocks.swap(0, 1);
    assert_eq!(era::write(&swapped), None);
    assert_eq!(
        era::file_name("mainnet", 1, &[0x40; 32]),
        "mainnet-00001-40404040.era"
    );
}

#[test]
fn data_of_light_clients_goes_when_it_is_old() {
    let mut index = Index::new();
    for slot in [10, 20, 30] {
        index.add_record(&Record::light(slot, root_of(slot), vec![1; 9]));
    }
    for period in [1, 2, 3] {
        index.add_record(&Record::period(period, vec![2; 9]));
    }
    // A newer record of a period has the same name.
    index.add_record(&Record::period(2, vec![3; 9]));
    assert_eq!(index.periods(), [1, 2, 3]);
    assert_eq!(index.light(&root_of(20)).map(|name| name.slot), Some(20));
    let before = |slot, most| -> Vec<u64> {
        let places = index.lights_before(slot, most);
        places.iter().map(|place| place.slot).collect()
    };
    let all = before(u64::MAX, 100);
    assert!(all.len() > 2 && all.is_sorted());
    assert_eq!(before(all[2], 100), all[..2]);
    assert_eq!(before(all[2], 1), all[1..2]);
    assert!(before(all[0], 100).is_empty() && before(u64::MAX, 0).is_empty());
    assert_eq!(index.period(4), None);
    // Without pointers nothing goes, as for all else.
    assert!(
        index
            .prunable(&Keep {
                blocks_from: 25,
                columns_from: 0,
                periods_from: 3,
            })
            .is_empty()
    );
    let pointers = Pointers {
        network: [0; 32],
        anchor: Place {
            slot: 0,
            root: [0; 32],
        },
        head: Place {
            slot: 0,
            root: [0; 32],
        },
        justified: Checkpoint {
            epoch: 0,
            root: [0; 32],
        },
        finalized: Checkpoint {
            epoch: 0,
            root: [0; 32],
        },
    };
    index.add_record(&Record::state([0; 32], state_ssz(&[0; 32], 0)).unwrap());
    index.add_record(&index.point(pointers).unwrap());
    let mut gone = index.prunable(&Keep {
        blocks_from: 25,
        columns_from: 0,
        periods_from: 3,
    });
    gone.retain(|name| matches!(name.kind, Kind::Light | Kind::Period));
    assert_eq!(
        gone,
        [
            Name::of_block(Kind::Light, 10, root_of(10)),
            Name::of_block(Kind::Light, 20, root_of(20)),
            Name::numbered(Kind::Period, 1),
            Name::numbered(Kind::Period, 2),
        ]
    );
    index.remove_all(&gone);
    assert_eq!(index.periods(), [3]);
    assert_eq!(index.light(&root_of(20)), None);
    assert!(index.light(&root_of(30)).is_some());
}

/// Pointers with the same block as anchor, as head, and as justified and final one.
fn pointers_to(slot: u64) -> Pointers {
    let place = Place {
        slot,
        root: root_of(slot),
    };
    let checkpoint = Checkpoint {
        epoch: 0,
        root: place.root,
    };
    Pointers {
        network: [0; 32],
        anchor: place,
        head: place,
        justified: checkpoint,
        finalized: checkpoint,
    }
}

#[test]
fn a_new_state_waits_for_its_pointers() {
    let mut index = Index::new();
    let save_state = |index: &mut Index, slot: u64| {
        let root = root_of(slot);
        index.add_record(&Record::block(root, block_ssz(slot, &root_of(slot - 1), 60)).unwrap());
        index.add_record(&Record::state(root, state_ssz(&root, slot)).unwrap());
    };
    let gone = |index: &mut Index| {
        let names = index.prunable(&NOTHING_MORE);
        index.remove_all(&names);
        let states = names.iter().filter(|name| name.kind == Kind::State);
        states.map(|name| name.slot).collect::<Vec<u64>>()
    };
    save_state(&mut index, 1);
    index.add_record(&index.point(pointers_to(1)).unwrap());
    save_state(&mut index, 2);
    // Another thread hasn't written the pointers to the second state yet.
    assert_eq!(gone(&mut index), []);
    index.add_record(&index.point(pointers_to(2)).unwrap());
    // The state before stays as well, in case the newest can't be read.
    assert_eq!(gone(&mut index), []);
    save_state(&mut index, 3);
    index.add_record(&index.point(pointers_to(3)).unwrap());
    assert_eq!(gone(&mut index), [1]);
}

/// A node with an archive, which keeps the oldest state of each window of 16 slots. Its
/// diffs come every four slots, with what another thread writes.
fn archive_deeds(slots: u64) -> Vec<Deed> {
    let keep = Keep {
        blocks_from: 30,
        columns_from: 30,
        periods_from: 0,
    };
    let mut all = Vec::new();
    for deed in deeds(slots, &keep) {
        let diff = match &deed {
            Deed::Save(records) => records
                .iter()
                .find(|record| record.name.kind == Kind::Block && record.name.slot % 4 == 0)
                .map(|block| {
                    let content = vec![block.name.slot as u8; 50 + block.name.slot as usize];
                    Record::diff(block.name.slot, block.name.root, content)
                }),
            _ => None,
        };
        all.push(deed);
        if let Some(diff) = diff {
            all.push(Deed::Save(vec![diff]));
        }
    }
    all
}

const WINDOW: u64 = 16;

#[test]
fn a_crash_leaves_each_diff_whole_or_not_there() {
    let deeds = archive_deeds(40);
    let written = written(&deeds);
    let actions = actions_with(&deeds, Some(WINDOW));
    // A diff is done once the folder knows its name.
    let mut done: Vec<String> = Vec::new();
    let mut renamed: Option<String> = None;
    let mut noise = Noise(5);
    let mut disk = Disk::default();
    let mut crashes = 0;
    for (action, _) in &actions {
        for during in [None, Some(action)] {
            for loss in [Loss::Everything, Loss::Nothing, Loss::Bytes]
                .into_iter()
                .chain([Loss::Random; 4])
            {
                let mut copy = disk.clone();
                copy.crash(during, loss, &mut noise);
                crashes += 1;
                let mut found = Vec::new();
                for name in copy.list() {
                    if name.kind == Kind::Diff {
                        let record = Record::read(&name, copy.read(&name).unwrap());
                        assert_eq!(record.as_ref(), Ok(&written[&name.path()]));
                        found.push(name.path());
                    }
                }
                for path in &done {
                    assert!(found.contains(path), "{path} is lost");
                }
            }
        }
        disk.perform(action);
        match action {
            Action::Rename { to, .. } if to.starts_with("diffs/") => renamed = Some(to.clone()),
            Action::SyncFolder { path } if path == "diffs" => done.extend(renamed.take()),
            _ => {}
        }
    }
    assert!(
        done.len() >= 8 && crashes > 3_000,
        "{} {crashes}",
        done.len()
    );
}

#[test]
fn an_archive_keeps_its_states_blocks_and_diffs() {
    let deeds = archive_deeds(56);
    let mut disk = Disk::default();
    for (action, _) in actions_with(&deeds, Some(WINDOW)) {
        disk.perform(&action);
    }
    let mut index = disk.recover().index;
    // As a start with --archive does.
    index.keep_archive(WINDOW);
    let newest = index.pointers().last().unwrap().1;
    let final_slot = index.block(&newest.finalized.root).unwrap().slot;
    for slot in 1..=56 {
        let root = root_of(slot);
        let is_there = slot % 7 != 3;
        assert_eq!(index.block(&root).is_some(), is_there, "slot {slot}");
        assert_eq!(index.envelope(&root).is_some(), is_there);
        // Columns still go.
        assert_eq!(index.column(&root, 17).is_some(), is_there && slot >= 30);
        if slot <= final_slot {
            assert_eq!(index.block(&root_of(1000 + slot)), None);
        }
        let point = index.archived_before(slot).unwrap();
        assert!(
            point.slot <= slot && slot < point.slot + 8,
            "slot {slot}: {point:?}"
        );
    }
    // The oldest state of each window stays, besides those that the pointers need.
    let kept: Vec<u64> = (0..=56)
        .filter_map(|slot| index.whole_state_before(slot))
        .map(|name| name.slot)
        .collect();
    assert_eq!(kept.first(), Some(&0));
    assert!(kept.iter().any(|slot| *slot >= WINDOW));
    // A start without --archive removes the diffs.
    index = disk.recover().index;
    let prunable = index.prunable(&NOTHING_MORE);
    assert!(prunable.iter().any(|name| name.kind == Kind::Diff));
    index.keep_archive(WINDOW);
    let prunable = index.prunable(&NOTHING_MORE);
    assert!(!prunable.iter().any(|name| name.kind == Kind::Diff));
}

/// A chain that keeps all blocks, and blinds a few envelopes after each pruning.
fn blinding_deeds(slots: u64) -> Vec<Deed> {
    let keep = Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    };
    let mut all = Vec::new();
    for deed in deeds(slots, &keep) {
        let is_prune = matches!(deed, Deed::Prune(_));
        all.push(deed);
        if is_prune {
            all.push(Deed::Blind(5));
        }
    }
    all
}

/// What has to hold after a crash besides `check`: every envelope up to the head of `least` is
/// there, whole or blinded, and as it was written.
fn check_envelopes(
    disk: &mut Disk,
    least: &Option<Pointers>,
    written: &BTreeMap<String, Record>,
) -> Result<(), String> {
    check(disk, least, written)?;
    let Some(least) = least else {
        return Ok(());
    };
    let index = disk.recover().index;
    for record in written.values() {
        let name = record.name;
        if name.kind != Kind::Envelope || name.slot > least.head.slot {
            continue;
        }
        let whole = index.envelope(&name.root);
        let blinded = index.blinded(&name.root);
        if whole.is_none() && blinded.is_none() {
            return Err(format!("the envelope of slot {} is lost", name.slot));
        }
        if let Some(whole) = whole
            && Record::read(&whole, disk.read(&whole).unwrap()).as_ref() != Ok(record)
        {
            return Err(format!(
                "the envelope of slot {} came back wrong",
                name.slot
            ));
        }
        if let Some(blinded) = blinded
            && Record::read(&blinded, disk.read(&blinded).unwrap()) != Ok(blinded_of(&name))
        {
            return Err(format!(
                "the blinded envelope of slot {} is wrong",
                name.slot
            ));
        }
    }
    Ok(())
}

#[test]
fn a_crash_while_blinding_loses_no_envelope() {
    let deeds = blinding_deeds(48);
    let written = written(&deeds);
    let mut noise = Noise(11);
    let mut disk = Disk::default();
    let mut crashes = 0;
    let mut wrong = Vec::new();
    for (action, least) in &actions_of(&deeds) {
        for during in [None, Some(action)] {
            for loss in [Loss::Everything, Loss::Nothing, Loss::Bytes]
                .into_iter()
                .chain([Loss::Random; 4])
            {
                let mut copy = disk.clone();
                copy.crash(during, loss, &mut noise);
                crashes += 1;
                if let Err(error) = check_envelopes(&mut copy, least, &written) {
                    wrong.push(error);
                }
            }
        }
        disk.perform(action);
    }
    assert!(
        wrong.is_empty(),
        "{} of {crashes}: {}",
        wrong.len(),
        wrong[0]
    );
    assert!(crashes > 5_000, "only {crashes}");

    // Most envelopes are blinded by now, but none that a restart needs.
    let recovered = disk.recover();
    let index = &recovered.index;
    let found = recovered.found.unwrap();
    let first = recovered.blocks[0].slot;
    let mut blinded = 0;
    for slot in 1..=48 {
        let root = root_of(slot);
        if index.block(&root).is_none() {
            continue;
        }
        let is_blinded = index.blinded(&root).is_some();
        // A whole envelope goes once its blinded one is there.
        assert_ne!(index.envelope(&root).is_some(), is_blinded, "slot {slot}");
        if slot >= first {
            assert!(
                !is_blinded,
                "slot {slot}, after the anchor {}",
                found.pointers.anchor.slot
            );
        }
        blinded += is_blinded as u64;
    }
    assert!(blinded >= 20, "only {blinded} blinded");
    println!("{crashes} crashes, {blinded} envelopes blinded");
}

/// A disk with a chain of so many slots, whose old envelopes are all blinded, and everything
/// that belongs into packs, by its path.
fn before_packing(slots: u64) -> (Disk, BTreeMap<String, Record>) {
    let mut deeds = blinding_deeds(slots);
    // The chain above blinds fewer than come.
    deeds.push(Deed::Blind(usize::MAX));
    let mut disk = done(&deeds);
    let mut wanted = BTreeMap::new();
    for record in written(&deeds).into_values() {
        let kept = match record.name.kind {
            Kind::Block => record,
            Kind::Envelope => blinded_of(&record.name),
            Kind::Column | Kind::Columns => record,
            _ => continue,
        };
        // Those that lost to a fork are gone, and the newest envelopes are whole.
        if disk.read(&kept.name).is_some() {
            wanted.insert(kept.name.path(), kept);
        }
    }
    assert!(disk.recover().broken.is_empty());
    (disk, wanted)
}

/// The packs that can be made, of blocks and of columns.
fn packable(index: &Index, most: usize) -> Vec<(Name, Vec<Name>)> {
    let mut jobs = index.packable(0, most);
    jobs.extend(index.columns_packable(0, most));
    jobs
}

/// What `Files::pack_columns` does.
fn column_actions(disk: &Disk, pack: &Name, names: &[Name]) -> Vec<Action> {
    let mut blocks = match disk.read(pack) {
        Some(bytes) => ColumnPack::blocks(&Record::read(pack, bytes).unwrap()).unwrap(),
        None => Vec::new(),
    };
    let mut alone = Vec::new();
    let mut is_new = false;
    for name in names {
        if let Some(bytes) = disk.read(name) {
            let record = Record::read(name, bytes).unwrap();
            is_new |= ColumnPack::add(&mut blocks, &record).unwrap();
            alone.push(*name);
        }
    }
    let mut actions = Vec::new();
    if is_new {
        let made = ColumnPack::make(pack.number, blocks).unwrap();
        assert_eq!(made.name, *pack);
        actions.extend(writes(&[made]));
    }
    actions.extend(removals(&alone));
    actions
}

/// What `Files::pack` does, one pack after the other, with what the disk has. No block is
/// blinded.
fn packing_actions(disk: &Disk, jobs: &[(Name, Vec<Name>)]) -> Vec<Action> {
    blinding_actions(disk, jobs, |_| false)
}

/// The same, but the execution client gives the bodies of the blocks of some slots.
fn blinding_actions(
    disk: &Disk,
    jobs: &[(Name, Vec<Name>)],
    is_given: fn(u64) -> bool,
) -> Vec<Action> {
    let mut actions = Vec::new();
    for (pack, names) in jobs {
        if pack.kind == Kind::ColumnPack {
            actions.extend(column_actions(disk, pack, names));
            continue;
        }
        let mut maker = Maker::new(pack.number);
        let mut is_new = false;
        let mut take = |maker: &mut Maker, record: Record, is_alone: bool| {
            let is_blinded = record.name.kind == Kind::Block && is_given(record.name.slot);
            is_new |= is_alone || is_blinded;
            let record = match is_blinded {
                true => blinded_block_of(&record),
                false => record,
            };
            assert!(maker.add(record));
        };
        if let Some(bytes) = disk.read(pack) {
            for record in records_in(&Record::read(pack, bytes).unwrap()).unwrap() {
                take(&mut maker, record, false);
            }
        }
        let mut alone = Vec::new();
        for name in names {
            let Some(bytes) = disk.read(name) else {
                continue;
            };
            let record = Record::read(name, bytes).unwrap();
            match maker.has(&record) {
                Some(is_same) => assert!(is_same),
                None => take(&mut maker, record, true),
            }
            alone.push(*name);
        }
        if is_new {
            let made = maker.finish().unwrap();
            assert_eq!(made.name, *pack);
            actions.extend(writes(&[made]));
        }
        actions.extend(removals(&alone));
    }
    actions
}

/// A column as `Database` looks for it: first in the file that the index names, and then in the
/// pack.
fn column_of(disk: &Disk, index: &Index, block: &Root, column: u64) -> Option<Vec<u8>> {
    let name = index.column(block, column)?;
    if let Some(bytes) = disk.read(&name) {
        let record = Record::read(&name, bytes).ok()?;
        let columns = record.all_columns()?;
        let (_, ssz) = columns.iter().find(|(number, _)| *number == column)?;
        return Some(ssz.to_vec());
    }
    let pack = name.pack()?;
    one_packed_column(&pack, &disk.read(&pack)?, block, column)
}

/// Whether all of `wanted` from a slot on can be read, each from its own file or from a pack,
/// as it was written.
fn check_packed(
    disk: &mut Disk,
    wanted: &BTreeMap<String, Record>,
    from: u64,
) -> Result<(), String> {
    let recovered = disk.recover();
    if !recovered.broken.is_empty() {
        return Err(format!("{:?} are broken", recovered.broken));
    }
    if !recovered.found.is_some_and(|found| found.is_whole) {
        return Err("a restart doesn't find its blocks".to_string());
    }
    // Each pack is read once, and not for each record.
    let mut packed: BTreeMap<String, Record> = BTreeMap::new();
    for pack in recovered.index.packs() {
        if pack.kind == Kind::Pack {
            let bytes = disk.read(&pack).unwrap_or_default();
            let there = Record::read(&pack, bytes).and_then(|pack| records_in(&pack));
            let there = there.map_err(|fault| format!("{}: {fault:?}", pack.path()))?;
            packed.extend(there.into_iter().map(|record| (record.name.path(), record)));
        }
    }
    for (path, record) in wanted {
        let name = record.name;
        if name.slot < from {
            continue;
        }
        if let Some(columns) = record.all_columns() {
            for (column, ssz) in columns {
                if column_of(disk, &recovered.index, &name.root, column).as_deref() != Some(ssz) {
                    return Err(format!("column {column} of {path} is lost"));
                }
            }
            continue;
        }
        let index = &recovered.index;
        if name.kind == Kind::Block && index.block(&name.root).is_none() {
            let Some(blinded) = index.blinded_block(&name.root) else {
                return Err(format!("{path} is lost"));
            };
            if packed.get(&blinded.path()) != Some(&blinded_block_of(record)) {
                return Err(format!("{path} came back wrong, blinded"));
            }
            continue;
        }
        let known = match name.kind {
            Kind::Block => index.block(&name.root),
            // Its blinded one says all that it does.
            Kind::Envelope => match index.envelope(&name.root) {
                None if index.blinded(&name.root).is_some() => continue,
                known => known,
            },
            _ => index.blinded(&name.root),
        };
        if known != Some(name) {
            return Err(format!("{path} is lost"));
        }
        let there = match disk.read(&name) {
            Some(bytes) => Record::read(&name, bytes).ok(),
            None => packed.get(path).cloned(),
        };
        if there.as_ref() != Some(record) {
            return Err(format!("{path} came back wrong"));
        }
    }
    Ok(())
}

/// Crashes before, during and after each action, and gives how often that was, and what went
/// wrong. At the end the disk has done them all.
fn crash_while(
    disk: &mut Disk,
    actions: &[Action],
    wanted: &BTreeMap<String, Record>,
    from: u64,
) -> (usize, Vec<String>) {
    let mut noise = Noise(12);
    let mut crashes = 0;
    let mut wrong = Vec::new();
    for action in actions {
        for during in [None, Some(action)] {
            for loss in [Loss::Everything, Loss::Nothing, Loss::Bytes]
                .into_iter()
                .chain([Loss::Random; 4])
            {
                let mut copy = disk.clone();
                copy.crash(during, loss, &mut noise);
                crashes += 1;
                if let Err(error) = check_packed(&mut copy, wanted, from) {
                    wrong.push(error);
                }
            }
        }
        disk.perform(action);
    }
    if let Err(error) = check_packed(disk, wanted, from) {
        wrong.push(error);
    }
    (crashes, wrong)
}

#[test]
fn a_crash_while_packing_loses_nothing() {
    let (mut disk, wanted) = before_packing(210);
    let index = disk.recover().index;
    let jobs = packable(&index, 8);
    // The anchor is in the fourth pack.
    let numbers: Vec<u64> = jobs.iter().map(|(pack, _)| pack.number).collect();
    assert_eq!(numbers, [0, 1, 2, 0, 1, 2]);
    let actions = packing_actions(&disk, &jobs);
    let (mut crashes, wrong) = crash_while(&mut disk, &actions, &wanted, 0);
    assert!(
        wrong.is_empty(),
        "{} of {crashes}: {}",
        wrong.len(),
        wrong[0]
    );

    // Nothing is left to do, and no file is left that a pack has.
    let mut index = disk.recover().index;
    assert!(packable(&index, 8).is_empty());
    for record in wanted.values() {
        let is_alone = record.name.slot >= 3 * PACK_SLOTS;
        assert_eq!(disk.read(&record.name).is_some(), is_alone);
    }

    // A pack goes once all of its slots are old, and until then all of it stays.
    let keep = Keep {
        blocks_from: 130,
        columns_from: 70,
        periods_from: 0,
    };
    let names = index.prunable(&keep);
    let of_kind = |kind| names.iter().filter(|name| name.kind == kind).count();
    assert_eq!((of_kind(Kind::Pack), of_kind(Kind::ColumnPack)), (2, 1));
    let is_old = |name: &Name| match name.kind {
        Kind::Pack => name.number < 2,
        Kind::ColumnPack => name.number < 1,
        Kind::Block | Kind::Blinded => name.slot < 128,
        // The deeds end without a prune, so these are left from the last anchors.
        Kind::Pointers | Kind::State => true,
        _ => false,
    };
    let young: Vec<String> = names
        .iter()
        .filter(|name| !is_old(name))
        .map(Name::path)
        .collect();
    assert!(young.is_empty(), "{young:?}");
    let (more, wrong) = crash_while(&mut disk, &removals(&names), &wanted, 128);
    assert!(wrong.is_empty(), "{}: {}", wrong.len(), wrong[0]);
    crashes += more;
    index.remove_all(&names);
    let left = index.packs();
    for (kind, number) in [
        (Kind::Pack, 2),
        (Kind::ColumnPack, 1),
        (Kind::ColumnPack, 2),
    ] {
        assert!(left.contains(&Name::numbered(kind, number)));
    }
    assert_eq!(left.len(), 3);
    assert!(index.prunable(&keep).is_empty());
    assert_eq!(index.blocks_between(0, 127), []);
    let mut columns = 0;
    for record in wanted.values() {
        for (column, ssz) in record.all_columns().unwrap_or_default() {
            let there = column_of(&disk, &index, &record.name.root, column);
            let is_kept = record.name.slot >= PACK_SLOTS;
            assert_eq!(there.as_deref(), is_kept.then_some(ssz));
            columns += is_kept as usize;
        }
    }
    assert!(columns > 100, "only {columns}");
    // An archive keeps them all.
    let mut index = disk.recover().index;
    index.keep_archive(16);
    let names = index.prunable(&NOTHING_MORE);
    assert!(
        !names
            .iter()
            .any(|name| matches!(name.kind, Kind::Block | Kind::Blinded | Kind::Pack))
    );
    assert!(crashes > 5_000, "only {crashes}");
    println!("{crashes} crashes");
}

/// The disk above has to notice if a step is left out, or done too early.
#[test]
fn packing_without_a_sync_is_noticed() {
    let (disk, wanted) = before_packing(140);
    let index = disk.clone().recover().index;
    for jobs in [index.packable(0, 1), index.columns_packable(0, 1)] {
        assert_eq!(jobs.len(), 1);
        packs_need_their_syncs(&disk, &wanted, &jobs);
    }
}

fn packs_need_their_syncs(
    disk: &Disk,
    wanted: &BTreeMap<String, Record>,
    jobs: &[(Name, Vec<Name>)],
) {
    let actions = packing_actions(disk, jobs);
    let wrong = |keeps: &dyn Fn(&Action) -> bool| {
        let mut some = actions.clone();
        some.retain(|action| keeps(action));
        assert_eq!(some.len(), actions.len() - 1);
        crash_while(&mut disk.clone(), &some, wanted, 0).1.len()
    };
    assert!(wrong(&|action| !matches!(action, Action::Sync { .. })) > 0);
    assert!(wrong(&|action| !matches!(action, Action::SyncFolder { .. })) > 0);
    let mut early = actions.clone();
    early.rotate_right(1);
    let (_, wrong) = crash_while(&mut disk.clone(), &early, wanted, 0);
    assert!(!wrong.is_empty());
}

/// Goes on after each crash with what came back, until all is packed, many times over.
#[test]
fn packing_gets_to_its_end_however_often_it_crashes() {
    let (first, wanted) = before_packing(210);
    let keep = Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    };
    let mut noise = Noise(13);
    let (mut crashes, mut again) = (0, 0);
    for _ in 0..40 {
        let mut disk = first.clone();
        loop {
            // A whole envelope that came back beside its blinded one goes first, as in a node.
            let mut index = disk.recover().index;
            let names = index.prunable(&keep);
            for action in removals(&names) {
                disk.perform(&action);
            }
            index.remove_all(&names);
            let jobs = packable(&index, 2);
            if jobs.is_empty() {
                assert_eq!(index.packs().len(), 6);
                break;
            }
            // Some of a pack's records may have files of their own again.
            again += jobs.iter().any(|(pack, _)| disk.read(pack).is_some()) as usize;
            let actions = packing_actions(&disk, &jobs);
            let stop = noise.below(actions.len() * 2);
            for action in actions.iter().take(stop) {
                disk.perform(action);
            }
            disk.crash(actions.get(stop), Loss::Random, &mut noise);
            crashes += 1;
            check_packed(&mut disk, &wanted, 0).unwrap();
        }
    }
    assert!(crashes > 100 && again > 40, "{crashes} crashes, {again}");
    println!("{crashes} crashes, {again} times with a pack that was there");
}

#[test]
fn only_what_is_old_and_whole_is_packed() {
    // Whole envelopes keep the slots around them from being packed.
    let keep = Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    };
    let mut index = done(&deeds(210, &keep)).recover().index;
    assert!(index.packable(0, 8).is_empty());
    let wholes = index.blindable(None, 1000);
    // Unless they stay whole. Then they are packed, too, up to the anchor.
    let of_wholes = |stay_before| -> Vec<(u64, usize)> {
        let jobs = index.packable(stay_before, 8);
        jobs.iter()
            .map(|(pack, names)| {
                let mut count = 0;
                for name in names {
                    assert_eq!(name.slot / PACK_SLOTS, pack.number);
                    count += (name.kind == Kind::Envelope) as usize;
                }
                (pack.number, count)
            })
            .collect()
    };
    let counts = of_wholes(u64::MAX);
    assert_eq!(counts.len(), 3);
    let old = |name: &&Name| name.slot < 3 * PACK_SLOTS;
    let count: usize = counts.iter().map(|(_, count)| count).sum();
    assert_eq!(count, wholes.iter().filter(old).count());
    assert_eq!(of_wholes(2 * PACK_SLOTS), counts[..2]);
    // This one may still be blinded.
    let last = wholes.iter().rfind(|name| name.slot < PACK_SLOTS).unwrap();
    assert_eq!(of_wholes(last.slot), []);
    assert_eq!(of_wholes(last.slot + 1), counts[..1]);
    let (some, rest) = wholes.split_at(80);
    index.remove_all(some);
    let first: Vec<u64> = some.iter().map(|name| name.slot / PACK_SLOTS).collect();
    assert_eq!((first[0], first[79]), (0, 1));
    let packs = |index: &Index, most| -> Vec<u64> {
        let jobs = index.packable(0, most);
        jobs.iter().map(|(pack, _)| pack.number).collect()
    };
    assert_eq!(packs(&index, 8), [0]);
    index.remove_all(rest);
    assert_eq!(packs(&index, 8), [0, 1, 2]);
    assert_eq!(packs(&index, 2), [0, 1]);
    assert!(packs(&index, 0).is_empty());
    for (pack, names) in index.packable(0, 8) {
        let slots = pack.number * PACK_SLOTS..(pack.number + 1) * PACK_SLOTS;
        let places = index.blocks_between(slots.start, slots.end - 1);
        assert_eq!(names.len(), places.len());
        for name in names {
            assert!(slots.contains(&name.slot) && name.kind == Kind::Block);
        }
    }
    // While blocks still come from before some slot, those next to it wait.
    let mut history = History {
        oldest: Place {
            slot: 70,
            root: root_of(70),
        },
        parent: root_of(69),
    };
    index.add_record(&Record::history(90_000, &history));
    assert_eq!(packs(&index, 8), [2]);
    history.oldest = Place {
        slot: 1,
        root: root_of(1),
    };
    history.parent = [0; 32];
    index.add_record(&Record::history(90_001, &history));
    assert_eq!(packs(&index, 8), [0, 1, 2]);
    // Without pointers, nobody knows what a restart needs.
    for name in index.pointer_files() {
        index.remove(&name);
    }
    assert!(packs(&index, 8).is_empty());
}

/// A block and a blinded payload for a slot, with so many bytes that look random.
fn records_of(slot: u64, sizes: [usize; 2]) -> [Record; 2] {
    let mut noise = Noise(slot);
    let mut some = |size: usize| -> Vec<u8> { (0..size).map(|_| noise.next() as u8).collect() };
    let mut ssz = block_ssz(slot, &root_of(slot + 500), 0);
    ssz.extend(some(sizes[0]));
    let root = root_of(slot);
    [
        Record::block(root, ssz).unwrap(),
        Record::blinded(slot, root, &some(9), &some(sizes[1])),
    ]
}

#[test]
fn each_record_comes_back_from_a_pack() {
    let mut records = Vec::new();
    for slot in 128..192 {
        // Together they have several groups of each kind, and one is as large as can be there.
        let block = if slot == 150 {
            MOST_SHARED - 148
        } else {
            20_000
        };
        records.extend(records_of(slot, [block, 50_000]));
    }
    let largest = records.iter().map(|record| record.content.len()).max();
    assert_eq!(largest, Some(MOST_SHARED));
    let pack = pack_of(2, records.clone()).unwrap();
    let name = Name::numbered(Kind::Pack, 2);
    assert_eq!(pack.name, name);
    let bytes = pack.to_bytes();
    assert_eq!(Record::read(&name, bytes.clone()), Ok(pack.clone()));
    let mut all = records_in(&pack).unwrap();
    all.sort_by_key(|record| (record.name.slot, record.name.kind != Kind::Block));
    assert_eq!(all, records);
    let table = table_of(&name, &bytes).unwrap();
    assert_eq!(table.names().len(), 128);
    let mut groups = Vec::new();
    for record in &records {
        assert_eq!(
            one_packed(&name, &bytes, &record.name).as_ref(),
            Some(record)
        );
        groups.push(table.group_of(&record.name).unwrap());
    }
    groups.sort_unstable();
    groups.dedup();
    // Those of one kind have 1.3 and 3.2 MB.
    assert_eq!(groups.len(), 2 + 4);
    assert_eq!(
        one_packed(&name, &bytes, &records_of(127, [0, 0])[0].name),
        None
    );
    assert_eq!(table.place(groups.len()), None);
    assert!(table.open(groups.len(), &[]).is_err());

    // In whatever order they come, the pack is the same.
    records.reverse();
    assert_eq!(pack_of(2, records.clone()), Some(pack));
    // Those of other slots don't belong into it, nor others twice, nor other kinds.
    assert_eq!(pack_of(1, records.clone()), None);
    let mut twice = records.clone();
    twice.push(records[7].clone());
    assert_eq!(pack_of(2, twice), None);
    let mut other = records.clone();
    other.push(Record::state(root_of(130), state_ssz(&NETWORK, 130)).unwrap());
    assert_eq!(pack_of(2, other), None);
    assert_eq!(pack_of(2, Vec::new()), None);
    // A block whose content says that it has another parent wouldn't come back as it was.
    let mut wrong = records;
    let block = wrong
        .iter_mut()
        .find(|record| record.name.kind == Kind::Block);
    block.unwrap().parent = [1; 32];
    assert_eq!(pack_of(2, wrong), None);
}

/// A block and a payload, whole and blinded, whose contents have so many bytes.
fn large_ones(slot: u64, size: usize) -> [Record; 4] {
    let [block, _] = records_of(slot, [size - 148, 0]);
    let mut noise = Noise(slot + 1000);
    let payload: Vec<u8> = (0..size).map(|_| noise.next() as u8).collect();
    let blinded = Record::blinded(slot, block.name.root, &payload, &payload[32..]);
    // This one has its own SHA-256 and length first.
    let other = block_ssz(slot, &root_of(slot + 500), size - 148 - 40);
    [
        Record::blinded_block(block.name.root, &block.content, &other).unwrap(),
        block,
        Record::envelope(slot, root_of(slot + 700), payload),
        blinded,
    ]
}

#[test]
fn a_large_record_has_a_group_of_its_own() {
    let mut records = Vec::new();
    let sizes = [
        1000,
        MOST_SHARED - 1,
        MOST_SHARED,
        MOST_SHARED + 1,
        300_000,
        3_000_000,
    ];
    for (slot, size) in (64..).zip(sizes) {
        let [blinded_block, block, envelope, blinded] = large_ones(slot, size);
        for record in [&blinded_block, &block, &envelope, &blinded] {
            assert_eq!(record.content.len(), size);
        }
        // The blinded block takes the place of a whole one, so they have different slots here.
        records.extend([block, envelope, blinded]);
        let mut later = blinded_block;
        later.name.slot += 32;
        later.name.root = root_of(slot + 900);
        later.content[40 + 100] += 32;
        records.push(later);
    }
    let pack = pack_of(1, records.clone()).unwrap();
    let bytes = pack.to_bytes();
    assert_eq!(Record::read(&pack.name, bytes.clone()), Ok(pack.clone()));
    let table = table_of(&pack.name, &bytes).unwrap();
    let mut alone = BTreeSet::new();
    for record in &records {
        assert_eq!(
            one_packed(&pack.name, &bytes, &record.name).as_ref(),
            Some(record)
        );
        let group = table.group_of(&record.name).unwrap();
        let others = records
            .iter()
            .filter(|other| table.group_of(&other.name) == Some(group))
            .count();
        if record.content.len() > MOST_SHARED {
            assert_eq!(others, 1);
            alone.insert(group);
        } else {
            assert_eq!(others, 3);
        }
    }
    assert_eq!((alone.len(), table.groups()), (12, 16));
    records.reverse();
    assert_eq!(pack_of(1, records), Some(pack));
}

#[test]
fn a_pack_that_is_full_leaves_the_rest_alone() {
    // These don't get smaller, so three of 10 MiB fit.
    let mut maker = Maker::new(0);
    let mut inside = Vec::new();
    for slot in 0..5 {
        let [block, _] = records_of(slot, [10 << 20, 0]);
        assert_eq!(maker.has(&block), None);
        let fits = maker.add(block.clone());
        assert_eq!(fits, slot < 3);
        assert_eq!(maker.has(&block), fits.then_some(true));
        if fits {
            inside.push(block);
        }
    }
    // What is smaller still fits, up to the last bytes.
    let mut slot = 10;
    let mut held: usize = 0;
    loop {
        let [block, _] = records_of(slot, [60_000, 0]);
        if !maker.add(block.clone()) {
            break;
        }
        held += block.content.len();
        inside.push(block);
        slot += 1;
    }
    let left = MOST_HELD - (30 << 20);
    assert!(held < left && held + 70_000 > left, "{held} of {left}");
    let names: Vec<Name> = inside.iter().map(|record| record.name).collect();
    assert_eq!(maker.names(), names);
    let pack = maker.finish().unwrap();
    assert!(pack.content.len() < MOST_HELD + 100_000);
    let mut all = records_in(&pack).unwrap();
    all.sort_by_key(|record| record.name.slot);
    assert!(all == inside);
}

#[test]
fn a_blinded_one_takes_the_place_of_its_whole() {
    for size in [1000, 100_000] {
        let [blinded_block, block, _, blinded] = large_ones(70, size);
        let mut whole = Record::envelope(70, block.name.root, vec![7; size]);
        let envelope = {
            // The one that `blinded` is of.
            let mut noise = Noise(1070);
            whole.content = (0..size).map(|_| noise.next() as u8).collect();
            whole
        };
        for (whole, blinded) in [(&block, &blinded_block), (&envelope, &blinded)] {
            assert!(stands_for(blinded, whole));
            assert!(!stands_for(whole, blinded) && !stands_for(whole, whole));
            let mut maker = Maker::new(1);
            assert!(maker.add(whole.clone()));
            assert_eq!(maker.has(whole), Some(true));
            assert_eq!(maker.has(blinded), None);
            assert!(maker.add(blinded.clone()));
            assert_eq!(maker.names(), [blinded.name]);
            assert_eq!(
                (maker.has(whole), maker.has(blinded)),
                (Some(true), Some(true))
            );
            let pack = maker.finish().unwrap();
            assert_eq!(records_in(&pack), Ok(vec![blinded.clone()]));
            // The room is there again.
            let mut maker = Maker::new(1);
            for slot in 0..20 {
                let mut other = whole.clone();
                other.name.slot = 80 + slot;
                other.name.root = root_of(slot);
                if other.name.kind == Kind::Block {
                    other.content[100] = 80 + slot as u8;
                }
                assert!(maker.add(other));
            }
            assert!(maker.add(whole.clone()) && maker.add(blinded.clone()));
            assert_eq!(maker.names().len(), 21);
            assert_eq!(records_in(&maker.finish().unwrap()).unwrap().len(), 21);

            // Another one by the same name isn't touched, since its blinded one says nothing
            // of it.
            let mut other = whole.clone();
            other.content[size - 1] ^= 1;
            assert!(!stands_for(blinded, &other));
            let mut maker = Maker::new(1);
            assert!(maker.add(other.clone()));
            assert_eq!(maker.has(whole), Some(false));
            assert!(!maker.add(whole.clone()));
            assert!(maker.add(blinded.clone()));
            assert_eq!(maker.names(), [other.name, blinded.name]);
            assert_eq!(maker.has(whole), Some(true));
        }
        assert!(!stands_for(&blinded, &block) && !stands_for(&blinded_block, &envelope));
    }
    let [blinded_block, block, ..] = large_ones(70, 1000);
    let parts = blinded_block_parts(&blinded_block.content).unwrap();
    assert_eq!(parts.sum, hashes::sha256(&block.content));
    assert_eq!((parts.size, parts.ssz.len()), (1000, 960));
    assert_eq!(blinded_block.parent, block.parent);
    assert_eq!(blinded_block_parts(&[0; 39]), None);
    assert_eq!(Record::blinded_block([1; 32], &[0; 500], &[0; 9]), None);
}

#[test]
fn neighbours_take_less_room_in_a_pack() {
    // Blocks of a network have much in common. Here only the slot and the root differ.
    let mut records = Vec::new();
    let mut alone = 0;
    for slot in 0..PACK_SLOTS {
        let record = Record::block(root_of(slot), block_ssz(slot, &root_of(9), 2000)).unwrap();
        alone += record.to_bytes().len();
        records.push(record);
    }
    let pack = pack_of(0, records).unwrap().to_bytes();
    assert!(pack.len() * 10 < alone, "{} of {alone}", pack.len());
}

#[test]
fn changes_in_a_pack_are_noticed() {
    let mut records = Vec::new();
    for slot in [64, 65, 127] {
        records.extend(records_of(slot, [10, 20]));
    }
    let pack = pack_of(1, records.clone()).unwrap();
    let mut other = pack.clone();
    other.name.number = 0;
    // `each_change_is_noticed` asks for another slot, which a pack's name doesn't have.
    let name = pack.name;
    let bytes = pack.to_bytes();
    let end = Pack::table_end(&bytes).unwrap() as usize;
    for bit in 0..bytes.len() * 8 {
        let mut changed = bytes.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(Record::read(&name, changed.clone()).is_err(), "bit {bit}");
        // In the head and the table it spoils all, and in a group only that.
        let mut spoiled = 0;
        for record in &records {
            match one_packed(&name, &changed, &record.name) {
                Some(found) => assert_eq!(found, *record, "bit {bit}"),
                None => spoiled += 1,
            }
        }
        assert_eq!(spoiled, if bit / 8 < end { 6 } else { 3 }, "bit {bit}");
    }
    for size in 0..bytes.len() {
        assert!(Record::read(&name, bytes[..size].to_vec()).is_err());
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Record::read(&name, longer), Err(Fault::Length));
    assert_eq!(Record::read(&other.name, bytes.clone()), Err(Fault::Name));
    assert_eq!(
        Record::read(&other.name, other.to_bytes()),
        Err(Fault::Name)
    );
    assert!(table_of(&other.name, &other.to_bytes()).is_none());
    // Tables that can't be, even with the right checksum.
    for (place, value) in [
        (0, u64::MAX),
        (8, 5000),
        (0, 1),
        (8, 7),
        (16, 1),
        (24, 2),
        (24, 9),
    ] {
        let mut wrong = pack.clone();
        wrong.content[place..place + 8].copy_from_slice(&u64::to_le_bytes(value));
        assert!(
            Record::read(&name, wrong.to_bytes()).is_err(),
            "{place} {value}"
        );
        assert!(
            table_of(&name, &wrong.to_bytes()).is_none(),
            "{place} {value}"
        );
        assert!(records_in(&wrong).is_err());
    }
}

/// Blocks that are blinded in their packs while the power fails: some when the pack is made, and
/// the others later, once the execution client has their bodies.
#[test]
fn a_crash_while_blocks_are_blinded_loses_none() {
    let (mut disk, wanted) = before_packing(210);
    let index = disk.recover().index;
    assert_eq!(index.packs_with_wholes(u64::MAX), []);
    let jobs = index.packable(0, 8);
    let numbers: Vec<u64> = jobs.iter().map(|(pack, _)| pack.number).collect();
    assert_eq!(numbers, [0, 1, 2]);
    // All of the last pack's stay whole.
    let some = |slot| slot % 3 != 0 && slot < 128;
    let actions = blinding_actions(&disk, &jobs, some);
    let (mut crashes, wrong) = crash_while(&mut disk, &actions, &wanted, 0);
    assert!(wrong.is_empty(), "{}: {}", wrong.len(), wrong[0]);
    let is_whole = |index: &Index, slot| {
        let root = root_of(slot);
        let name = Name::of_block(Kind::Block, slot, root);
        assert_eq!(index.slot_of_block(&root), Some(slot));
        assert_eq!(index.block(&root), index.block(&root).map(|_| name));
        index.block(&root).is_some()
    };
    let mut index = disk.recover().index;
    let numbered = |number| Name::numbered(Kind::Pack, number);
    let mut counts = [0, 0];
    for record in wanted.values() {
        if record.name.kind == Kind::Block && record.name.root == root_of(record.name.slot) {
            let slot = record.name.slot;
            assert_eq!(is_whole(&index, slot), !some(slot), "slot {slot}");
            counts[some(slot) as usize] += 1;
        }
    }
    assert!(counts[0] > 80 && counts[1] > 60, "{counts:?}");
    let first = wanted
        .values()
        .filter(|record| record.name.kind == Kind::Block && !some(record.name.slot))
        .map(|record| record.name.slot)
        .min();
    let first = first.unwrap();
    let all = [numbered(2), numbered(1), numbered(0)];
    assert_eq!(index.packs_with_wholes(u64::MAX), all);
    // Those of a later fork aren't blinded.
    assert_eq!(index.packs_with_wholes(100), all[1..]);
    assert_eq!(index.packs_with_wholes(first + 1), all[2..]);
    assert_eq!(index.packs_with_wholes(first), []);
    assert!(index.packable(0, 8).is_empty());
    // What comes in a file of its own goes into the pack first.
    index.add(&Name::of_block(Kind::Block, 65, root_of(65)));
    assert_eq!(
        index.packs_with_wholes(u64::MAX),
        [numbered(2), numbered(0)]
    );

    let jobs: Vec<(Name, Vec<Name>)> = all.iter().map(|pack| (*pack, Vec::new())).collect();
    let rest = |slot| slot != 132;
    let actions = blinding_actions(&disk, &jobs, rest);
    assert_eq!(actions.len(), 3 * 4);
    let (more, wrong) = crash_while(&mut disk, &actions, &wanted, 0);
    assert!(wrong.is_empty(), "{}: {}", wrong.len(), wrong[0]);
    crashes += more;
    let index = disk.recover().index;
    assert_eq!(index.packs_with_wholes(u64::MAX), [numbered(2)]);
    assert!(is_whole(&index, 132) && !is_whole(&index, 133) && is_whole(&index, 200));
    // They go with their packs, as whole ones do.
    let keep = Keep {
        blocks_from: 128,
        columns_from: 0,
        periods_from: 0,
    };
    let mut pruned = disk.recover().index;
    pruned.remove_all(&index.prunable(&keep));
    assert_eq!(pruned.blocks_between(0, 127), []);
    assert_eq!(pruned.slot_of_block(&root_of(4)), None);
    assert_eq!(pruned.packs_with_wholes(u64::MAX), [numbered(2)]);
    // One is forgotten by the name that it has in the pack, too.
    let name = pruned.blinded_block(&root_of(133)).unwrap();
    pruned.remove(&name);
    assert_eq!(pruned.slot_of_block(&root_of(133)), None);
    assert!(crashes > 1000, "only {crashes}");
    println!("{crashes} crashes");
}

/// Without an execution client, whole envelopes go into packs. If there is one later, they are
/// blinded, and their packs are made again.
#[test]
fn a_crash_while_whole_envelopes_are_packed_or_blinded_loses_none() {
    let keep = Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    };
    let deeds = deeds(210, &keep);
    let mut disk = done(&deeds);
    let mut wanted = BTreeMap::new();
    for record in written(&deeds).into_values() {
        let is_wanted = matches!(record.name.kind, Kind::Block | Kind::Envelope);
        if is_wanted && disk.read(&record.name).is_some() {
            wanted.insert(record.name.path(), record);
        }
    }
    let index = disk.recover().index;
    assert!(index.packable(0, 8).is_empty());
    let jobs = index.packable(u64::MAX, 8);
    assert_eq!(jobs.len(), 3);
    let actions = packing_actions(&disk, &jobs);
    let (mut crashes, wrong) = crash_while(&mut disk, &actions, &wanted, 0);
    assert!(wrong.is_empty(), "{}: {}", wrong.len(), wrong[0]);
    let mut index = disk.recover().index;
    assert!(index.packable(u64::MAX, 8).is_empty());
    let old = |name: &Name| name.slot < 3 * PACK_SLOTS;
    let wholes = index.blindable(None, 1000);
    assert!(wholes.iter().filter(|name| old(name)).count() > 100);
    for name in &wholes {
        assert_eq!(disk.read(name).is_none(), old(name));
    }

    // As the thread that blinds does it, with those of two packs.
    let some: Vec<Name> = wholes.into_iter().filter(|name| name.slot < 100).collect();
    let mut blinded = Vec::new();
    for name in &some {
        assert_eq!(wanted[&name.path()].content, vec![name.slot as u8; 30]);
        blinded.push(blinded_of(name));
    }
    let mut actions = writes(&blinded);
    actions.extend(removals(&some));
    let (more, wrong) = crash_while(&mut disk, &actions, &wanted, 0);
    assert!(wrong.is_empty(), "{}: {}", wrong.len(), wrong[0]);
    crashes += more;
    for record in &blinded {
        index.add_record(record);
    }
    index.remove_all(&some);
    // After a restart, the packs still have the whole ones, too, until the next prune.
    let mut again = disk.recover().index;
    assert!(some.iter().all(|name| again.envelope(&name.root).is_some()));
    let names = again.prunable(&NOTHING_MORE);
    assert!(some.iter().all(|name| names.contains(name)));
    again.remove_all(&names);
    let jobs = index.packable(u64::MAX, 8);
    let numbers = |jobs: &[(Name, Vec<Name>)]| -> Vec<u64> {
        jobs.iter().map(|(pack, _)| pack.number).collect()
    };
    assert_eq!(numbers(&jobs), [0, 1]);
    assert_eq!(numbers(&again.packable(u64::MAX, 8)), [0, 1]);
    let actions = packing_actions(&disk, &jobs);
    let (more, wrong) = crash_while(&mut disk, &actions, &wanted, 0);
    assert!(wrong.is_empty(), "{}: {}", wrong.len(), wrong[0]);
    crashes += more;
    let index = disk.recover().index;
    assert!(index.packable(u64::MAX, 8).is_empty());
    for record in &blinded {
        let (root, pack) = (&record.name.root, record.name.pack().unwrap());
        assert_eq!(index.envelope(root), None);
        let there = one_packed(&pack, &disk.read(&pack).unwrap(), &record.name);
        assert_eq!(there.as_ref(), Some(record));
    }
    assert!(crashes > 1000, "only {crashes}");
    println!("{crashes} crashes");
}

/// Columns with so many bytes, half of which look random.
fn some_columns(slot: u64, numbers: &[u64], size: usize) -> Vec<(u64, Vec<u8>)> {
    let mut all = Vec::new();
    for number in numbers {
        let mut noise = Noise(slot * 1000 + number);
        let ssz = (0..size)
            .map(|i| if i % 64 < 32 { noise.next() as u8 } else { 0 })
            .collect();
        all.push((*number, ssz));
    }
    all
}

fn packed_of(records: &[Record]) -> Vec<Packed> {
    let mut blocks = Vec::new();
    for record in records {
        assert_eq!(ColumnPack::add(&mut blocks, record), Some(true));
    }
    blocks
}

#[test]
fn each_column_comes_back_from_a_pack() {
    let mut records = Vec::new();
    let mut size = 0;
    for slot in (128..192).step_by(3) {
        let columns = some_columns(slot, &[127, 0, 64, 63], 2000 + slot as usize);
        // Those of one block come in several files, as after the node began to keep more.
        let (alone, together) = columns.split_first().unwrap();
        records.push(Record::column(
            slot,
            root_of(slot),
            alone.0,
            alone.1.clone(),
        ));
        records.push(Record::columns(slot, root_of(slot), together.to_vec()).unwrap());
        size += columns.iter().map(|(_, ssz)| ssz.len()).sum::<usize>();
    }
    let blocks = packed_of(&records);
    let pack = ColumnPack::make(2, blocks.clone()).unwrap();
    let name = Name::numbered(Kind::ColumnPack, 2);
    assert_eq!(pack.name, name);
    // Columns that never had a file give the same pack, in whatever order they come.
    let mut loose = Vec::new();
    for slot in (128..192).step_by(3) {
        let columns = some_columns(slot, &[127, 0, 64, 63], 2000 + slot as usize);
        let one = Loose::new(slot, root_of(slot), columns).unwrap();
        assert_eq!(one.pack(), name);
        assert_eq!(ColumnPack::add_loose(&mut loose, &one), Some(true));
    }
    assert_eq!(ColumnPack::make(2, loose), Some(pack.clone()));
    let bytes = pack.to_bytes();
    assert!(bytes.len() < size * 7 / 10, "{} of {size}", bytes.len());
    assert_eq!(Record::read(&name, bytes.clone()), Ok(pack.clone()));
    assert_eq!(ColumnPack::blocks(&pack), Ok(blocks.clone()));
    let table = column_table_of(&name, &bytes).unwrap();
    assert_eq!(
        table.names(),
        blocks.iter().map(Packed::name).collect::<Vec<_>>()
    );
    for record in &records {
        for (column, ssz) in record.all_columns().unwrap() {
            let found = one_packed_column(&name, &bytes, &record.name.root, column);
            assert_eq!(found.as_deref(), Some(ssz));
        }
    }
    assert_eq!(one_packed_column(&name, &bytes, &root_of(128), 1), None);
    assert_eq!(one_packed_column(&name, &bytes, &root_of(129), 0), None);

    // In whatever order they come, the pack is the same, and what it has isn't new.
    let mut turned = blocks.clone();
    turned.reverse();
    assert_eq!(ColumnPack::make(2, turned), Some(pack));
    let mut again = blocks.clone();
    for record in &records {
        assert_eq!(ColumnPack::add(&mut again, record), Some(false));
    }
    assert_eq!(again, blocks);
    // Another column of the same name can't be in it too, nor what isn't a column.
    let other = Record::column(128, root_of(128), 0, vec![1; 9]);
    assert_eq!(ColumnPack::add(&mut again, &other), None);
    let envelope = Record::envelope(130, root_of(130), vec![1; 50]);
    assert_eq!(ColumnPack::add(&mut again, &envelope), None);
    assert_eq!(again, blocks);
    // Those of other slots don't belong into it, nor a block twice, nor one without columns.
    assert_eq!(ColumnPack::make(1, blocks.clone()), None);
    let mut twice = blocks.clone();
    twice.push(blocks[3].clone());
    assert_eq!(ColumnPack::make(2, twice), None);
    let mut empty = blocks;
    empty[5].columns.clear();
    assert_eq!(ColumnPack::make(2, empty), None);
    assert_eq!(ColumnPack::make(2, Vec::new()), None);
}

#[test]
fn changes_in_a_pack_of_columns_are_noticed() {
    let mut records = Vec::new();
    for slot in [64, 65, 127] {
        records
            .push(Record::columns(slot, root_of(slot), some_columns(slot, &[2, 9], 90)).unwrap());
    }
    let pack = ColumnPack::make(1, packed_of(&records)).unwrap();
    let name = pack.name;
    let bytes = pack.to_bytes();
    let end = ColumnPack::table_end(&bytes).unwrap() as usize;
    for bit in 0..bytes.len() * 8 {
        let mut changed = bytes.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(Record::read(&name, changed.clone()).is_err(), "bit {bit}");
        let mut spoiled = 0;
        for record in &records {
            for (column, ssz) in record.all_columns().unwrap() {
                match one_packed_column(&name, &changed, &record.name.root, column) {
                    Some(found) => assert_eq!(found, ssz, "bit {bit}"),
                    None => spoiled += 1,
                }
            }
        }
        // In the head and the table it spoils all, and elsewhere at most one block.
        if bit / 8 < end {
            assert_eq!(spoiled, 6, "bit {bit}");
        } else {
            assert!((1..=2).contains(&spoiled), "bit {bit}: {spoiled}");
        }
    }
    for size in 0..bytes.len() {
        assert!(Record::read(&name, bytes[..size].to_vec()).is_err());
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Record::read(&name, longer), Err(Fault::Length));
    let other = Name::numbered(Kind::ColumnPack, 0);
    assert_eq!(Record::read(&other, bytes.clone()), Err(Fault::Name));
    assert!(column_table_of(&other, &bytes).is_none());
    // Tables that can't be, even with the right checksum.
    for (place, value) in [
        (0, u64::MAX),
        (0, 5000),
        (0, 2),
        (0, 4),
        (8, 1),
        (64, u64::MAX),
    ] {
        let mut wrong = pack.clone();
        wrong.content[place..place + 8].copy_from_slice(&u64::to_le_bytes(value));
        assert!(
            Record::read(&name, wrong.to_bytes()).is_err(),
            "{place} {value}"
        );
        assert!(ColumnPack::blocks(&wrong).is_err());
    }
}

#[test]
fn columns_wait_until_all_of_them_are_here() {
    let keep = Keep {
        blocks_from: 0,
        columns_from: 0,
        periods_from: 0,
    };
    let mut index = done(&deeds(210, &keep)).recover().index;
    let packs = |index: &Index, from, most| -> Vec<u64> {
        let jobs = index.columns_packable(from, most);
        jobs.iter().map(|(pack, _)| pack.number).collect()
    };
    // Unlike blocks, they don't wait for whole envelopes.
    assert_eq!(packs(&index, 0, 8), [0, 1, 2]);
    assert_eq!(packs(&index, 0, 2), [0, 1]);
    // While older blocks lack columns that the node keeps now, those next to them wait.
    assert_eq!(packs(&index, 1, 8), [1, 2]);
    assert_eq!(packs(&index, 70, 8), [2]);
    assert!(packs(&index, 128, 8).is_empty());
    for (pack, names) in index.columns_packable(0, 8) {
        assert!(names.len() > 40);
        for name in names {
            assert_eq!(name.pack(), Some(pack));
            assert_eq!(index.column(&name.root, 17), Some(name));
        }
    }
    let history = History {
        oldest: Place {
            slot: 70,
            root: root_of(70),
        },
        parent: root_of(69),
    };
    index.add_record(&Record::history(90_000, &history));
    assert_eq!(packs(&index, 0, 8), [2]);

    // Once they are packed, one name stands for all columns of a block, until the pack goes.
    let (pack, names) = index.columns_packable(0, 1).remove(0);
    let block = names[0].root;
    let packed = Name::of_columns(names[0].slot, block, 1 << 17 | 1 << 90);
    index.add_packed(&pack, &[packed]);
    index.remove_all(&names);
    index.end_packing(&pack);
    assert!(packs(&index, 0, 8).is_empty());
    assert_eq!(index.column(&block, 90), Some(packed));
    assert_eq!(index.columns(&block, &[3, 17, 90]), [17, 90]);
    index.remove(&pack);
    assert_eq!(index.column(&block, 90), None);
    // A file that comes later makes its pack wait for it.
    index.add(&Name::of_column(names[0].slot, block, 4));
    assert_eq!(packs(&index, 0, 8), [2]);
}

/// Where a node goes on in `deeds` after a start that found these pointers.
fn place_after(deeds: &[Deed], found: Option<Pointers>) -> usize {
    match found {
        Some(head) => {
            1 + deeds
                .iter()
                .position(|deed| matches!(deed, Deed::Point(p) if *p == head))
                .unwrap()
        }
        None => 0,
    }
}

/// How many deeds a node does after a start before the power fails.
const GOES_ON: usize = 12;

/// The program is killed before and during each action, and the kernel keeps all that it did,
/// synced or not. Then it starts again and goes on for some deeds, and the power fails at some
/// step of them. Gives how often that was, and what went wrong.
fn kill_everywhere(deeds: &[Deed], skips_opening: bool) -> (usize, Vec<String>) {
    let written = written(deeds);
    let mut noise = Noise(21);
    let mut disk = Disk {
        skips_opening,
        ..Disk::default()
    };
    let mut crashes = 0;
    let mut wrong = Vec::new();
    for (action, least) in &actions_of(deeds) {
        for during in [None, Some(action)] {
            let mut killed = disk.clone();
            if let Some(action) = during {
                killed.perform_part(action, &mut noise);
            }
            let recovered = killed.recover();
            let mut index = recovered.index;
            let place = place_after(deeds, recovered.found.map(|found| found.pointers));
            let mut ahead = Vec::new();
            for deed in deeds.iter().skip(place).take(GOES_ON) {
                let (actions, records, names) = deed_actions(&index, deed);
                ahead.extend(actions);
                records.iter().for_each(|record| index.add_record(record));
                index.remove_all(&names);
            }
            for _ in 0..4 {
                let stop = noise.below(ahead.len() + 1);
                let mut copy = killed.clone();
                for action in &ahead[..stop] {
                    copy.perform(action);
                }
                copy.crash(ahead.get(stop), Loss::Random, &mut noise);
                crashes += 1;
                if let Err(error) = check_envelopes(&mut copy, least, &written) {
                    wrong.push(error);
                }
            }
        }
        disk.perform(action);
    }
    (crashes, wrong)
}

#[test]
fn a_start_after_a_kill_loses_nothing_if_the_power_fails() {
    let deeds = blinding_deeds(48);
    let (crashes, wrong) = kill_everywhere(&deeds, false);
    assert!(
        wrong.is_empty(),
        "{} of {crashes}: {}",
        wrong.len(),
        wrong[0]
    );
    assert!(crashes > 2_000, "only {crashes}");
    // Without the syncs of a start, a whole envelope goes while its blinded one may be lost.
    let (_, wrong) = kill_everywhere(&deeds, true);
    assert!(!wrong.is_empty());
    println!("{crashes} crashes");
}

/// The same while old blocks and columns are packed: after a kill, the start packs again and
/// removes the files that a pack has, which may not be on the disk yet.
fn kill_while_packing(skips_opening: bool) -> (usize, Vec<String>) {
    let (mut disk, wanted) = before_packing(210);
    disk.skips_opening = skips_opening;
    let keep = Keep {
        blocks_from: 0,
        columns_from: 20,
        periods_from: 0,
    };
    let index = disk.clone().recover().index;
    let actions = packing_actions(&disk, &packable(&index, 8));
    let mut noise = Noise(22);
    let mut crashes = 0;
    let mut wrong = Vec::new();
    for action in &actions {
        for during in [None, Some(action)] {
            let mut killed = disk.clone();
            if let Some(action) = during {
                killed.perform_part(action, &mut noise);
            }
            // What a node does then, as in `packing_gets_to_its_end_however_often_it_crashes`.
            let mut index = killed.recover().index;
            let names = index.prunable(&keep);
            let mut ahead = removals(&names);
            index.remove_all(&names);
            let mut started = killed.clone();
            for action in &ahead {
                started.perform(action);
            }
            ahead.extend(packing_actions(&started, &packable(&index, 8)));
            for _ in 0..2 {
                let stop = noise.below(ahead.len() + 1);
                let mut copy = killed.clone();
                for action in &ahead[..stop] {
                    copy.perform(action);
                }
                copy.crash(ahead.get(stop), Loss::Random, &mut noise);
                crashes += 1;
                if let Err(error) = check_packed(&mut copy, &wanted, 0) {
                    wrong.push(error);
                }
            }
        }
        disk.perform(action);
    }
    (crashes, wrong)
}

#[test]
fn packing_again_after_a_kill_loses_nothing_if_the_power_fails() {
    let (crashes, wrong) = kill_while_packing(false);
    assert!(
        wrong.is_empty(),
        "{} of {crashes}: {}",
        wrong.len(),
        wrong[0]
    );
    assert!(crashes > 1_000, "only {crashes}");
    let (_, wrong) = kill_while_packing(true);
    assert!(!wrong.is_empty());
    println!("{crashes} crashes");
}
