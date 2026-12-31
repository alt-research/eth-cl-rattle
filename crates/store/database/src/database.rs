// What a node calls.

use crate::folder::{Files, Folder};
use std::fs::File;
use std::sync::Arc;
use store::{
    Found, History, Index, Keep, KeyPair, Kind, Name, Part, Place, Pointers, Record, Recovery,
    Root, blinded_block_parts, removals, writes,
};

/// With more files of keys than this, they become one.
const KEY_FILES: usize = 16;

pub struct Database {
    folder: Folder,
    index: Index,
    /// What another thread is still writing, the oldest first. It can be read, but doesn't count
    /// as written.
    coming: Vec<Arc<Vec<Record>>>,
}

/// What was found at the start.
pub struct Restart {
    pub database: Database,
    /// Where to go on from. `None` in a new folder, or if no state in it can be read.
    pub found: Option<Found>,
    /// The blocks from the anchor on, in the order of their slots.
    pub blocks: Vec<Place>,
    /// Files that couldn't be read, for the log.
    pub broken: Vec<Name>,
}

impl Database {
    /// Opens a folder for a network, which goes by the root of its genesis validators. It
    /// finds the newest pointers that have all they need.
    pub fn open(path: &str, network: Root) -> Result<Restart, String> {
        let folder = Folder::open(path)?;
        let mut recovery = Recovery::new(network, &folder.list()?);
        while let Some(name) = recovery.next() {
            // A file that the disk can't give is as good as missing.
            recovery.take(folder.read(&name).unwrap_or(None));
        }
        let mut recovered = recovery.finish();
        if recovered.is_foreign {
            return Err(format!("{path} is of another network"));
        }
        // The newest history that can be read counts. One that can't is as good as missing.
        for name in recovered.index.history_files() {
            if let Some(bytes) = folder.read(&name).unwrap_or(None)
                && let Ok(record) = Record::read(&name, bytes)
            {
                recovered.index.add_record(&record);
                if recovered.index.history().is_some() {
                    break;
                }
            }
        }
        // What is in packs isn't needed for the start, but others ask for it.
        for pack in recovered.index.packs() {
            match folder.packed(&pack).unwrap_or(None) {
                Some(names) => recovered.index.add_packed(&pack, &names),
                None => recovered.broken.push(pack),
            }
        }
        Ok(Restart {
            database: Database {
                folder,
                index: recovered.index,
                coming: Vec::new(),
            },
            found: recovered.found,
            blocks: recovered.blocks,
            broken: recovered.broken,
        })
    }

    /// Writes records. When this returns, they outlast a crash. If it fails, then none of
    /// them counts as written.
    pub fn save(&mut self, records: &[Record]) -> Result<(), String> {
        self.folder.perform_all(&writes(records))?;
        for record in records {
            self.index.add_record(record);
        }
        Ok(())
    }

    /// Writes the pointers, once all that they point to is there.
    pub fn point(&mut self, pointers: Pointers) -> Result<(), String> {
        match self.index.point(pointers) {
            Ok(record) => self.save(&[record]),
            Err(missing) => Err(format!("the pointers lack something: {missing:?}")),
        }
    }

    /// Notes how far back the blocks go. What it names has to be saved before.
    pub fn save_history(&mut self, history: &History) -> Result<(), String> {
        match self.index.write_history(history) {
            Some(record) => self.save(&[record]),
            None => Err("the history's oldest block isn't there".to_string()),
        }
    }

    /// Removes what nothing needs any more. It's for when a new checkpoint is final.
    pub fn prune(&mut self, keep: &Keep) -> Result<usize, String> {
        let names = self.index.prunable(keep);
        self.remove(&names)?;
        Ok(names.len())
    }

    /// An unfinished genesis migration still needs the initial state and
    /// first history window, including the first possible successor. Packs
    /// are indivisible. Other states and sidecars expire on schedule.
    pub fn prune_around_genesis(&mut self, keep: &Keep, window: u64) -> Result<usize, String> {
        // Keep the index in step with the files, including payloads and
        // the rest of the last pack, even while it is being assembled.
        let through = window / store::PACK_SLOTS;
        let mut names = self.index.prunable(keep);
        names.retain(|name| match name.kind {
            Kind::State => name.slot != 0,
            Kind::Block | Kind::BlindedBlock | Kind::Envelope | Kind::Blinded => {
                name.slot / store::PACK_SLOTS > through
            }
            Kind::Pack => name.number > through,
            _ => true,
        });
        self.remove(&names)?;
        Ok(names.len())
    }

    fn remove(&mut self, names: &[Name]) -> Result<(), String> {
        self.folder.perform_all(&removals(names))?;
        self.index.remove_all(names);
        Ok(())
    }

    /// A record of a block that another thread is still writing.
    fn coming(&self, kind: Kind, block: &Root) -> Option<&Record> {
        for records in &self.coming {
            for record in records.iter() {
                if record.name.kind == kind && record.name.root == *block {
                    return Some(record);
                }
            }
        }
        None
    }

    /// The content of a record. `None` if it isn't there, or not whole.
    fn content(&self, name: Option<Name>) -> Result<Option<Vec<u8>>, String> {
        let Some(name) = name else {
            return Ok(None);
        };
        Ok(self.folder.record(&name)?.map(|record| record.content))
    }

    /// A signed block in SSZ, by the block's root, if it is there whole.
    pub fn block(&self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        if let Some(record) = self.coming(Kind::Block, root) {
            return Ok(Some(record.content.clone()));
        }
        self.content(self.index.block(root))
    }

    /// The same for a blinded one: what `Record::blinded_block` has, and `blinded_block_parts`
    /// reads. Another thread may blind an old block at any time, so if `block` has nothing, ask
    /// this.
    pub fn blinded_block(&self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.blinded_block(root))
    }

    /// A signed block in SSZ, for those who don't need its transactions and withdrawals. In an
    /// old one these lists may be empty.
    pub fn block_or_blinded(&self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        if let Some(ssz) = self.block(root)? {
            return Ok(Some(ssz));
        }
        let Some(content) = self.blinded_block(root)? else {
            return Ok(None);
        };
        Ok(blinded_block_parts(&content).map(|parts| parts.ssz.to_vec()))
    }

    /// The signed payload envelope of a block, in SSZ, if it is there whole.
    pub fn envelope(&self, block: &Root) -> Result<Option<Vec<u8>>, String> {
        if let Some(record) = self.coming(Kind::Envelope, block) {
            return Ok(Some(record.content.clone()));
        }
        self.content(self.index.envelope(block))
    }

    /// The same for a blinded one: what `Record::blinded` has, and `blinded_parts` reads.
    pub fn blinded(&self, block: &Root) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.blinded(block))
    }

    /// A blob sidecar of a block, in SSZ.
    pub fn blob(&self, block: &Root, index: u64) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.blob(block, index))
    }

    /// A data column of a block, in SSZ.
    pub fn column(&self, block: &Root, column: u64) -> Result<Option<Vec<u8>>, String> {
        if let Some(record) = self.coming_column(block, column) {
            return Ok(match record.name.kind {
                Kind::Columns => record.one_column(column).map(|ssz| ssz.to_vec()),
                _ => Some(record.content.clone()),
            });
        }
        let Some(name) = self.index.column(block, column) else {
            return Ok(None);
        };
        if name.kind != Kind::Columns {
            let alone = self.content(Some(name))?;
            return match alone {
                Some(ssz) => Ok(Some(ssz)),
                None => self.folder.packed_column(&name, column),
            };
        }
        // The file has other columns, too, which needn't be read. If there is none, it went into
        // a pack.
        let Some(start) = self.folder.read_part(&name, 0, Part::start(&name))? else {
            return self.folder.packed_column(&name, column);
        };
        let Ok(part) = Part::find(&name, &start, column) else {
            return Ok(None);
        };
        match self.folder.read_part(&name, part.offset, part.size)? {
            Some(bytes) if part.is_whole(&bytes) => Ok(Some(bytes)),
            _ => Ok(None),
        }
    }

    fn coming_column(&self, block: &Root, column: u64) -> Option<&Record> {
        for records in &self.coming {
            for record in records.iter() {
                if record.name.has_column(block, column) {
                    return Some(record);
                }
            }
        }
        None
    }

    /// The slot of a block, if it can be read. The next two are for its payload and columns.
    pub fn slot_of_block(&self, root: &Root) -> Option<u64> {
        match self.coming(Kind::Block, root) {
            Some(record) => Some(record.name.slot),
            None => self.index.slot_of_block(root),
        }
    }

    /// The parent of a block, if the block was read or written since the start. That is so for
    /// all from the oldest anchor on.
    pub fn parent_of_block(&self, root: &Root) -> Option<Root> {
        match self.coming(Kind::Block, root) {
            Some(record) => Some(record.parent),
            None => self.index.parent_of_block(root),
        }
    }

    /// The slot of a block's envelope, whole or blinded.
    pub fn slot_of_envelope(&self, block: &Root) -> Option<u64> {
        let name = match self.coming(Kind::Envelope, block) {
            Some(record) => Some(record.name),
            None => self.index.envelope(block).or(self.index.blinded(block)),
        };
        Some(name?.slot)
    }

    pub fn slot_of_column(&self, block: &Root, column: u64) -> Option<u64> {
        let name = match self.coming_column(block, column) {
            Some(record) => Some(record.name),
            None => self.index.column(block, column),
        };
        Some(name?.slot)
    }

    /// The blocks that can be read from one slot up to another, in the order of their slots.
    pub fn blocks_between(&self, first: u64, last: u64) -> Vec<Place> {
        let mut places = self.index.blocks_between(first, last);
        for records in &self.coming {
            for record in records.iter() {
                let Name {
                    kind, slot, root, ..
                } = record.name;
                let is_new = kind == Kind::Block
                    && (first..=last).contains(&slot)
                    && !places.iter().any(|place| place.root == root);
                if is_new {
                    places.push(Place { slot, root });
                }
            }
        }
        places.sort_by_key(|place| place.slot);
        places
    }

    /// What a light client gets to know of a block.
    pub fn light(&self, block: &Root) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.light(block))
    }

    /// The data of light clients for a period.
    pub fn period(&self, period: u64) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.period(period))
    }

    /// What is on the disk.
    pub fn index(&self) -> &Index {
        &self.index
    }

    /// The folder, for another thread that reads, or writes what this is told of later.
    pub fn files(&self) -> Files {
        self.folder.files()
    }

    /// The folder's lock, for as long as other threads may write.
    pub fn lock(&self) -> Arc<File> {
        self.folder.lock()
    }

    /// Notes records that another thread is going to write, with `Files`. Blocks, payloads and
    /// columns among them can be read from now on, but nothing counts as written until
    /// `learn_records` is told of the same records.
    pub fn expect(&mut self, records: &Arc<Vec<Record>>) {
        self.coming.push(Arc::clone(records));
    }

    /// Notes records that another thread wrote, with `Files`.
    pub fn learn(&mut self, names: &[Name]) {
        for name in names {
            self.index.add(name);
        }
    }

    /// The same with the records themselves, for what their content tells, such as a block's
    /// parent or a history.
    pub fn learn_records(&mut self, records: &[Record]) {
        for record in records {
            self.index.add_record(record);
        }
        let first = records.first().map(|record| record.name);
        self.coming
            .retain(|coming| coming.first().map(|record| record.name) != first);
    }

    /// Notes that another thread removed records, with `Files`.
    pub fn forget(&mut self, names: &[Name]) {
        self.index.remove_all(names);
    }

    /// Notes that another thread put records into a pack, with `Files`, or blinded some in it, and
    /// which files of columns it removed after that.
    pub fn learn_packed(&mut self, pack: &Name, names: &[Name], gone: &[Name]) {
        if !names.is_empty() {
            self.index.add_packed(pack, names);
        }
        if !gone.is_empty() {
            self.index.remove_all(gone);
        }
        self.index.end_packing(pack);
    }

    /// Notes that another thread put columns into a pack that had no files of their own, with
    /// `Files`. Files that belong into it, too, are still to come there.
    pub fn learn_columns(&mut self, pack: &Name, names: &[Name]) {
        self.index.add_packed(pack, names);
    }

    /// Removes the payload of a block, which turned out to be invalid.
    pub fn remove_envelope(&mut self, block: &Root) -> Result<(), String> {
        match self.index.envelope(block) {
            Some(name) => self.remove(&[name]),
            None => Ok(()),
        }
    }

    /// From now on, it keeps an archive: all final blocks, diffs, and the oldest state of
    /// each window of so many slots.
    pub fn keep_archive(&mut self, window: u64) {
        self.index.keep_archive(window);
    }

    /// Adds public keys that were decompressed since the last time.
    pub fn save_keys(&mut self, pairs: &[KeyPair]) -> Result<(), String> {
        if pairs.is_empty() {
            return Ok(());
        }
        self.save(&[Record::keys(self.index.next_number(), pairs)])
    }

    /// All public keys that were saved. Files with keys that can't be read are left out,
    /// since keys can be decompressed again. Many small files become one.
    pub fn keys(&mut self) -> Result<Vec<KeyPair>, String> {
        let names = self.index.keys();
        let mut pairs = Vec::new();
        let mut is_whole = true;
        for name in &names {
            // The checksum says that the coordinates are those that were saved.
            match self.folder.read(name)? {
                Some(bytes) => match Record::read(name, bytes) {
                    Ok(record) => pairs.extend_from_slice(&record.pairs()),
                    Err(_) => is_whole = false,
                },
                None => is_whole = false,
            }
        }
        if names.len() > KEY_FILES || !is_whole {
            self.save_keys(&pairs)?;
            self.remove(&names)?;
        }
        Ok(pairs)
    }
}
