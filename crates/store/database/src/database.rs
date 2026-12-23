// What a node calls.

use crate::folder::{Files, Folder};
use store::{
    Found, History, Index, Keep, KeyPair, Kind, Name, Part, Place, Pointers, Record, Recovery,
    Root, removals, writes,
};

/// With more files of keys than this, they become one.
const KEY_FILES: usize = 16;

pub struct Database {
    folder: Folder,
    index: Index,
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
        Ok(Restart {
            database: Database {
                folder,
                index: recovered.index,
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

    fn remove(&mut self, names: &[Name]) -> Result<(), String> {
        self.folder.perform_all(&removals(names))?;
        self.index.remove_all(names);
        Ok(())
    }

    /// The content of a record. `None` if it isn't there, or not whole.
    fn content(&self, name: Option<Name>) -> Result<Option<Vec<u8>>, String> {
        let Some(name) = name else {
            return Ok(None);
        };
        Ok(match self.folder.read(&name)? {
            Some(bytes) => match Record::read(&name, bytes) {
                Ok(record) => Some(record.content),
                Err(_) => None,
            },
            None => None,
        })
    }

    /// A signed block in SSZ, by the block's root.
    pub fn block(&self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.block(root))
    }

    /// The signed payload envelope of a block, in SSZ.
    pub fn envelope(&self, block: &Root) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.envelope(block))
    }

    /// A blob sidecar of a block, in SSZ.
    pub fn blob(&self, block: &Root, index: u64) -> Result<Option<Vec<u8>>, String> {
        self.content(self.index.blob(block, index))
    }

    /// A data column of a block, in SSZ.
    pub fn column(&self, block: &Root, column: u64) -> Result<Option<Vec<u8>>, String> {
        let Some(name) = self.index.column(block, column) else {
            return Ok(None);
        };
        if name.kind != Kind::Columns {
            return self.content(Some(name));
        }
        // The file has other columns, too, which needn't be read.
        let Some(start) = self.folder.read_part(&name, 0, Part::start(&name))? else {
            return Ok(None);
        };
        let Ok(part) = Part::find(&name, &start, column) else {
            return Ok(None);
        };
        match self.folder.read_part(&name, part.offset, part.size)? {
            Some(bytes) if part.is_whole(&bytes) => Ok(Some(bytes)),
            _ => Ok(None),
        }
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
    }

    /// Notes that another thread removed records, with `Files`.
    pub fn forget(&mut self, names: &[Name]) {
        self.index.remove_all(names);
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
