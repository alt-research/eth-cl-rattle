// The folder on the disk. Each function here does one thing that `store` asks for.

use crate::disk::sync;
use crate::locks::Mutex;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use store::{
    Action, ColumnPack, FOLDERS, Kind, Loose, Maker, Name, Pack, Packed, Record, SLASHER_FOLDERS,
    is_unfinished, opening, removals, stands_for, unpack_column, writes_together,
};

/// Takes out of old blocks what can be had again from elsewhere, before they go into a pack.
pub trait Blind {
    /// The blinded ones of some blocks, in the same order. `None` for one that has to stay whole,
    /// and so are those that are left out at the end. It gets as many at once as
    /// `BLOCKS_AT_ONCE` and `BYTES_AT_ONCE` allow.
    fn blind(&mut self, blocks: &[Record]) -> Vec<Option<Record>>;
}

/// Leaves all blocks whole.
pub struct Whole;

impl Blind for Whole {
    fn blind(&mut self, _: &[Record]) -> Vec<Option<Record>> {
        Vec::new()
    }
}

/// So many blocks are blinded at once at most, which is what an execution client has to give the
/// bodies of in one answer.
const BLOCKS_AT_ONCE: usize = 32;

/// No more are added to them once they have so many bytes.
const BYTES_AT_ONCE: usize = 1 << 23;

/// The files whose columns go into one pack have at most so many bytes together, as the pack is
/// in memory while it is made. A node that keeps all columns can have more, but in few files.
const MOST_COLUMNS: u64 = 1 << 26;

/// While it's locked, no other program that asks can use the folder.
const LOCK: &str = "lock";

/// A folder that this program alone uses.
pub struct Folder {
    path: String,
    /// The folders in it that hold records: the node's, or the slasher's.
    folders: &'static [&'static str],
    /// The groups of packs that were read last, one for each kind of record. Whoever asks for
    /// a block often asks for its neighbours, too.
    opened: Mutex<Vec<Opened>>,
    /// The lock ends when this file is closed, even if the program is killed.
    lock: Arc<File>,
}

/// The same folder, for another thread of the program that holds the lock. It reads, and
/// writes records that the database is told of afterwards.
pub struct Files {
    path: String,
}

impl Folder {
    /// Opens a folder, and makes it if it's new.
    pub fn open(path: &str) -> Result<Folder, String> {
        Folder::open_with(path, &FOLDERS)
    }

    /// Opens the slasher's folder, and makes it if it's new.
    pub fn open_slasher(path: &str) -> Result<Folder, String> {
        Folder::open_with(path, &SLASHER_FOLDERS)
    }

    /// The same for a folder with other folders in it, such as the slasher's.
    pub fn open_with(path: &str, folders: &'static [&'static str]) -> Result<Folder, String> {
        let told = |error| format!("{path}: {error}");
        for folder in folders {
            fs::create_dir_all(format!("{path}/{folder}")).map_err(told)?;
        }
        let lock = File::create(format!("{path}/{LOCK}")).map_err(told)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(format!("{path} is in use by another program"));
            }
            Err(TryLockError::Error(error)) => return Err(told(error)),
        }
        // The folder may be new itself, and then its name is in the one above.
        for folder in [path.to_string(), format!("{path}/..")] {
            File::open(&folder)
                .and_then(|file| sync(&file))
                .map_err(|error| format!("{folder}: {error}"))?;
        }
        // A program that was killed may have left names that aren't on the disk yet.
        for action in opening(folders) {
            perform(path, &action)?;
        }
        Ok(Folder {
            path: path.to_string(),
            folders,
            opened: Mutex::new(Vec::new()),
            lock: Arc::new(lock),
        })
    }

    /// The names of all records. Files that were being written when the program stopped
    /// are removed. Those with other names aren't touched.
    pub fn list(&self) -> Result<Vec<Name>, String> {
        self.list_of(self.folders)
    }

    /// The same for some of the folders.
    pub fn list_of(&self, folders: &[&str]) -> Result<Vec<Name>, String> {
        let mut names = Vec::new();
        for folder in folders {
            let path = format!("{}/{folder}", self.path);
            for entry in fs::read_dir(&path).map_err(|error| format!("{path}: {error}"))? {
                let entry = entry.map_err(|error| format!("{path}: {error}"))?;
                let Ok(file) = entry.file_name().into_string() else {
                    continue;
                };
                if is_unfinished(&file) {
                    self.perform(&Action::Remove {
                        path: format!("{folder}/{file}"),
                    })?;
                } else if let Some(name) = Name::read(folder, &file) {
                    names.push(name);
                }
            }
        }
        Ok(names)
    }

    /// The bytes of a file. `None` if there is none.
    pub fn read(&self, name: &Name) -> Result<Option<Vec<u8>>, String> {
        read(&self.path, name)
    }

    /// A record, if it is there and whole, in its own file or in a pack.
    pub fn record(&self, name: &Name) -> Result<Option<Record>, String> {
        for opened in self.opened.lock().iter() {
            if let Some(record) = opened.record(name) {
                return Ok(Some(record));
            }
        }
        if let Some(record) = read_alone(&self.path, name)? {
            return Ok(Some(record));
        }
        let Some(opened) = open_packed(&self.path, name)? else {
            return Ok(None);
        };
        let record = opened.record(name);
        let mut last = self.opened.lock();
        last.retain(|other| other.kind != opened.kind);
        last.push(opened);
        Ok(record)
    }

    /// The names of all records in a pack. `None` if it can't be read.
    pub fn packed(&self, pack: &Name) -> Result<Option<Vec<Name>>, String> {
        let path = format!("{}/{}", self.path, pack.path());
        let Some(mut file) = open(&path)? else {
            return Ok(None);
        };
        Ok(if pack.kind == Kind::ColumnPack {
            read_column_table(&mut file, pack, &path)?.map(|table| table.names())
        } else {
            read_table(&mut file, pack, &path)?.map(|table| table.names())
        })
    }

    /// One of the columns of a block that are in a pack. The name is that of a file with them.
    /// `None` if it isn't there, or not whole.
    pub fn packed_column(&self, name: &Name, column: u64) -> Result<Option<Vec<u8>>, String> {
        let Some(pack) = name.pack() else {
            return Ok(None);
        };
        let path = format!("{}/{}", self.path, pack.path());
        let Some(mut file) = open(&path)? else {
            return Ok(None);
        };
        let Some(table) = read_column_table(&mut file, &pack, &path)? else {
            return Ok(None);
        };
        let Some(section) = table.section(&name.root) else {
            return Ok(None);
        };
        let (offset, size) = section.rows();
        let Some(rows) = read_at(&mut file, offset, size, &path)? else {
            return Ok(None);
        };
        // Only the checksum of the column says whether its row is right.
        let Some(part) = section.find(&rows, column) else {
            return Ok(None);
        };
        if part.size > MOST_COLUMNS {
            return Ok(None);
        }
        Ok(match read_at(&mut file, part.offset, part.size, &path)? {
            Some(bytes) if part.is_whole(&bytes) => unpack_column(&bytes),
            _ => None,
        })
    }

    /// The folder for another thread.
    pub fn files(&self) -> Files {
        Files {
            path: self.path.clone(),
        }
    }

    /// The folder's lock, which lasts while anyone holds it. A program holds it until its
    /// threads have stopped writing, also after the database is gone: else another program
    /// could take the folder while a pack or a block is half written.
    pub fn lock(&self) -> Arc<File> {
        Arc::clone(&self.lock)
    }

    /// Some bytes of a file. `None` if there is no such file, or if it ends before.
    pub fn read_part(
        &self,
        name: &Name,
        offset: u64,
        size: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let path = format!("{}/{}", self.path, name.path());
        let mut bytes = vec![0; size as usize];
        let read = File::open(&path).and_then(|mut file| {
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut bytes)
        });
        match read {
            Ok(()) => Ok(Some(bytes)),
            Err(error)
                if error.kind() == ErrorKind::NotFound
                    || error.kind() == ErrorKind::UnexpectedEof =>
            {
                Ok(None)
            }
            Err(error) => Err(format!("{path}: {error}")),
        }
    }

    pub fn perform(&self, action: &Action) -> Result<(), String> {
        perform(&self.path, action)
    }

    /// Does all in order, and stops at the first that fails. What comes after a failed
    /// sync or write would rely on it.
    pub fn perform_all(&self, actions: &[Action]) -> Result<(), String> {
        for action in actions {
            self.perform(action)?;
        }
        Ok(())
    }
}

impl Files {
    /// A record, if it is there and whole, in its own file or in a pack.
    pub fn read(&self, name: &Name) -> Result<Option<Record>, String> {
        if let Some(record) = read_alone(&self.path, name)? {
            return Ok(Some(record));
        }
        Ok(match open_packed(&self.path, name)? {
            Some(opened) => opened.record(name),
            None => None,
        })
    }

    /// Puts records that have files of their own into a pack, and then removes those files. What
    /// the pack had already stays in it, but `blind` may make its whole blocks smaller, too.
    /// Those that can't be read stay as they are, and so do those that a full pack has no room
    /// for. Gives the names of the records that are in the pack now.
    ///
    /// Whoever reads one of them meanwhile finds it: its own file goes once the pack is on the
    /// disk, and is looked for first. A block may be blinded in the pack before the database
    /// knows it.
    pub fn pack<B: Blind>(
        &self,
        pack: &Name,
        names: &[Name],
        blind: &mut B,
    ) -> Result<Vec<Name>, String> {
        let mut packing = Packing {
            maker: Maker::new(pack.number),
            waiting: Vec::new(),
            bytes: 0,
            is_new: false,
            done: Vec::new(),
        };
        if let Some(bytes) = read(&self.path, pack)?
            && !packing.take_pack(pack, bytes, blind)
        {
            // Then nothing takes its place, as someone may still get something out of it.
            return Ok(Vec::new());
        }
        for name in names {
            let Some(record) = read_alone(&self.path, name)? else {
                continue;
            };
            match packing.maker.has(&record) {
                // A crash came before its own file was gone.
                Some(true) => packing.done.push(*name),
                Some(false) => {}
                None => {
                    packing.take(record, true, blind);
                }
            }
        }
        packing.end_batch(true, blind);
        let packed = packing.maker.names();
        if packing.is_new {
            let Some(record) = packing.maker.finish() else {
                return Err(format!("{} can't be made", pack.path()));
            };
            self.write(&[record])?;
        }
        self.remove(&packing.done)?;
        Ok(packed)
    }

    /// The same for columns. Gives the names of what is in the pack now, with one name for all
    /// columns of a block, and those of the files that are gone.
    pub fn pack_columns(
        &self,
        pack: &Name,
        names: &[Name],
    ) -> Result<(Vec<Name>, Vec<Name>), String> {
        let mut size = size_of(&self.path, pack)?.unwrap_or(0);
        for name in names {
            size = size.saturating_add(size_of(&self.path, name)?.unwrap_or(0));
        }
        if size > MOST_COLUMNS {
            return Ok((Vec::new(), Vec::new()));
        }
        let Some(mut blocks) = self.columns_in(pack)? else {
            return Ok((Vec::new(), Vec::new()));
        };
        let mut done = Vec::new();
        let mut is_new = false;
        for name in names {
            let Some(record) = read_alone(&self.path, name)? else {
                continue;
            };
            if let Some(has_new) = ColumnPack::add(&mut blocks, &record) {
                is_new = is_new || has_new;
                done.push(*name);
            }
        }
        let packed = names_of(&blocks);
        if is_new {
            let Some(record) = ColumnPack::make(pack.number, blocks) else {
                return Err(format!("{} can't be made", pack.path()));
            };
            self.write(&[record])?;
        }
        self.remove(&done)?;
        Ok((packed, done))
    }

    /// Writes columns that have no files into their pack, beside what it has already. When this
    /// returns, they outlast a crash. Gives the names of what is in the pack now. `None` if they
    /// can't be in it, and then nothing was written.
    pub fn write_columns(
        &self,
        pack: &Name,
        columns: &[Loose],
    ) -> Result<Option<Vec<Name>>, String> {
        let Some(mut blocks) = self.columns_in(pack)? else {
            return Ok(None);
        };
        let mut is_new = false;
        for loose in columns {
            match ColumnPack::add_loose(&mut blocks, loose) {
                Some(has_new) => is_new = is_new || has_new,
                None => return Ok(None),
            }
        }
        let packed = names_of(&blocks);
        if is_new {
            let Some(record) = ColumnPack::make(pack.number, blocks) else {
                return Ok(None);
            };
            self.write(&[record])?;
        }
        Ok(Some(packed))
    }

    /// What a pack of columns has, which is nothing if there is none yet. `None` if it can't be
    /// read. Then nothing takes its place, as someone may still get something out of it.
    fn columns_in(&self, pack: &Name) -> Result<Option<Vec<Packed>>, String> {
        let Some(bytes) = read(&self.path, pack)? else {
            return Ok(Some(Vec::new()));
        };
        let there = Record::read(pack, bytes).and_then(|pack| ColumnPack::blocks(&pack));
        Ok(there.ok())
    }

    /// Writes records as the database does. When this returns, they outlast a crash.
    pub fn write(&self, records: &[Record]) -> Result<(), String> {
        self.write_together(&[records])
    }

    /// Writes the records of several jobs, in their order, and syncs each folder once for all
    /// of them. When this returns, they outlast a crash. If it fails, then none of them counts
    /// as written.
    pub fn write_together(&self, jobs: &[&[Record]]) -> Result<(), String> {
        for action in writes_together(jobs) {
            perform(&self.path, &action)?;
        }
        Ok(())
    }

    /// Removes records as the database does, for the database to forget afterwards.
    pub fn remove(&self, names: &[Name]) -> Result<(), String> {
        for action in removals(names) {
            perform(&self.path, &action)?;
        }
        Ok(())
    }
}

/// A pack that is being made of what there was, and what belongs into it.
struct Packing {
    maker: Maker,
    /// Whole blocks that wait until there are enough of them to be blinded together.
    waiting: Vec<Record>,
    bytes: usize,
    /// Whether anything changes.
    is_new: bool,
    /// The names of the files that can go once the pack is on the disk.
    done: Vec<Name>,
}

impl Packing {
    /// Takes all that is in a pack, group by group. `false` if it isn't whole.
    fn take_pack<B: Blind>(&mut self, name: &Name, bytes: Vec<u8>, blind: &mut B) -> bool {
        let Ok(pack) = Record::read(name, bytes) else {
            return false;
        };
        let Ok(table) = Pack::of(&pack) else {
            return false;
        };
        for group in 0..table.groups() {
            let Ok(records) = table.records_in(group, &pack.content) else {
                return false;
            };
            for record in records {
                if !self.take(record, false, blind) {
                    return false;
                }
            }
        }
        self.end_batch(false, blind)
    }

    /// Takes a record, from a file of its own or from the pack that there was. `false` if one from
    /// the pack doesn't fit any more.
    fn take<B: Blind>(&mut self, record: Record, is_alone: bool, blind: &mut B) -> bool {
        if record.name.kind != Kind::Block {
            return self.add(record.name, record, is_alone);
        }
        self.bytes = self.bytes.saturating_add(record.content.len());
        self.waiting.push(record);
        if self.waiting.len() < BLOCKS_AT_ONCE && self.bytes < BYTES_AT_ONCE {
            return true;
        }
        self.end_batch(is_alone, blind)
    }

    /// Blinds the blocks that wait, as far as possible, and adds them.
    fn end_batch<B: Blind>(&mut self, is_alone: bool, blind: &mut B) -> bool {
        self.bytes = 0;
        let blocks = std::mem::take(&mut self.waiting);
        if blocks.is_empty() {
            return true;
        }
        let mut blinded = blind.blind(&blocks).into_iter();
        let mut fits = true;
        for block in blocks {
            let name = block.name;
            let record = match blinded.next().flatten() {
                Some(blinded) if stands_for(&blinded, &block) => blinded,
                _ => block,
            };
            fits = self.add(name, record, is_alone) && fits;
        }
        fits
    }

    /// Adds a record that was there by a name.
    fn add(&mut self, name: Name, record: Record, is_alone: bool) -> bool {
        let is_new = is_alone || record.name != name;
        let fits = self.maker.add(record);
        if fits {
            self.is_new = self.is_new || is_new;
            if is_alone {
                self.done.push(name);
            }
        }
        fits
    }
}

/// The contents of a group of a pack.
struct Opened {
    kind: Kind,
    table: Pack,
    group: usize,
    contents: Vec<u8>,
}

impl Opened {
    fn record(&self, name: &Name) -> Option<Record> {
        if self.table.group_of(name) != Some(self.group) {
            return None;
        }
        self.table.record(name, &self.contents)
    }
}

/// The columns of each block in a pack, as the names of files with them.
fn names_of(blocks: &[Packed]) -> Vec<Name> {
    let mut names = Vec::with_capacity(blocks.len());
    for block in blocks {
        names.push(block.name());
    }
    names
}

/// Opens a file. `None` if there is none.
fn open(path: &str) -> Result<Option<File>, String> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

/// Some bytes of a file. `None` if it ends before.
fn read_at(file: &mut File, offset: u64, size: u64, path: &str) -> Result<Option<Vec<u8>>, String> {
    let mut bytes = vec![0; size as usize];
    let read = file
        .seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut bytes));
    match read {
        Ok(()) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

/// The table of a pack. `None` if it isn't whole.
fn read_table(file: &mut File, pack: &Name, path: &str) -> Result<Option<Pack>, String> {
    let Some(start) = read_at(file, 0, Pack::START, path)? else {
        return Ok(None);
    };
    let Some(end) = Pack::table_end(&start) else {
        return Ok(None);
    };
    Ok(match read_at(file, 0, end, path)? {
        Some(bytes) => Pack::read(pack, &bytes).ok(),
        None => None,
    })
}

/// The same for a pack of columns.
fn read_column_table(
    file: &mut File,
    pack: &Name,
    path: &str,
) -> Result<Option<ColumnPack>, String> {
    let Some(start) = read_at(file, 0, ColumnPack::START, path)? else {
        return Ok(None);
    };
    let Some(end) = ColumnPack::table_end(&start) else {
        return Ok(None);
    };
    Ok(match read_at(file, 0, end, path)? {
        Some(bytes) => ColumnPack::read(pack, &bytes).ok(),
        None => None,
    })
}

/// The group that has a record, if the record is in a pack that can be read. All of it comes
/// from one file, even if another takes that file's place meanwhile.
fn open_packed(folder: &str, name: &Name) -> Result<Option<Opened>, String> {
    let Some(pack) = name.pack() else {
        return Ok(None);
    };
    if pack.kind != Kind::Pack {
        return Ok(None);
    }
    let path = format!("{folder}/{}", pack.path());
    let Some(mut file) = open(&path)? else {
        return Ok(None);
    };
    let Some(table) = read_table(&mut file, &pack, &path)? else {
        return Ok(None);
    };
    let Some(group) = table.group_of(name) else {
        return Ok(None);
    };
    let Some((offset, size)) = table.place(group) else {
        return Ok(None);
    };
    let Some(bytes) = read_at(&mut file, offset, size, &path)? else {
        return Ok(None);
    };
    Ok(match table.open(group, &bytes) {
        Ok(contents) => Some(Opened {
            kind: name.kind,
            table,
            group,
            contents,
        }),
        Err(_) => None,
    })
}

/// A record, if it has a file of its own that is whole.
fn read_alone(folder: &str, name: &Name) -> Result<Option<Record>, String> {
    Ok(match read(folder, name)? {
        Some(bytes) => Record::read(name, bytes).ok(),
        None => None,
    })
}

/// How many bytes a file has. `None` if there is none.
fn size_of(folder: &str, name: &Name) -> Result<Option<u64>, String> {
    let path = format!("{folder}/{}", name.path());
    match fs::metadata(&path) {
        Ok(data) => Ok(Some(data.len())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

fn read(folder: &str, name: &Name) -> Result<Option<Vec<u8>>, String> {
    let path = format!("{folder}/{}", name.path());
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

fn perform(folder: &str, action: &Action) -> Result<(), String> {
    let full = |path: &str| format!("{folder}/{path}");
    let (done, path) = match action {
        Action::Create { path, bytes } => {
            let created = File::create(full(path)).and_then(|mut file| file.write_all(bytes));
            (created, path)
        }
        Action::Sync { path } | Action::SyncFolder { path } => {
            (File::open(full(path)).and_then(|file| sync(&file)), path)
        }
        Action::Rename { from, to } => (fs::rename(full(from), full(to)), to),
        Action::Remove { path } => {
            let removed = match fs::remove_file(full(path)) {
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                other => other,
            };
            (removed, path)
        }
    };
    done.map_err(|error| format!("{}: {error}", full(path)))
}
