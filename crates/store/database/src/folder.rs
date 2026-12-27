// The folder on the disk. Each function here does one thing that `store` asks for.

use crate::disk::sync;
use crate::locks::Mutex;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use store::{
    Action, ColumnPack, FOLDERS, Kind, Loose, MOST_PACKED, Name, Pack, Packed, Record,
    SLASHER_FOLDERS, is_unfinished, opening, removals, unpack_column, writes, writes_together,
};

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
    /// the pack had already stays in it. Large ones stay as they are, and so do those that
    /// can't be read. Gives the names of the records that are in the pack now.
    ///
    /// Whoever reads one of them meanwhile finds it: its own file goes once the pack is on the
    /// disk, and is looked for first.
    pub fn pack(&self, pack: &Name, names: &[Name]) -> Result<Vec<Name>, String> {
        let mut records = Vec::new();
        if let Some(bytes) = read(&self.path, pack)? {
            let there = Record::read(pack, bytes).and_then(|pack| Pack::records(&pack));
            match there {
                Ok(there) => records = there,
                // Then nothing takes its place, as someone may still get something out of it.
                Err(_) => return Ok(Vec::new()),
            }
        }
        let mut packed = Vec::new();
        for record in &records {
            packed.push(record.name);
        }
        let mut done = Vec::new();
        let mut is_new = false;
        for name in names {
            if !is_small(&self.path, name)? {
                continue;
            }
            let Some(record) = read_alone(&self.path, name)? else {
                continue;
            };
            match records.iter().find(|other| other.name == *name) {
                // A crash came before its own file was gone.
                Some(other) if *other == record => {}
                Some(_) => continue,
                None => {
                    records.push(record);
                    packed.push(*name);
                    is_new = true;
                }
            }
            done.push(*name);
        }
        if is_new {
            let Some(record) = Pack::make(pack.number, records) else {
                return Err(format!("{} can't be made", pack.path()));
            };
            for action in writes(&[record]) {
                perform(&self.path, &action)?;
            }
        }
        self.remove(&done)?;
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

/// Whether a record has a file of its own, and is small enough for a pack.
fn is_small(folder: &str, name: &Name) -> Result<bool, String> {
    // The content comes after a head.
    Ok(size_of(folder, name)?.is_some_and(|size| size <= MOST_PACKED as u64))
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
