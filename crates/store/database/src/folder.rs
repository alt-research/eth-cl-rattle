// The folder on the disk. Each function here does one thing that `store` asks for.

use crate::disk::sync;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use store::{
    Action, FOLDERS, Name, Record, SLASHER_FOLDERS, is_unfinished, removals, writes_together,
};

/// While it's locked, no other program that asks can use the folder.
const LOCK: &str = "lock";

/// A folder that this program alone uses.
pub struct Folder {
    path: String,
    /// The folders in it that hold records: the node's, or the slasher's.
    folders: &'static [&'static str],
    /// The lock ends when this file is closed, even if the program is killed.
    _lock: File,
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
        Ok(Folder {
            path: path.to_string(),
            folders,
            _lock: lock,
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

    /// The folder for another thread.
    pub fn files(&self) -> Files {
        Files {
            path: self.path.clone(),
        }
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
    /// A record, if its file is there and whole.
    pub fn read(&self, name: &Name) -> Result<Option<Record>, String> {
        Ok(match read(&self.path, name)? {
            Some(bytes) => Record::read(name, bytes).ok(),
            None => None,
        })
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
