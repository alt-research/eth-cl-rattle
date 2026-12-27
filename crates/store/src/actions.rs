// The order in which things reach the disk. A crash can come between any two of these
// steps or within one, and what wasn't synced may be lost or not.

use crate::names::{Kind, Name};
use crate::record::Record;

/// One thing to do in the database's folder.
#[derive(Clone, PartialEq, Debug)]
pub enum Action {
    /// Makes a file, or empties the one that is there, and writes its bytes.
    Create { path: String, bytes: Vec<u8> },
    /// Waits until a file's bytes are on the disk.
    Sync { path: String },
    /// Gives a file its name, in place of what had that before.
    Rename { from: String, to: String },
    /// Waits until the names in a folder are on the disk.
    SyncFolder { path: String },
    /// Removes a file, if it's there.
    Remove { path: String },
}

fn sync_folders(kinds: &[Kind], actions: &mut Vec<Action>) {
    for kind in kinds {
        actions.push(Action::SyncFolder {
            path: kind.folder().to_string(),
        });
    }
}

fn note(kinds: &mut Vec<Kind>, kind: Kind) {
    if !kinds.contains(&kind) {
        kinds.push(kind);
    }
}

/// Writes records. A record has its name only once all of its bytes are on the disk, so
/// under a name there is always a whole one. Each folder is synced once for all of them.
pub fn writes(records: &[Record]) -> Vec<Action> {
    writes_together(&[records])
}

/// The same for the records of several jobs, in their order. A disk syncs many files that are
/// all there in less time than one after the other.
pub fn writes_together(jobs: &[&[Record]]) -> Vec<Action> {
    let mut actions = Vec::new();
    let mut folders = Vec::new();
    for records in jobs {
        for record in *records {
            actions.push(Action::Create {
                path: record.name.unfinished_path(),
                bytes: record.to_bytes(),
            });
        }
    }
    for records in jobs {
        for record in *records {
            actions.push(Action::Sync {
                path: record.name.unfinished_path(),
            });
        }
    }
    for records in jobs {
        for record in *records {
            actions.push(Action::Rename {
                from: record.name.unfinished_path(),
                to: record.name.path(),
            });
            note(&mut folders, record.name.kind);
        }
    }
    sync_folders(&folders, &mut actions);
    actions
}

/// What a start does before it reads a name. A program that was killed leaves names that it
/// renamed or removed but didn't sync, and the start would go on from them: it would remove the
/// files whose records a pack or a blinded envelope has, while the power may still fail before
/// that pack is on the disk. So each folder is synced first.
pub fn opening(folders: &[&str]) -> Vec<Action> {
    let mut actions = Vec::with_capacity(folders.len());
    for folder in folders {
        actions.push(Action::SyncFolder {
            path: folder.to_string(),
        });
    }
    actions
}

/// Removes records. Pointers go first, so that none is left without what it points to.
pub fn removals(names: &[Name]) -> Vec<Action> {
    let mut actions = Vec::with_capacity(names.len().saturating_add(2));
    for name in names {
        if name.kind == Kind::Pointers {
            actions.push(Action::Remove { path: name.path() });
        }
    }
    if !actions.is_empty() {
        sync_folders(&[Kind::Pointers], &mut actions);
    }
    // If these come back after a crash, they are removed again later.
    for name in names {
        if name.kind != Kind::Pointers {
            actions.push(Action::Remove { path: name.path() });
        }
    }
    actions
}
