// Small files of a node that aren't records, such as its key: whatever moment a crash comes, the
// next start finds the old file or the new one, and never an empty one or a part.

use crate::disk::sync;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;

/// Only the owner may read these files, since one of them is the node's key.
const RIGHTS: u32 = 0o600;

/// Writes all bytes to PATH.part, waits until they are on the disk, gives them the name, and
/// waits until the name is on the disk too. The folder has to be there.
pub fn write_whole(path: &str, bytes: &[u8]) -> Result<(), String> {
    let part = format!("{path}.part");
    let told = |error| format!("{part}: {error}");
    // What a crash left behind may have other rights, which a file under its name would keep.
    match fs::remove_file(&part) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(told(error)),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(RIGHTS)
        .open(&part)
        .map_err(told)?;
    file.write_all(bytes).map_err(told)?;
    sync(&file).map_err(told)?;
    fs::rename(&part, path).map_err(|error| format!("{path}: {error}"))?;
    let folder = match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((folder, _)) => folder,
        None => ".",
    };
    sync_folder(folder)
}

/// Confirm the names even after a previous rename whose directory sync failed.
pub fn sync_folder(folder: &str) -> Result<(), String> {
    File::open(folder)
        .and_then(|folder| sync(&folder))
        .map_err(|error| format!("{folder}: {error}"))
}

/// Waits until the names of a folder and of those above it are on the disk, as far as its path
/// names them. Any of them may be new, and a folder whose name is lost takes with it all that is
/// in it.
pub fn sync_above(path: &str) -> Result<(), String> {
    let mut above = path.to_string();
    let mut is_nearest = true;
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        above.push_str("/..");
        match File::open(&above).and_then(|folder| sync(&folder)) {
            Ok(()) => {}
            Err(error) => {
                // Where this program may not even look, or what can't be synced, as in a folder
                // of the kernel's, it has made nothing.
                let is_foreign = error.kind() == ErrorKind::PermissionDenied
                    || error.kind() == ErrorKind::InvalidInput;
                if is_nearest || !is_foreign {
                    return Err(format!("{above}: {error}"));
                }
            }
        }
        is_nearest = false;
    }
    Ok(())
}
