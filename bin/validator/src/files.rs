// Files that are written whole or not at all, and removed for good: whatever moment a crash
// comes, the next start finds either the old file or the new one.

use crate::disk::sync;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

/// The rights of the files that are written here: only their owner may read them, since they
/// hold the key manager's token, passwords and keystores.
pub const RIGHTS: u32 = 0o600;

/// Bytes that nobody can guess.
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| format!("/dev/urandom: {error}"))?;
    Ok(bytes)
}

/// Waits until the names in a folder are on the disk.
pub fn sync_folder(path: &str) -> Result<(), String> {
    File::open(path)
        .and_then(|folder| sync(&folder))
        .map_err(|error| format!("{path}: {error}"))
}

/// Writes a file under a new name, waits until it is on the disk, and only then gives it its
/// name. The folder has to be there. The file is made with the rights `RIGHTS`, so it is never
/// open to others, not even for a moment.
pub fn save(folder: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
    replace(folder, name, bytes)?;
    Ok(())
}

/// The same, and gives the file, to write more after its end.
pub fn replace(folder: &str, name: &str, bytes: &[u8]) -> Result<File, String> {
    let path = format!("{folder}/{name}");
    let new = format!("{path}.new");
    let told = |error| format!("{new}: {error}");
    // What a crash left behind may have other rights, which a new file under its name would keep.
    match fs::remove_file(&new) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(told(error)),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(RIGHTS)
        .open(&new)
        .map_err(told)?;
    file.write_all(bytes).map_err(told)?;
    sync(&file).map_err(told)?;
    fs::rename(&new, &path).map_err(told)?;
    sync_folder(folder)?;
    Ok(file)
}

/// Makes a folder, if it isn't there, so that it stays after a crash.
pub fn make_folder(path: &str, parent: &str) -> Result<(), String> {
    if fs::metadata(path).is_ok() {
        return Ok(());
    }
    fs::create_dir(path).map_err(|error| format!("{path}: {error}"))?;
    sync_folder(parent)
}

/// Removes a file, if it is there, and waits until that is on the disk.
pub fn remove(folder: &str, path: &str) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => sync_folder(folder),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

/// The folder that a path is in.
pub fn folder_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((folder, _)) if !folder.is_empty() => folder,
        _ => ".",
    }
}
