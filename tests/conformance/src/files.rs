// Finding and reading the files of a case.

use std::fs;

/// The names in a folder, in order.
pub fn names(folder: &str) -> Vec<String> {
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(folder) {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                found.push(name);
            }
        }
    }
    found.sort();
    found
}

pub fn read(path: &str) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

pub fn exists(path: &str) -> bool {
    fs::metadata(path).is_ok()
}

/// All files below a folder whose names end in `ending`.
pub fn all(folder: &str, ending: &str, found: &mut Vec<String>) {
    for name in names(folder) {
        let path = format!("{folder}/{name}");
        if name.ends_with(ending) {
            found.push(path);
        } else {
            all(&path, ending, found);
        }
    }
}
