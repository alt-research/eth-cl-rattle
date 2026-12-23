// Which leaves the post-quantum keys have used, on the disk (from Izar on).
//
// A leaf that signs two messages gives itself away, so before a leaf is handed out, the file
// says that it is used, and is synced. `validator_core`'s `leaves` makes the file's bytes and
// checks them, and only it can make a `Leaf`. The file lies beside the slashing protection,
// whose lock keeps other programs away from both.

use crate::disk::sync;
use crate::files::replace;
use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use types::{PqPubkey, Root};
use validator_core::journal::Broken;
use validator_core::leaves::{BadFile, Leaf, Leaves, Opening, Origin, Refused, Write};

const FILE: &str = "leaves.journal";

/// How many leaves of a key a write reserves, so that most signatures needn't wait for the
/// disk. A crash loses at most so many of its 2^32.
const AHEAD: u64 = 64;

pub struct Counter {
    folder: String,
    leaves: Leaves,
    /// `None` until something was written.
    file: Option<File>,
}

fn why(broken: &Broken) -> String {
    match broken {
        Broken::Start => "its beginning can't be read".to_string(),
        Broken::Frame(number) => format!("part {number} can't be read, though more comes after it"),
        Broken::Contradiction => "it has counts that contradict each other".to_string(),
    }
}

/// Why a key gets no leaf, or can't be counted.
pub fn why_not(refused: Refused) -> String {
    match refused {
        Refused::Unknown => "nobody knows which leaves of its key are used",
        Refused::Spent => "all leaves of its key are used, so it needs a new key",
        Refused::Known => "its key is counted already",
        Refused::Leaves => "its key has a wrong number of leaves",
        Refused::Stale => "its leaf was lost, since a write failed",
    }
    .to_string()
}

impl Counter {
    /// The counter of these keys, each of which has to be in the file: one that isn't may have
    /// signed anything. Without keys, the file may be missing.
    pub fn open(folder: &str, network: &Root, keys: &[PqPubkey]) -> Result<Counter, String> {
        let path = format!("{folder}/{FILE}");
        let bytes = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            // Only this error says that there is none.
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(format!("{path}: {error}")),
        };
        let opened = Leaves::open(bytes.as_deref(), network, keys, AHEAD);
        // Leaves that a crash cut off were never handed out, since the file comes first.
        let (leaves, _) = opened.map_err(|opening| match opening {
            Opening::Lost => format!(
                "{path} is missing, so nobody knows which leaves of the post-quantum keys are \
                 used, and nothing may be signed with them"
            ),
            Opening::Network => format!("{path} is of another network"),
            Opening::Broken(broken) => {
                format!("{path}: {}, so nothing may be signed", why(&broken))
            }
            Opening::Uncounted(key) => format!(
                "{path} doesn't count the key {}, so nobody knows which of its leaves are used. \
                 Import its count from where it signed before",
                json::to_hex(&key)
            ),
        })?;
        let mut counter = Counter {
            folder: folder.to_string(),
            leaves,
            file: None,
        };
        if bytes.is_some() {
            let write = counter.leaves.anew();
            counter.put(write)?;
        }
        Ok(counter)
    }

    /// Puts a write on the disk, and gives its leaves. If that fails, they are lost, and the
    /// next write is the whole file.
    fn put(&mut self, write: Write) -> Result<Vec<Result<Leaf, Refused>>, String> {
        let told = |error| format!("{}/{FILE}: {error}", self.folder);
        if write.bytes.is_empty() {
            return Ok(self.leaves.written(write));
        }
        if write.anew {
            self.file = Some(replace(&self.folder, FILE, &write.bytes)?);
        } else {
            let Some(file) = &mut self.file else {
                return Err(format!("{}/{FILE} isn't open", self.folder));
            };
            file.write_all(&write.bytes)
                .and_then(|()| sync(file))
                .map_err(told)?;
        }
        Ok(self.leaves.written(write))
    }

    /// The leaf where a key signs next, if it is counted.
    pub fn next(&self, key: &PqPubkey) -> Option<u64> {
        self.leaves.next(key)
    }

    /// Hands out a leaf for each of some keys, in their order, all with one write. When this
    /// returns, they are on the disk as used.
    pub fn take(&mut self, keys: &[PqPubkey]) -> Result<Vec<Result<Leaf, Refused>>, String> {
        let write = self.leaves.take(keys);
        self.put(write)
    }

    /// Counts a key that was just made here and never signed.
    pub fn add(&mut self, key: &PqPubkey, leaves: u64) -> Result<(), String> {
        let write = self.leaves.add(key, leaves, Origin::New).map_err(why_not)?;
        self.put(write)?;
        Ok(())
    }

    /// Adds what another program's keys have used.
    pub fn import(&mut self, text: &[u8]) -> Result<(), String> {
        let write = self.leaves.import(text).map_err(|bad| match bad {
            BadFile::Json => "it isn't JSON",
            BadFile::Format => "it doesn't have what such a file has",
            BadFile::Version => "it has another version",
            BadFile::Network => "it is of another network",
            BadFile::Leaves => "it has a key with another number of leaves",
        })?;
        self.put(write)?;
        Ok(())
    }

    /// What all keys have used, for another program, or `None` if there is no key.
    pub fn export(&self) -> Option<String> {
        let keys = self.leaves.keys();
        if keys.is_empty() {
            return None;
        }
        Some(self.leaves.export(&keys))
    }
}
