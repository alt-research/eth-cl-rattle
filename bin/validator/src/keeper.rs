// Slashing protection on the disk.
//
// `Approved` is what a key needs to sign a block or a vote. Only `Keeper::approve` makes one,
// after the message is in the journal and the journal is on the disk. So whatever happens to
// the program or the machine afterwards, the next start knows of every signature that could
// have left.
//
// All that this program knows of `slashing_protection` is here and in `validator_core`'s
// `journal`, so that another library could take its place.

use crate::disk::sync;
use slashing_protection::{Danger, Protection, Pubkey, Root};
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Write};
use validator_core::journal::{self, Broken, note};
use validator_core::keymanager::only;
use validator_core::signing::Promise;

/// While it's locked, no other program that asks can use the folder.
const LOCK: &str = "lock";
const JOURNAL: &str = "signed.journal";
const NEW_JOURNAL: &str = "signed.journal.new";

/// A journal with more bytes than this is written anew, with only what still matters.
const LONG: u64 = 4 << 20;

/// A message that may be signed, since all that it rules out is on the disk.
pub struct Approved {
    pubkey: Pubkey,
    signing_root: Root,
}

impl Approved {
    pub fn pubkey(&self) -> &Pubkey {
        &self.pubkey
    }

    pub fn signing_root(&self) -> &Root {
        &self.signing_root
    }
}

pub struct Keeper {
    path: String,
    network: Root,
    protection: Protection,
    journal: File,
    /// The number of the next frame.
    next: u64,
    length: u64,
    /// Something couldn't be written. What the disk has then is unknown, so nothing may be
    /// signed until the journal is read again.
    has_failed: bool,
    /// The lock ends when this file is closed, even if the program is killed.
    _lock: File,
}

/// How a folder may be opened.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// It has to be there. If it's lost, then so is all that was signed.
    Old,
    /// It may be new.
    OldOrNew,
}

/// Whether a folder has a journal.
pub fn has_journal(path: &str) -> bool {
    fs::metadata(format!("{path}/{JOURNAL}")).is_ok()
}

/// Locks a file or a folder, if no other program has.
pub fn lock(file: File, path: &str) -> Result<File, String> {
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(format!("{path} is in use by another program")),
        Err(TryLockError::Error(error)) => Err(format!("{path}: {error}")),
    }
}

fn sync_folder(path: &str) -> Result<(), String> {
    File::open(path)
        .and_then(|folder| sync(&folder))
        .map_err(|error| format!("{path}: {error}"))
}

/// Writes a new journal and puts it in place of the old one, which stays whole until then.
fn replace(path: &str, bytes: &[u8]) -> Result<File, String> {
    let new = format!("{path}/{NEW_JOURNAL}");
    let told = |error| format!("{new}: {error}");
    let mut file = File::create(&new).map_err(told)?;
    file.write_all(bytes).map_err(told)?;
    sync(&file).map_err(told)?;
    fs::rename(&new, format!("{path}/{JOURNAL}")).map_err(told)?;
    sync_folder(path)?;
    Ok(file)
}

fn why(broken: &Broken) -> String {
    match broken {
        Broken::Start => "its beginning can't be read".to_string(),
        Broken::Frame(number) => format!("part {number} can't be read, though more comes after it"),
        Broken::Contradiction => "it has messages that contradict each other".to_string(),
    }
}

impl Keeper {
    /// Opens a folder for a network, or for whichever it is of. The second result says
    /// whether the last words of the journal were cut off, as after a crash of the machine.
    pub fn open(
        path: &str,
        network: Option<&Root>,
        start: Start,
    ) -> Result<(Keeper, bool), String> {
        Keeper::open_adding(path, network, start, None)
    }

    /// Opens a folder, or begins one, and adds what another client has signed, from its file
    /// (EIP-3076). If the file can't be read, nothing is written. An empty journal would say
    /// that these keys have never signed.
    pub fn open_importing(path: &str, network: &Root, text: &[u8]) -> Result<Keeper, String> {
        let (keeper, _) =
            Keeper::open_adding(path, Some(network), Start::OldOrNew, Some(text))?;
        Ok(keeper)
    }

    /// Opens a folder. What is added is in the first journal that is written.
    fn open_adding(
        path: &str,
        network: Option<&Root>,
        start: Start,
        added: Option<&[u8]>,
    ) -> Result<(Keeper, bool), String> {
        let told = |error| format!("{path}: {error}");
        if start == Start::OldOrNew {
            fs::create_dir_all(path).map_err(told)?;
        }
        let lock_path = format!("{path}/{LOCK}");
        let file = File::create(&lock_path).map_err(|error| format!("{lock_path}: {error}"))?;
        let lock = lock(file, path)?;
        let journal_path = format!("{path}/{JOURNAL}");
        let (network, mut protection, was_cut) = match fs::read(&journal_path) {
            Ok(bytes) => {
                let (found, recovered) = journal::read(&bytes).map_err(|broken| {
                    format!("{journal_path}: {}, so nothing may be signed", why(&broken))
                })?;
                if let Some(network) = network
                    && *network != found
                {
                    return Err(format!("{journal_path} is of another network"));
                }
                (found, recovered.protection, recovered.was_cut)
            }
            // Only this error says that there is none.
            Err(error) if error.kind() == ErrorKind::NotFound => match (start, network) {
                (Start::OldOrNew, Some(network)) => (*network, Protection::new(*network), false),
                _ => return Err(format!("{path} has no {JOURNAL}")),
            },
            Err(error) => return Err(format!("{journal_path}: {error}")),
        };
        if let Some(text) = added {
            protection.import(text).map_err(|error| {
                format!("the file can't be read, so nothing was imported: {error:?}")
            })?;
        }
        // The folder may be new itself, and then its name is in the one above.
        sync_folder(&format!("{path}/.."))?;
        let bytes = journal::start(&network, &protection);
        let keeper = Keeper {
            path: path.to_string(),
            network,
            protection,
            journal: replace(path, &bytes)?,
            next: 1,
            length: bytes.len() as u64,
            has_failed: false,
            _lock: lock,
        };
        Ok((keeper, was_cut))
    }

    /// The network whose messages it knows.
    pub fn network(&self) -> &Root {
        &self.network
    }

    /// Writes the journal anew, with only what still matters.
    fn shorten(&mut self) -> Result<(), String> {
        self.has_failed = true;
        let bytes = journal::start(&self.network, &self.protection);
        self.journal = replace(&self.path, &bytes)?;
        self.next = 1;
        self.length = bytes.len() as u64;
        self.has_failed = false;
        Ok(())
    }

    /// Notes messages that are about to be signed, all with one write, and gives those that may
    /// be, in their order. When this returns, they are on the disk. An error means that
    /// nothing may be signed any more.
    pub fn approve(
        &mut self,
        promises: &[Promise],
    ) -> Result<Vec<Result<Approved, Danger>>, String> {
        if self.has_failed {
            return Err("the journal couldn't be written before".to_string());
        }
        if self.length > LONG {
            self.shorten()?;
        }
        let mut answers = Vec::with_capacity(promises.len());
        let mut kept = Vec::with_capacity(promises.len());
        for promise in promises {
            answers.push(match note(&mut self.protection, promise) {
                Ok(()) => {
                    kept.push(*promise);
                    Ok(Approved {
                        pubkey: promise.pubkey,
                        signing_root: promise.signing_root,
                    })
                }
                Err(danger) => Err(danger),
            });
        }
        if kept.is_empty() {
            return Ok(answers);
        }
        let bytes = journal::next(&self.network, self.next, &kept);
        self.has_failed = true;
        self.journal
            .write_all(&bytes)
            .and_then(|()| sync(&self.journal))
            .map_err(|error| format!("{}/{JOURNAL}: {error}", self.path))?;
        self.has_failed = false;
        self.next = self.next.saturating_add(1);
        self.length = self.length.saturating_add(bytes.len() as u64);
        Ok(answers)
    }

    /// Adds what another client has signed, from its file (EIP-3076).
    pub fn import(&mut self, text: &[u8]) -> Result<(), String> {
        self.protection
            .import(text)
            .map_err(|error| format!("the file can't be read: {error:?}"))?;
        self.shorten()
    }

    pub fn export(&self) -> String {
        self.protection.export()
    }

    /// What some keys have signed (EIP-3076), and which of them it knows of.
    pub fn export_of(&self, pubkeys: &[Pubkey]) -> Result<(String, Vec<bool>), String> {
        only(self.protection.export().as_bytes(), pubkeys)
            .ok_or_else(|| "what was signed can't be written".to_string())
    }
}
