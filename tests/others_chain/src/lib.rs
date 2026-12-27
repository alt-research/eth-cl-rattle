// What the tests against other clients' own test data share.
//
// None of that data is in this repository. `OTHERS` names a folder with checkouts of the
// clients' repositories, each under its short name: `teku`, `prysm`, `lighthouse`, `lodestar`,
// `nimbus`, `grandine` and `ethlambda`. Without it these tests do nothing, and say so.
// What a file has to come to is learned from the test of that client which uses it.

use std::fs;
use std::path::{Path, PathBuf};
use types::{FORKS, Fork, Root, Spec, Ssz, encode};

/// How a case ends: with nothing, or with what went wrong.
pub type Outcome = Result<(), String>;

/// The checkout of a client, if the environment names the folder of all of them.
pub fn client(name: &str) -> Option<PathBuf> {
    let Some(all) = std::env::var_os("OTHERS") else {
        println!("OTHERS isn't set, so this test does nothing");
        return None;
    };
    let folder = Path::new(&all).join(name);
    // A client that is missing would look like one whose tests all pass.
    assert!(folder.is_dir(), "no folder {}", folder.display());
    Some(folder)
}

/// Counts the cases of one source, so that none is lost without a word.
pub struct Report {
    source: String,
    passed: usize,
    faults: Vec<String>,
}

impl Report {
    pub fn new(source: &str) -> Report {
        Report {
            source: source.to_string(),
            passed: 0,
            faults: Vec::new(),
        }
    }

    pub fn note(&mut self, case: &str, outcome: Outcome) {
        match outcome {
            Ok(()) => self.passed += 1,
            Err(fault) => self.faults.push(format!("{case}: {fault}")),
        }
    }

    /// Prints the counts. Fails if a case did, or if there are fewer cases than there were
    /// when the test was written: a folder that moved must not look like success.
    pub fn end(self, least: usize) {
        println!(
            "{}: {} passed, {} failed",
            self.source,
            self.passed,
            self.faults.len()
        );
        for fault in &self.faults {
            println!("  {fault}");
        }
        assert!(self.faults.is_empty(), "{}: cases failed", self.source);
        assert!(
            self.passed >= least,
            "{}: only {} cases, not {least}",
            self.source,
            self.passed
        );
    }
}

pub fn ensure(holds: bool, fault: &str) -> Outcome {
    if holds {
        Ok(())
    } else {
        Err(fault.to_string())
    }
}

pub fn same<T: PartialEq + std::fmt::Debug>(what: &str, ours: T, theirs: T) -> Outcome {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!("{what} is {ours:?}, not {theirs:?}"))
    }
}

pub fn bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The files in a folder, in the order of their names.
pub fn files(folder: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).unwrap_or_else(|e| panic!("{}: {e}", folder.display()));
    let mut files: Vec<PathBuf> = entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    files
}

pub fn name(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

/// Bytes from hexadecimal digits, with or without `0x`.
pub fn hex(digits: &str) -> Vec<u8> {
    let bytes = json::hex(digits);
    bytes.unwrap_or_else(|| panic!("no hexadecimal digits: {digits}"))
}

pub fn root(digits: &str) -> Root {
    fixed(digits)
}

pub fn fixed<const N: usize>(digits: &str) -> [u8; N] {
    let bytes = hex(digits);
    let count = bytes.len();
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{count} bytes, not {N}: {digits}"))
}

/// What is in the text between two marks, each time that they come.
pub fn between<'a>(text: &'a str, start: &str, end: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once(start) {
        let Some((inside, later)) = after.split_once(end) else {
            break;
        };
        found.push(inside);
        rest = later;
    }
    found
}

/// The part of a text after a mark. A test's source can change, and has to be read again then.
pub fn after<'a>(text: &'a str, mark: &str) -> &'a str {
    let (_, after) = text
        .split_once(mark)
        .unwrap_or_else(|| panic!("no more {mark:?}"));
    after
}

pub fn until<'a>(text: &'a str, mark: &str) -> &'a str {
    let (before, _) = text
        .split_once(mark)
        .unwrap_or_else(|| panic!("no more {mark:?}"));
    before
}

/// A network on which all forks up to one started with it.
pub fn from_start(mut s: Spec) -> Spec {
    for fork in FORKS {
        if s.has(fork) {
            s.epochs[fork.index()] = 0;
        }
    }
    s
}

/// Reads a value, and checks that it is written in the same way and that its root doesn't
/// depend on how it came to be.
pub fn read<T: Ssz>(s: &Spec, bytes: &[u8]) -> Result<T, String> {
    let value = T::read(s, bytes).map_err(|fault| format!("can't be read: {}", fault.name()))?;
    ensure(encode(s, &value) == bytes, "it is written in another way")?;
    let again = T::read(s, bytes).map_err(|fault| format!("again: {}", fault.name()))?;
    ensure(value.root(s) == again.root(s), "it has two roots")?;
    Ok(value)
}

/// Reads what a file has.
pub fn load<T: Ssz>(s: &Spec, path: &Path) -> T {
    read(s, &bytes(path)).unwrap_or_else(|fault| panic!("{}: {fault}", path.display()))
}

/// Reads what a file has in raw Snappy.
pub fn load_snappy<T: Ssz>(s: &Spec, path: &Path) -> T {
    let packed = bytes(path);
    let length = snappy::decompressed_length(&packed).unwrap_or(0);
    let plain = snappy::decompress(&packed, length);
    let plain = plain.unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
    read(s, &plain).unwrap_or_else(|fault| panic!("{}: {fault}", path.display()))
}

/// Mainnet's root of its first validators.
pub const MAINNET: &str = "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";

/// A schedule on which each fork has an epoch of its own, as ethlambda's fuzzers have it.
pub fn every_fork(mut s: Spec) -> Spec {
    for fork in FORKS {
        s.epochs[fork.index()] = if fork <= Fork::Gloas {
            fork.index() as u64
        } else {
            types::FAR_FUTURE
        };
    }
    s.blob_schedule.clear();
    s
}
