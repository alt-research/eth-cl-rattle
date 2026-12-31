// Only keys and networks that these tests make up themselves.

mod distributed;
mod exits;
mod gloas;
mod hostile;
mod izar;
mod lookout;
mod manager;
mod remote;
mod secure;

use crate::keeper::{Keeper, Start};
use slashing_protection::Root;
use std::fs;
use std::io::{BufRead, BufReader, Write, stdout};
use std::net::{TcpListener, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};
use validator_core::signing::{Promise, Saying};

const NETWORK: Root = [7; 32];

#[test]
fn the_version_is_the_release() {
    let version = env!("CARGO_PKG_VERSION");
    let (arch, os) = (std::env::consts::ARCH, std::env::consts::OS);
    assert_eq!(
        crate::version(),
        format!("eth-cl-rattle/v{version}/{arch}-{os}")
    );
}

/// A port of 127.0.0.1 on which nothing listens. The system gives ports from 32768 on to
/// connections, and could give one of those away before the test listens on it. So this one is
/// below them, and no other test of this program gets the same.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        // Programs that run at the same time start at different places.
        let start = (std::process::id() as u16).wrapping_mul(331);
        let port = 10_000 + start.wrapping_add(step) % 22_000;
        let at = ("127.0.0.1", port);
        if TcpListener::bind(at).is_ok() && UdpSocket::bind(at).is_ok() {
            return port;
        }
    }
}

/// An empty folder of its own for each test, in memory if there is a place for that: some look at
/// the time, and a busy disk can take half a second for a record that has to be on it.
fn folder(name: &str) -> String {
    let memory = std::path::Path::new("/dev/shm");
    let base = if memory.is_dir() {
        memory.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    let path = base.join(format!("validator-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    path.to_str().unwrap().to_string()
}

fn vote(key: u8, source: u64, target: u64, root: u8) -> Promise {
    Promise {
        pubkey: [key; 48],
        saying: Saying::Vote { source, target },
        signing_root: [root; 32],
    }
}

fn block(key: u8, slot: u64, root: u8) -> Promise {
    Promise {
        pubkey: [key; 48],
        saying: Saying::Block { slot },
        signing_root: [root; 32],
    }
}

/// Opens a folder. Another test may be starting a program right now, which has all open
/// files for a moment, so a lock can outlast its keeper by a little.
fn unlocked<T>(open: impl Fn() -> Result<T, String>) -> Result<T, String> {
    let begin = Instant::now();
    loop {
        let opened = open();
        let is_locked = opened.as_ref().is_err_and(|error| error.contains("in use"));
        if !is_locked || begin.elapsed() > Duration::from_millis(500) {
            return opened;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn open_for(path: &str, network: &Root, start: Start) -> Result<(Keeper, bool), String> {
    unlocked(|| Keeper::open(path, Some(network), start))
}

fn open(path: &str, start: Start) -> Result<(Keeper, bool), String> {
    open_for(path, &NETWORK, start)
}

/// Whether one message may be signed.
fn approves(keeper: &mut Keeper, promise: Promise) -> bool {
    keeper.approve(&[promise]).unwrap().pop().unwrap().is_ok()
}

fn error_of(path: &str, start: Start) -> String {
    match open(path, start) {
        Ok(_) => panic!("{path} opens"),
        Err(error) => error,
    }
}

#[test]
fn what_was_signed_is_known_after_a_restart() {
    let path = folder("restart");
    assert!(error_of(&path, Start::Old).contains("No such file"));
    let (mut keeper, was_cut) = open(&path, Start::OldOrNew).unwrap();
    assert!(!was_cut);
    let answers = keeper
        .approve(&[
            vote(1, 2, 3, 1),
            vote(2, 2, 3, 1),
            vote(1, 2, 3, 2),
            block(1, 9, 1),
        ])
        .unwrap();
    let is_ok: Vec<bool> = answers.iter().map(|answer| answer.is_ok()).collect();
    assert_eq!(is_ok, [true, true, false, true]);
    drop(keeper);

    let (mut keeper, _) = open(&path, Start::Old).unwrap();
    assert!(!approves(&mut keeper, vote(1, 2, 3, 2)));
    assert!(!approves(&mut keeper, vote(2, 1, 4, 1)));
    assert!(!approves(&mut keeper, block(1, 9, 2)));
    assert!(approves(&mut keeper, vote(1, 3, 4, 1)));
    assert!(approves(&mut keeper, block(1, 10, 1)));
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn a_folder_has_one_program_and_one_network() {
    let path = folder("lock");
    let (keeper, _) = open(&path, Start::OldOrNew).unwrap();
    assert!(error_of(&path, Start::Old).contains("in use"));
    assert!(error_of(&path, Start::OldOrNew).contains("in use"));
    drop(keeper);
    let other = open_for(&path, &[8; 32], Start::OldOrNew);
    assert!(other.is_err_and(|error| error.contains("another network")));
    // A folder without a journal isn't an old one, whatever else is in it.
    fs::remove_file(format!("{path}/signed.journal")).unwrap();
    assert!(error_of(&path, Start::Old).contains("has no signed.journal"));
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn a_bad_journal_stops_everything() {
    let path = folder("bad");
    let journal = format!("{path}/signed.journal");
    let (mut keeper, _) = open(&path, Start::OldOrNew).unwrap();
    for epoch in 1..5 {
        assert!(approves(&mut keeper, vote(1, epoch, epoch + 1, 1)));
    }
    drop(keeper);
    let bytes = fs::read(&journal).unwrap();

    // Cut anywhere in its last words, all that was before is known.
    let mut was_cut = false;
    for cut in 1..40 {
        fs::write(&journal, &bytes[..bytes.len() - cut]).unwrap();
        let (mut keeper, cut_now) = open(&path, Start::Old).unwrap();
        was_cut |= cut_now;
        assert!(!approves(&mut keeper, vote(1, 3, 4, 2)));
    }
    assert!(was_cut);

    // Changed before its last words, or empty, it isn't used at all.
    let mut changed = bytes.clone();
    changed[60] ^= 1;
    for bad in [&changed[..], &[]] {
        fs::write(&journal, bad).unwrap();
        assert!(error_of(&path, Start::OldOrNew).contains("nothing may be signed"));
    }
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn a_long_journal_gets_shorter() {
    let path = folder("long");
    let journal = format!("{path}/signed.journal");
    let (mut keeper, _) = open(&path, Start::OldOrNew).unwrap();
    let mut longest = 0;
    let mut has_shrunk = false;
    for epoch in 1..40 {
        let mut votes = Vec::new();
        for key in 0..1500u64 {
            let mut one = vote(0, epoch, epoch + 1, 1);
            one.pubkey[..8].copy_from_slice(&key.to_le_bytes());
            votes.push(one);
        }
        assert!(keeper.approve(&votes).unwrap().iter().all(|a| a.is_ok()));
        let length = fs::metadata(&journal).unwrap().len();
        has_shrunk |= length < longest;
        longest = longest.max(length);
    }
    assert!(has_shrunk);
    drop(keeper);
    let (mut keeper, _) = open(&path, Start::Old).unwrap();
    assert!(!approves(&mut keeper, vote(0, 39, 40, 2)));
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn protection_moves_from_folder_to_folder() {
    let (from, to) = (folder("from"), folder("to"));
    let (mut keeper, _) = open(&from, Start::OldOrNew).unwrap();
    assert!(approves(&mut keeper, vote(1, 5, 6, 1)));
    assert!(approves(&mut keeper, block(1, 200, 1)));
    let text = keeper.export();
    let (mut other, _) = open(&to, Start::OldOrNew).unwrap();
    other.import(text.as_bytes()).unwrap();
    drop(other);
    let (mut other, _) = open(&to, Start::Old).unwrap();
    let answers = other
        .approve(&[vote(1, 5, 6, 2), block(1, 200, 2)])
        .unwrap();
    assert!(answers.iter().all(|answer| answer.is_err()));
    assert!(approves(&mut other, vote(1, 6, 7, 1)));
    // Another network's file changes nothing.
    let foreign = text.replace(&json::to_hex(&NETWORK), &json::to_hex(&[8; 32]));
    assert_ne!(foreign, text);
    assert!(other.import(foreign.as_bytes()).is_err());
    fs::remove_dir_all(&from).unwrap();
    fs::remove_dir_all(&to).unwrap();
}

/// With an empty journal, everything might be signed, although the import has failed.
#[test]
fn a_failed_import_leaves_no_journal() {
    let (from, to) = (folder("whole"), folder("failed"));
    let (mut keeper, _) = open(&from, Start::OldOrNew).unwrap();
    assert!(approves(&mut keeper, vote(1, 5, 6, 1)));
    let text = keeper.export();
    drop(keeper);
    // It says of which network it is, but one of its numbers is none.
    let bad = text.replace("\"6\"", "\"x\"");
    assert_ne!(bad, text);
    let import = |text: &str| unlocked(|| Keeper::open_importing(&to, &NETWORK, text.as_bytes()));
    let error = import(&bad).err().unwrap();
    assert!(error.contains("nothing was imported"), "{error}");
    assert!(error_of(&to, Start::Old).contains("has no signed.journal"));

    drop(import(&text).unwrap());
    let (mut other, _) = open(&to, Start::Old).unwrap();
    assert!(!approves(&mut other, vote(1, 5, 6, 2)));
    assert!(approves(&mut other, vote(1, 6, 7, 1)));
    drop(other);

    // What is there already stays, whatever comes to it.
    assert!(import(&bad).is_err());
    drop(import(&text).unwrap());
    let (mut other, _) = open(&to, Start::Old).unwrap();
    assert!(!approves(&mut other, vote(1, 6, 7, 2)));
    drop(other);
    fs::remove_dir_all(&from).unwrap();
    fs::remove_dir_all(&to).unwrap();
}

/// Not a test of its own: what `killed_at_any_time` starts and kills. It says what it would
/// sign, but only once it may.
#[test]
fn child_that_is_killed() {
    let Ok(path) = std::env::var("VALIDATOR_TEST_CHILD") else {
        return;
    };
    let (mut keeper, _) = open(&path, Start::OldOrNew).unwrap();
    let text = keeper.export();
    // From where the last one stopped.
    let mut epoch = 1;
    for part in text.split("\"target_epoch\":\"").skip(1) {
        let digits = part.split('"').next().unwrap();
        epoch = epoch.max(digits.parse::<u64>().unwrap());
    }
    loop {
        epoch += 1;
        let promises = [vote(1, epoch - 1, epoch, 1), block(1, epoch, 1)];
        let answers = keeper.approve(&promises).unwrap();
        assert!(answers.iter().all(|answer| answer.is_ok()));
        let line = format!("signed {epoch}\n");
        stdout().write_all(line.as_bytes()).unwrap();
        stdout().flush().unwrap();
    }
}

/// Kills a program that signs again and again, at times that differ, and looks each time
/// whether the next start knows of all that has left it.
#[test]
fn killed_at_any_time() {
    let path = folder("killed");
    let mut rounds = 0;
    let mut last = 0;
    let begin = Instant::now();
    while rounds < 200 && begin.elapsed() < Duration::from_secs(40) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::child_that_is_killed", "--nocapture"])
            .env("VALIDATOR_TEST_CHILD", &path)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // It is killed (with SIGKILL) while it writes, since the pipe is read afterwards.
        std::thread::sleep(Duration::from_millis(20 + rounds % 37));
        child.kill().unwrap();
        child.wait().unwrap();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if let Some(at) = line.find("signed ") {
                last = line[at + 7..].parse::<u64>().unwrap_or(last);
            }
        }
        if last > 0 {
            let (mut keeper, _) = open(&path, Start::Old).unwrap();
            let answers = keeper
                .approve(&[vote(1, last - 1, last, 2), block(1, last, 2)])
                .unwrap();
            assert_eq!(
                answers.iter().filter(|a| a.is_err()).count(),
                2,
                "epoch {last} was forgotten"
            );
        }
        rounds += 1;
    }
    println!("{rounds} kills, up to epoch {last}");
    assert!(rounds >= 50 && last > rounds);
    fs::remove_dir_all(&path).unwrap();
}

/// Not a test of its own: what `a_full_disk_stops_all_signing` starts, where files can't grow
/// beyond a few kilobytes. It signs until the journal can't be written, and then tries once
/// more.
#[test]
fn child_on_a_full_disk() {
    let Ok(path) = std::env::var("VALIDATOR_TEST_FULL") else {
        return;
    };
    let (mut keeper, _) = open(&path, Start::OldOrNew).unwrap();
    for epoch in 2..100_000 {
        let promises = [vote(1, epoch - 1, epoch, 1), block(1, epoch, 1)];
        let line = match keeper.approve(&promises) {
            Ok(answers) => {
                assert!(answers.iter().all(|answer| answer.is_ok()));
                format!("signed {epoch}\n")
            }
            Err(error) => {
                let next = keeper.approve(&[vote(1, epoch, epoch + 1, 1)]);
                assert!(next.is_err(), "it signs after {error}");
                format!("failed {epoch}: {error}\n")
            }
        };
        stdout().write_all(line.as_bytes()).unwrap();
        stdout().flush().unwrap();
        if line.starts_with("failed") {
            return;
        }
    }
    panic!("the journal never filled the disk");
}

/// A journal that can't be written stops all signing, and what was signed before is known at
/// the next start, while the part that didn't fit is taken as cut off.
#[test]
fn a_full_disk_stops_all_signing() {
    let path = folder("full");
    // With SIGXFSZ ignored, a write beyond the limit fails as on a full disk.
    let script = "trap '' XFSZ; ulimit -f 16; exec \"$0\" --exact tests::child_on_a_full_disk \
                  --nocapture";
    let output = Command::new("sh")
        .args(["-c", script])
        .arg(std::env::current_exe().unwrap())
        .env("VALIDATOR_TEST_FULL", &path)
        .stderr(Stdio::inherit())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    let text = String::from_utf8(output.stdout).unwrap();
    let mut last = 0;
    let mut failure = None;
    for line in text.lines() {
        if let Some(at) = line.find("signed ") {
            last = line[at + 7..].parse::<u64>().unwrap();
        }
        if let Some(at) = line.find("failed ") {
            failure = Some(line[at..].to_string());
        }
    }
    let failure = failure.expect("no write failed");
    println!("signed up to epoch {last}, then {failure}");
    assert!(last > 10, "{text}");
    let (mut keeper, was_cut) = open(&path, Start::Old).unwrap();
    println!("the last frame was cut: {was_cut}");
    let answers = keeper
        .approve(&[vote(1, last - 1, last, 2), block(1, last, 2)])
        .unwrap();
    assert!(answers.iter().all(|answer| answer.is_err()), "epoch {last}");
    assert!(approves(&mut keeper, vote(1, last + 1, last + 2, 2)));
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn an_option_can_be_joined_with_its_value() {
    let parted = |text: &str| crate::commands::parted(text.to_string());
    let name = "--beacon-nodes".to_string();
    let value = "http://a:1/?b=c".to_string();
    assert_eq!(
        parted("--beacon-nodes=http://a:1/?b=c"),
        (name.clone(), Some(value))
    );
    assert_eq!(
        parted("--beacon-nodes="),
        (name.clone(), Some(String::new()))
    );
    assert_eq!(parted("--beacon-nodes"), (name, None));
    assert_eq!(parted("a=b.json"), ("a=b.json".to_string(), None));
}
