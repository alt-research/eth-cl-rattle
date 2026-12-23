// The leaves of post-quantum keys: that none is handed out twice, whenever the program or
// the machine stops, for one key and for many.

use crate::frames;
use crate::journal::Broken;
use crate::leaves::{BadFile, LEAVES, Leaves, Opening, Origin, Refused, TAG, Write};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use types::PqPubkey;

const NETWORK: [u8; 32] = [5; 32];

fn key(number: usize) -> PqPubkey {
    let mut key = [0x11; 40];
    key[..8].copy_from_slice(&(number as u64).to_le_bytes());
    key
}

fn keys(count: usize) -> Vec<PqPubkey> {
    (0..count).map(key).collect()
}

/// A counter of new keys, with its first file.
fn counter(count: usize, ahead: u64) -> (Leaves, Vec<u8>) {
    let (mut leaves, _) = Leaves::open(None, &NETWORK, &[], ahead).unwrap();
    for key in keys(count) {
        let write = leaves.add(&key, LEAVES, Origin::New).unwrap();
        assert!(write.anew || !write.bytes.is_empty());
        leaves.written(write);
    }
    let write = leaves.anew();
    let file = write.bytes.clone();
    leaves.written(write);
    (leaves, file)
}

/// What a program does with a write: it puts it on its file, and then hands out the leaves.
fn done(leaves: &mut Leaves, file: &mut Vec<u8>, write: Write) -> Vec<Result<u64, Refused>> {
    if write.anew {
        *file = write.bytes.clone();
    } else {
        file.extend_from_slice(&write.bytes);
    }
    let out = leaves.written(write);
    out.iter()
        .map(|leaf| {
            leaf.as_ref()
                .map(|leaf| leaf.index())
                .map_err(|refused| *refused)
        })
        .collect()
}

/// The next leaf of a key, as a counter has it.
fn next(leaves: &Leaves, key: &PqPubkey) -> u64 {
    LEAVES - leaves.left(key).unwrap()
}

#[test]
fn leaves_come_one_after_another() {
    let (mut leaves, mut file) = counter(1, 0);
    for index in 0..5 {
        let write = leaves.take(&[key(0)]);
        // Without leaves ahead, each one is on the disk before it's handed out.
        assert!(!write.bytes.is_empty() && !write.anew);
        assert_eq!(done(&mut leaves, &mut file, write), vec![Ok(index)]);
    }
    let (read, was_cut) = Leaves::read(&file, 0).unwrap();
    assert!(!was_cut);
    assert_eq!(next(&read, &key(0)), 5);
}

#[test]
fn leaves_ahead_need_fewer_writes() {
    let (mut leaves, mut file) = counter(1, 4);
    let mut writes = 0;
    for index in 0..22 {
        let write = leaves.take(&[key(0)]);
        writes += usize::from(!write.bytes.is_empty());
        assert_eq!(done(&mut leaves, &mut file, write), vec![Ok(index)]);
    }
    assert_eq!(writes, 5);
    // A start goes on after all that was reserved.
    let (read, _) = Leaves::read(&file, 4).unwrap();
    assert_eq!(next(&read, &key(0)), 25);
}

#[test]
fn many_keys_need_one_write() {
    let (mut leaves, mut file) = counter(50, 0);
    let mut wanted = keys(50);
    wanted.push(key(7));
    wanted.push(key(7));
    let write = leaves.take(&wanted);
    let length = file.len();
    let given = done(&mut leaves, &mut file, write);
    // Each key is in it once, with its leaves, and the count at the end.
    assert!(file.len() - length < 51 * 56 + 64);
    let mut expected: Vec<Result<u64, Refused>> = vec![Ok(0); 50];
    expected.extend([Ok(1), Ok(2)]);
    assert_eq!(given, expected);
    let (read, _) = Leaves::read(&file, 0).unwrap();
    assert_eq!(next(&read, &key(7)), 3);
    assert_eq!(next(&read, &key(8)), 1);
}

#[test]
fn unknown_and_spent_keys_get_nothing() {
    let (mut leaves, mut file) = counter(1, 0);
    let small = key(9);
    let write = leaves.add(&small, 2, Origin::New).unwrap();
    done(&mut leaves, &mut file, write);
    let write = leaves.take(&[small, key(4), small, small, key(0)]);
    let given = done(&mut leaves, &mut file, write);
    let expected = vec![
        Ok(0),
        Err(Refused::Unknown),
        Ok(1),
        Err(Refused::Spent),
        Ok(0),
    ];
    assert_eq!(given, expected);
    assert_eq!(leaves.left(&small), Some(0));
    assert_eq!(leaves.left(&key(4)), None);
    // A key that is counted isn't new, and has its number of leaves.
    assert_eq!(
        leaves.add(&small, 2, Origin::New).err(),
        Some(Refused::Known)
    );
    assert_eq!(
        leaves.add(&small, 4, Origin::From(0)).err(),
        Some(Refused::Known)
    );
    assert_eq!(
        leaves.add(&key(5), 0, Origin::New).err(),
        Some(Refused::Leaves)
    );
    let too_many = leaves.add(&key(5), LEAVES + 1, Origin::New);
    assert_eq!(too_many.err(), Some(Refused::Leaves));
}

#[test]
fn a_write_that_failed_is_written_anew() {
    let (mut leaves, mut file) = counter(2, 0);
    let write = leaves.take(&[key(0)]);
    done(&mut leaves, &mut file, write);
    // The program couldn't write this one, so its leaf is lost.
    let lost = leaves.take(&[key(0), key(1)]);
    file.extend_from_slice(&lost.bytes[..10]);
    drop(lost);
    let write = leaves.take(&[key(0)]);
    assert!(write.anew);
    assert_eq!(done(&mut leaves, &mut file, write), vec![Ok(2)]);
    // A write that a later one took the place of hands out nothing.
    let old = leaves.take(&[key(1)]);
    let new = leaves.take(&[key(1)]);
    assert!(new.anew);
    assert_eq!(done(&mut leaves, &mut file, new), vec![Ok(2)]);
    assert_eq!(leaves.written(old).len(), 1);
    let (read, was_cut) = Leaves::read(&file, 0).unwrap();
    assert!(!was_cut);
    assert_eq!((next(&read, &key(0)), next(&read, &key(1))), (3, 3));
}

#[test]
fn a_stale_write_hands_out_nothing() {
    let (mut leaves, mut file) = counter(1, 0);
    let old = leaves.take(&[key(0)]);
    let new = leaves.take(&[key(0)]);
    done(&mut leaves, &mut file, new);
    let given = leaves.written(old);
    assert_eq!(given.len(), 1);
    assert_eq!(given[0].as_ref().err(), Some(&Refused::Stale));
}

#[test]
fn a_long_file_is_written_anew() {
    let (mut leaves, mut file) = counter(100, 0);
    let all = keys(100);
    let mut anew = 0;
    for _ in 0..400 {
        let write = leaves.take(&all);
        anew += usize::from(write.anew);
        done(&mut leaves, &mut file, write);
    }
    assert!(anew >= 1 && file.len() < (1 << 20) + 6000);
    let (read, _) = Leaves::read(&file, 0).unwrap();
    assert_eq!(next(&read, &key(99)), 400);
}

#[test]
fn a_program_with_keys_needs_its_file() {
    let (_, file) = counter(3, 0);
    let all = keys(3);
    assert!(Leaves::open(Some(&file), &NETWORK, &all, 0).is_ok());
    let lost = Leaves::open(None, &NETWORK, &all, 0);
    assert_eq!(lost.err(), Some(Opening::Lost));
    // Nor may it sign with a key that the file doesn't count.
    let more = [key(0), key(3)];
    let uncounted = Leaves::open(Some(&file), &NETWORK, &more, 0);
    assert_eq!(uncounted.err(), Some(Opening::Uncounted(key(3))));
    let other = Leaves::open(Some(&file), &[6; 32], &all, 0);
    assert_eq!(other.err(), Some(Opening::Network));
    let broken = Leaves::open(Some(&file[..20]), &NETWORK, &all, 0);
    assert_eq!(broken.err(), Some(Opening::Broken(Broken::Start)));
}

/// An entry of a frame.
fn entry(key: &PqPubkey, leaves: u64, used: u64) -> Vec<u8> {
    let mut out = key.to_vec();
    out.extend_from_slice(&leaves.to_le_bytes());
    out.extend_from_slice(&used.to_le_bytes());
    out
}

#[test]
fn a_file_never_goes_back() {
    let (mut leaves, mut file) = counter(1, 0);
    for _ in 0..3 {
        let write = leaves.take(&[key(0)]);
        done(&mut leaves, &mut file, write);
    }
    let k = key(0);
    let back = frames::frame(TAG, &NETWORK, 4, &entry(&k, LEAVES, 2));
    let mut wrong = file.clone();
    wrong.extend_from_slice(&back);
    assert_eq!(Leaves::read(&wrong, 0).err(), Some(Broken::Contradiction));
    for bad in [
        entry(&k, 8, 3),
        entry(&k, LEAVES, LEAVES + 1),
        entry(&k, 0, 0),
    ] {
        let mut wrong = file.clone();
        wrong.extend_from_slice(&frames::frame(TAG, &NETWORK, 4, &bad));
        assert_eq!(Leaves::read(&wrong, 0).err(), Some(Broken::Contradiction));
    }
    let forward = frames::frame(TAG, &NETWORK, 4, &entry(&k, LEAVES, 9));
    let mut right = file.clone();
    right.extend_from_slice(&forward);
    let (read, _) = Leaves::read(&right, 0).unwrap();
    assert_eq!(next(&read, &k), 9);
}

#[test]
fn a_file_cut_anywhere() {
    let (mut leaves, mut file) = counter(3, 1);
    let mut ends = vec![file.len()];
    let mut nexts = vec![[0; 3]];
    for round in 0..12 {
        let write = leaves.take(&[key(round % 3), key((round * 7) % 3)]);
        done(&mut leaves, &mut file, write);
        ends.push(file.len());
        nexts.push([
            next(&leaves, &key(0)),
            next(&leaves, &key(1)),
            next(&leaves, &key(2)),
        ]);
    }
    let start = ends[0];
    for end in 0..=file.len() {
        let result = Leaves::read(&file[..end], 1);
        if end < start {
            assert_eq!(result.err(), Some(Broken::Start));
            continue;
        }
        let (read, was_cut) = result.unwrap();
        let done = ends.iter().rposition(|length| *length <= end).unwrap();
        assert_eq!(was_cut, end != ends[done]);
        for (place, given) in nexts[done].iter().enumerate() {
            // What was reserved is lost, and nothing that was handed out comes again.
            assert!(next(&read, &key(place)) >= *given);
        }
    }
}

#[test]
fn a_disk_that_lost_a_frame() {
    let (mut leaves, mut file) = counter(2, 0);
    let mut ends = vec![file.len()];
    for _ in 0..4 {
        let write = leaves.take(&keys(2));
        done(&mut leaves, &mut file, write);
        ends.push(file.len());
    }
    let mut lost = file[..ends[1]].to_vec();
    lost.extend_from_slice(&file[ends[2]..]);
    assert_eq!(Leaves::read(&lost, 0).err(), Some(Broken::Frame(2)));
    let mut changed = file.clone();
    changed[ends[1] + 20] ^= 1;
    assert_eq!(Leaves::read(&changed, 0).err(), Some(Broken::Frame(2)));
    // The journal's frames are no leaves, even of the same network.
    let journal = crate::journal::start(&NETWORK, &slashing_protection::Protection::new(NETWORK));
    assert_eq!(Leaves::read(&journal, 0).err(), Some(Broken::Start));
}

#[test]
fn counts_move_with_their_keys() {
    let (mut leaves, mut file) = counter(3, 5);
    for _ in 0..4 {
        let write = leaves.take(&keys(2));
        done(&mut leaves, &mut file, write);
    }
    let text = leaves.export(&[key(0), key(1), key(2), key(7)]);
    assert_eq!(text.matches("pubkey").count(), 3);
    // Another program goes on after what this one reserved.
    let (mut other, mut its_file) = counter(0, 0);
    let write = other.import(text.as_bytes()).unwrap();
    done(&mut other, &mut its_file, write);
    let write = other.take(&[key(0), key(2)]);
    assert_eq!(done(&mut other, &mut its_file, write), vec![Ok(6), Ok(0)]);
    // An older file changes nothing, and a newer one moves the count on.
    let write = other.take(&[key(0)]);
    done(&mut other, &mut its_file, write);
    let write = other.import(text.as_bytes()).unwrap();
    done(&mut other, &mut its_file, write);
    let write = other.take(&[key(0)]);
    assert_eq!(done(&mut other, &mut its_file, write), vec![Ok(8)]);
    let later = text.replace("\"6\"", "\"40\"");
    let write = other.import(later.as_bytes()).unwrap();
    done(&mut other, &mut its_file, write);
    let write = other.take(&[key(0)]);
    assert_eq!(done(&mut other, &mut its_file, write), vec![Ok(40)]);
    let (read, _) = Leaves::read(&its_file, 0).unwrap();
    assert_eq!(next(&read, &key(0)), 41);
    // Files that can't be used change nothing.
    let foreign = text.replace(&json::to_hex(&NETWORK), &json::to_hex(&[8; 32]));
    assert_eq!(
        other.import(foreign.as_bytes()).err(),
        Some(BadFile::Network)
    );
    let small = text.replace("\"4294967296\"", "\"1024\"");
    assert_eq!(other.import(small.as_bytes()).err(), Some(BadFile::Leaves));
    let past = text.replace("\"6\"", "\"4294967297\"");
    assert_eq!(other.import(past.as_bytes()).err(), Some(BadFile::Format));
    let version = text.replace("xmss-leaves-1", "xmss-leaves-2");
    assert_eq!(
        other.import(version.as_bytes()).err(),
        Some(BadFile::Version)
    );
    assert_eq!(other.import(b"{").err(), Some(BadFile::Json));
    assert_eq!(next(&other, &key(0)), 41);
}

/// A disk, which keeps what was synced when the machine stops, and of the rest perhaps a
/// part.
#[derive(Clone, Default)]
struct Disk {
    /// The file under its name.
    file: Option<Vec<u8>>,
    /// Bytes written after its end, which aren't synced.
    unsynced: Vec<u8>,
    /// The new file before it's renamed: what is synced, and what isn't.
    new: Option<(Vec<u8>, Vec<u8>)>,
    /// The file before a rename that the folder doesn't have on the disk yet, and what
    /// wasn't synced of it.
    before_rename: Option<(Option<Vec<u8>>, Vec<u8>)>,
}

/// Which part of what wasn't synced a stop keeps.
#[derive(Clone, Copy, Debug)]
struct Cut {
    /// Of the bytes after the file's end: none, one, half, all but one, or all.
    kept: usize,
    /// Whether the last rename is kept.
    renamed: bool,
}

impl Disk {
    fn stopped(&self, cut: Cut) -> Disk {
        let (mut file, unsynced) = match (&self.before_rename, cut.renamed) {
            (Some((before, unsynced)), false) => (before.clone(), unsynced),
            _ => (self.file.clone(), &self.unsynced),
        };
        if let Some(file) = &mut file {
            let all = unsynced.len();
            let kept = [0, 1.min(all), all / 2, all.saturating_sub(1), all][cut.kept];
            file.extend_from_slice(&unsynced[..kept]);
        }
        Disk {
            file,
            ..Disk::default()
        }
    }
}

struct Stop;

/// A program with its disk, which stops at a chosen step: after `stop` steps.
struct Machine {
    disk: Disk,
    steps: u64,
    stop: u64,
    /// The leaves that have left, with all programs that ran on this disk.
    gone: HashSet<(PqPubkey, u64)>,
    random: u64,
}

impl Machine {
    fn step(&mut self) -> Result<(), Stop> {
        if self.steps == self.stop {
            return Err(Stop);
        }
        self.steps += 1;
        Ok(())
    }

    fn random(&mut self, below: u64) -> u64 {
        self.random = self
            .random
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.random >> 33) % below
    }

    /// Writes a new file, syncs it, and renames it to the name of the old one.
    fn replace(&mut self, bytes: &[u8]) -> Result<(), Stop> {
        self.step()?;
        self.disk.new = Some((Vec::new(), Vec::new()));
        self.step()?;
        if let Some((_, unsynced)) = &mut self.disk.new {
            unsynced.extend_from_slice(bytes);
        }
        self.step()?;
        if let Some((synced, unsynced)) = &mut self.disk.new {
            synced.append(unsynced);
        }
        self.step()?;
        let (synced, _) = self.disk.new.take().unwrap();
        let unsynced = std::mem::take(&mut self.disk.unsynced);
        self.disk.before_rename = Some((self.disk.file.replace(synced), unsynced));
        self.step()?;
        self.disk.before_rename = None;
        Ok(())
    }

    fn append(&mut self, bytes: &[u8], fails: bool) -> Result<(), Stop> {
        self.step()?;
        if fails {
            // Some of it was written, and then the disk said no.
            self.disk
                .unsynced
                .extend_from_slice(&bytes[..bytes.len() / 3]);
            return Ok(());
        }
        self.disk.unsynced.extend_from_slice(bytes);
        self.step()?;
        let unsynced = std::mem::take(&mut self.disk.unsynced);
        self.disk
            .file
            .as_mut()
            .unwrap()
            .extend_from_slice(&unsynced);
        Ok(())
    }

    /// Starts with what the disk has, and signs for some rounds, each at leaves that it takes
    /// for some of the keys. Now and then a write fails.
    fn run(&mut self, keys: &[PqPubkey], ahead: u64, rounds: u64) -> Result<(), Stop> {
        let file = self.disk.file.clone();
        let opened = Leaves::open(file.as_deref(), &NETWORK, keys, ahead);
        let (mut leaves, _) = opened.unwrap_or_else(|why| panic!("a stop broke the file: {why:?}"));
        for key in keys {
            // Nothing that left before comes again.
            let given = self
                .gone
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, i)| *i)
                .max();
            assert!(given.is_none_or(|given| next(&leaves, key) > given));
        }
        let write = leaves.anew();
        self.replace(&write.bytes)?;
        leaves.written(write);
        for _ in 0..rounds {
            let mut wanted = Vec::new();
            for key in keys {
                for _ in 0..self.random(3) {
                    wanted.push(*key);
                }
            }
            let write = leaves.take(&wanted);
            let fails = self.random(8) == 0;
            if !write.bytes.is_empty() {
                if write.anew {
                    self.replace(&write.bytes)?;
                } else {
                    self.append(&write.bytes, fails)?;
                    if fails {
                        // The program drops the write and its leaves.
                        continue;
                    }
                }
            }
            for leaf in leaves.written(write) {
                let leaf = leaf.unwrap();
                self.step()?;
                let first = self.gone.insert((*leaf.key(), leaf.index()));
                assert!(first, "leaf {} was used twice", leaf.index());
            }
        }
        Ok(())
    }
}

/// Stops the machine after each step of a program, with each part of what it hadn't synced,
/// and then starts it again: once more stopping at some step, and then to the end.
fn stopped_anywhere(count: usize, ahead: u64) {
    let all = keys(count);
    let (_, file) = counter(count, ahead);
    let disk = Disk {
        file: Some(file),
        ..Disk::default()
    };
    let rounds = 30;
    let mut whole = Machine {
        disk: disk.clone(),
        steps: 0,
        stop: u64::MAX,
        gone: HashSet::new(),
        random: 1,
    };
    assert!(whole.run(&all, ahead, rounds).is_ok());
    let steps = whole.steps;
    let mut runs = 0;
    for stop in 0..=steps {
        for kept in 0..5 {
            for renamed in [false, true] {
                let cut = Cut { kept, renamed };
                let mut machine = Machine {
                    disk: disk.clone(),
                    steps: 0,
                    stop,
                    gone: HashSet::new(),
                    random: 1,
                };
                if machine.run(&all, ahead, rounds).is_ok() {
                    continue;
                }
                machine.disk = machine.disk.stopped(cut);
                machine.steps = 0;
                machine.stop = machine.random(steps + 1);
                if machine.run(&all, ahead, rounds).is_err() {
                    machine.disk = machine.disk.stopped(cut);
                }
                machine.steps = 0;
                machine.stop = u64::MAX;
                assert!(machine.run(&all, ahead, rounds).is_ok());
                runs += 1;
            }
        }
    }
    println!("{count} keys, {ahead} ahead: stopped after each of {steps} steps, {runs} runs");
    assert!(runs as u64 >= steps * 10);
}

#[test]
fn a_key_stopped_anywhere() {
    stopped_anywhere(1, 0);
    stopped_anywhere(1, 3);
}

#[test]
fn many_keys_stopped_anywhere() {
    stopped_anywhere(5, 0);
    stopped_anywhere(5, 2);
}

/// What `killed_at_any_step` starts, kills or stops: a program that writes leaves to its file
/// and says each one once it may sign with it.
#[test]
fn child_that_takes_leaves() {
    let Ok(path) = std::env::var("LEAVES_TEST_CHILD") else {
        return;
    };
    let number = |name: &str| -> u64 { std::env::var(name).unwrap().parse().unwrap() };
    let all = keys(number("LEAVES_TEST_KEYS") as usize);
    let ahead = number("LEAVES_TEST_AHEAD");
    let stop = number("LEAVES_TEST_STOP");
    let mut steps = 0;
    let mut step = || {
        if steps == stop {
            // As sudden as a kill for the disk, without a report of a crash.
            std::process::exit(3);
        }
        steps += 1;
    };
    let name = format!("{path}/leaves");
    let bytes = fs::read(&name).unwrap();
    let (mut leaves, _) = Leaves::open(Some(&bytes), &NETWORK, &all, ahead).unwrap();
    let replace = |bytes: &[u8], step: &mut dyn FnMut()| -> File {
        let new = format!("{path}/leaves.new");
        step();
        let mut file = File::create(&new).unwrap();
        step();
        file.write_all(bytes).unwrap();
        step();
        file.sync_all().unwrap();
        step();
        fs::rename(&new, &name).unwrap();
        step();
        File::open(&path).unwrap().sync_all().unwrap();
        file
    };
    let write = leaves.anew();
    let mut file = replace(&write.bytes, &mut step);
    leaves.written(write);
    let mut out = std::io::stdout();
    let begin = Instant::now();
    let mut round = 0;
    while begin.elapsed() < Duration::from_secs(20) {
        round += 1;
        // Now all keys, now one.
        let wanted = if round % 3 == 0 {
            vec![all[round % all.len()]]
        } else {
            all.clone()
        };
        let write = leaves.take(&wanted);
        if write.anew {
            file = replace(&write.bytes, &mut step);
        } else if !write.bytes.is_empty() {
            step();
            file.write_all(&write.bytes).unwrap();
            step();
            file.sync_all().unwrap();
        }
        for leaf in leaves.written(write) {
            let leaf = leaf.unwrap();
            step();
            let key = all.iter().position(|key| key == leaf.key()).unwrap();
            out.write_all(format!("leaf {key} {}\n", leaf.index()).as_bytes())
                .unwrap();
            out.flush().unwrap();
        }
    }
}

/// Runs the program again and again on one file, and stops it after each of its first
/// steps, then kills it at times that differ. Each time, no leaf that it said may come again.
fn killed(count: usize, ahead: u64) {
    let path = std::env::temp_dir().join(format!(
        "validator-core-leaves-{}-{count}-{ahead}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    let path = path.to_str().unwrap().to_string();
    let (_, file) = counter(count, ahead);
    fs::write(format!("{path}/leaves"), file).unwrap();
    let all = keys(count);
    let mut gone = HashSet::new();
    let mut last: HashMap<usize, u64> = HashMap::new();
    let begin = Instant::now();
    let mut runs = 0u64;
    let mut kills = 0;
    while runs < 40 || (kills < 30 && begin.elapsed() < Duration::from_secs(15)) {
        // Every step of the first ones, then a kill at some time.
        let stop = if runs < 40 { runs } else { u64::MAX };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "leaf_tests::child_that_takes_leaves",
                "--nocapture",
            ])
            .env("LEAVES_TEST_CHILD", &path)
            .env("LEAVES_TEST_KEYS", count.to_string())
            .env("LEAVES_TEST_AHEAD", ahead.to_string())
            .env("LEAVES_TEST_STOP", stop.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if stop == u64::MAX {
            std::thread::sleep(Duration::from_millis(30 + runs * 7 % 50));
            child.kill().unwrap();
            kills += 1;
        }
        child.wait().unwrap();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            let Some(at) = line.find("leaf ") else {
                continue;
            };
            let words: Vec<&str> = line[at + 5..].split(' ').collect();
            let (Some(key), Some(Ok(index))) = (words.first(), words.get(1).map(|i| i.parse()))
            else {
                // The last line may be cut by the kill.
                continue;
            };
            let key: usize = key.parse().unwrap();
            assert!(
                gone.insert((key, index)),
                "key {key} used leaf {index} twice"
            );
            let highest = last.entry(key).or_insert(index);
            *highest = (*highest).max(index);
        }
        let bytes = fs::read(format!("{path}/leaves")).unwrap();
        let (leaves, _) = Leaves::open(Some(&bytes), &NETWORK, &all, ahead).unwrap();
        for (key, highest) in &last {
            assert!(next(&leaves, &all[*key]) > *highest, "key {key} went back");
        }
        runs += 1;
    }
    println!(
        "{count} keys: {} leaves in {runs} runs, {kills} of them killed",
        gone.len()
    );
    assert!(
        gone.len() as u64 > runs,
        "{} leaves in {runs} runs",
        gone.len()
    );
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn a_key_killed_at_any_step() {
    killed(1, 0);
}

#[test]
fn many_keys_killed_at_any_step() {
    killed(16, 3);
}
