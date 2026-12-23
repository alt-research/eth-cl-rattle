// `validator make-key`: makes a validator's post-quantum key, for Izar.
//
// A whole key has 2^32 one-time keys, and its tree of secrets for RANDAO as many slots. To make
// both takes a core about a hundred hours, so they are made in parts on all cores, and the
// parts that are done are on the disk. Stopped at any moment, the command goes on where it was
// when it runs again.
//
// The seeds come first, in a keystore that isn't finished yet, and under a password of its own.
// Once all parts are there, the key is counted in the data folder, as one that never signed.
// Only then does the keystore appear, so no key is ever there without its count.

use crate::board::log;
use crate::clock::now;
use crate::counter::Counter;
use crate::disk::sync;
use crate::files::{make_folder, random, remove, replace, save};
use crate::keeper::{Keeper, Start, has_journal, lock};
use crate::keys::{KEY_CACHE, VRF_CACHE, password_of};
use crate::threads::both;
use hashes::Hasher;
use keystore::{Keystore, PqSecrets, Random, USUAL_COST, is_pq};
use std::fs::{self, File};
use std::io::{ErrorKind, Write, stdout};
use xmss::{HEIGHT, PART};

/// How many parts are written at once. A core needs some 20 seconds for so many.
const BLOCK: u64 = 256;
/// After each block, the beginning of a hash.
const CHECK: usize = 8;
/// How often it says how far it is, in milliseconds.
const NEWS_MS: u64 = 60_000;

/// The keystore whose key isn't made yet.
const UNFINISHED: &str = "unfinished";
/// The parts that are done.
const PARTS: &str = "parts";
/// What the unfinished keystore says of itself, before its height.
const ABOUT: &str = "not finished: a key with the leaves below 2^";

pub struct Wish<'a> {
    /// Where the keystore goes, its password, and the count of its leaves.
    pub keystores: &'a str,
    pub passwords: &'a str,
    pub data: &'a str,
    pub name: &'a str,
    /// It gets the leaves below 2^height. Anything but 32 is only for test networks.
    pub height: Option<u32>,
    pub threads: usize,
}

/// All parts of a key and then those of its tree of secrets, with one number for each.
struct Work {
    secrets: PqSecrets,
    height: u32,
    keys: u64,
    trees: u64,
    /// Of the keystore, so that parts of another key are never taken for this one's.
    id: [u8; 32],
}

/// How many parts of the tree of secrets are made. A key for a test network has only the
/// secrets of the first slots.
fn trees_for(height: u32) -> u64 {
    vrf::parts(height.clamp(vrf::PART, vrf::DEPTH))
}

impl Work {
    fn total(&self) -> u64 {
        self.keys.saturating_add(self.trees)
    }

    /// The number of the part after a block that starts with `first`.
    fn end(&self, first: u64) -> u64 {
        first.saturating_add(BLOCK).min(self.total())
    }

    /// How many bytes the parts from `first` to `end` are.
    fn length(&self, first: u64, end: u64) -> usize {
        let keys = end.min(self.keys).saturating_sub(first);
        let trees = end.saturating_sub(first.max(self.keys));
        (keys as usize)
            .saturating_mul(xmss::NODE)
            .saturating_add((trees as usize).saturating_mul(vrf::NODE))
    }

    /// Makes the parts from `first` to `end` on up to so many threads.
    fn make(&self, first: u64, end: u64, threads: usize) -> Option<Vec<u8>> {
        let half = end.saturating_sub(first) / 2;
        if threads < 2 || half == 0 {
            let mut nodes = Vec::new();
            for number in first..end {
                match number.checked_sub(self.keys) {
                    None => {
                        let part = xmss::part(&self.secrets.key_seed, self.height, number)?;
                        nodes.extend_from_slice(&part);
                    }
                    Some(number) => {
                        let part = vrf::part(&self.secrets.vrf_seed, vrf::DEPTH, number)?;
                        nodes.extend_from_slice(&part);
                    }
                }
            }
            return Some(nodes);
        }
        let middle = first.saturating_add(half);
        let (left, right) = both(
            || self.make(first, middle, threads / 2),
            || self.make(middle, end, threads - threads / 2),
        );
        let mut nodes = left?;
        nodes.extend_from_slice(&right?);
        Some(nodes)
    }

    fn check(&self, first: u64, nodes: &[u8]) -> [u8; CHECK] {
        let mut hasher = Hasher::new();
        hasher.update(&self.id);
        hasher.update(&first.to_le_bytes());
        hasher.update(nodes);
        let mut out = [0; CHECK];
        out.copy_from_slice(&hasher.finish()[..CHECK]);
        out
    }

    /// What a file has of the parts, up to the first block that isn't whole: the number of the
    /// part after them, the parts, and how many bytes of the file they are.
    fn read(&self, file: &[u8]) -> (u64, Vec<u8>, usize) {
        let (mut nodes, mut first) = (Vec::new(), 0);
        let mut rest = file;
        for _ in 0..self.total().div_ceil(BLOCK) {
            let end = self.end(first);
            let Some((block, after)) = rest.split_at_checked(self.length(first, end)) else {
                break;
            };
            let Some((check, after)) = after.split_first_chunk::<CHECK>() else {
                break;
            };
            if *check != self.check(first, block) {
                break;
            }
            nodes.extend_from_slice(block);
            first = end;
            rest = after;
        }
        (first, nodes, file.len().saturating_sub(rest.len()))
    }

    /// The key and the tree of all parts.
    fn join(&self, nodes: &[u8]) -> Option<(xmss::Key, vrf::Tree)> {
        let (keys, trees) = nodes.split_at_checked(self.length(0, self.keys))?;
        let (keys, _) = keys.as_chunks::<{ xmss::NODE }>();
        let (trees, _) = trees.as_chunks::<{ vrf::NODE }>();
        let mut all = trees.to_vec();
        // Of the slots that a key for a test network has no secrets for.
        all.resize(vrf::parts(vrf::DEPTH) as usize, [0; vrf::NODE]);
        let key = xmss::Key::from_parts(&self.secrets.key_seed, self.height, PART, keys)?;
        let tree = vrf::Tree::from_parts(&self.secrets.vrf_seed, vrf::DEPTH, &all)?;
        Some((key, tree))
    }
}

/// How long something takes, in words.
fn time(ms: u64) -> String {
    let minutes = ms / 60_000;
    if minutes < 90 {
        return format!("{} minutes", minutes.saturating_add(1));
    }
    format!("{} hours", minutes.saturating_add(30) / 60)
}

/// Makes all parts that a file doesn't have yet, and gives all of them.
fn make_all(work: &Work, folder: &str, name: &str, threads: usize) -> Result<Vec<u8>, String> {
    let path = format!("{folder}/{name}");
    let told = |error| format!("{path}: {error}");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(told(error)),
    };
    let (start, mut nodes, good) = work.read(&bytes);
    // Without what a crash left behind.
    let mut file = replace(folder, name, bytes.get(..good).unwrap_or(&[]))?;
    let total = work.total();
    if start > 0 {
        log(&format!("{start} of {total} parts are there"));
    }
    let begin = now();
    let (mut first, mut last_news) = (start, begin);
    for _ in 0..total.div_ceil(BLOCK) {
        if first >= total {
            break;
        }
        let end = work.end(first);
        let block = work
            .make(first, end, threads)
            .ok_or_else(|| "a part can't be made".to_string())?;
        file.write_all(&block)
            .and_then(|()| file.write_all(&work.check(first, &block)))
            .and_then(|()| sync(&file))
            .map_err(told)?;
        nodes.extend_from_slice(&block);
        first = end;
        let time_now = now();
        if time_now.saturating_sub(last_news) >= NEWS_MS && first < total {
            last_news = time_now;
            let done = first.saturating_sub(start).max(1);
            let each = time_now.saturating_sub(begin) / done;
            let left = each.saturating_mul(total.saturating_sub(first));
            log(&format!(
                "{first} of {total} parts are done, about {} are left",
                time(left)
            ));
        }
    }
    Ok(nodes)
}

fn seal(secrets: &PqSecrets, password: &str) -> Result<Keystore, String> {
    let random = Random {
        salt: random()?,
        start: random()?,
        uuid: random()?,
    };
    Keystore::seal_pq(secrets, password, USUAL_COST, &random)
        .map_err(|error| format!("the keystore can't be made: {error:?}"))
}

/// Reads a keystore, if there is one.
fn read(path: &str) -> Result<Option<(Vec<u8>, Keystore)>, String> {
    match fs::read(path) {
        Ok(text) => {
            let keystore =
                Keystore::from_json(&text).map_err(|error| format!("{path}: {error:?}"))?;
            Ok(Some((text, keystore)))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

/// The height that an unfinished keystore says.
fn height_of(keystore: &Keystore) -> Option<u32> {
    let text = keystore.description.as_deref()?.strip_prefix(ABOUT)?;
    text.parse().ok().filter(|height| *height <= HEIGHT as u32)
}

/// New seeds, in a keystore that isn't finished, under a password that is new too.
fn begin(wish: &Wish, name: &str) -> Result<(), String> {
    let height = wish.height.unwrap_or(HEIGHT as u32);
    let has = |name: &str| fs::metadata(format!("{}/{name}", wish.passwords)).is_ok();
    if !has(wish.name) && !has(&format!("{}.txt", wish.name)) {
        let password = json::to_hex(&random::<32>()?);
        save(wish.passwords, wish.name, password.as_bytes())?;
    }
    let (password, _) = password_of(wish.passwords, wish.name)?;
    let secrets = PqSecrets {
        key_seed: random()?,
        vrf_seed: random()?,
        public_key: [0; xmss::PUBLIC_KEY],
        vrf_root: [0; vrf::NODE],
    };
    let mut keystore = seal(&secrets, &password)?;
    keystore.description = Some(format!("{ABOUT}{height}"));
    save(wish.keystores, name, keystore.to_json().as_bytes())
}

/// Counts a new key in the data folder.
fn count(data: &str, key: &[u8; xmss::PUBLIC_KEY], leaves: u64) -> Result<(), String> {
    let (keeper, _) = Keeper::open(data, None, Start::Old).map_err(|error| {
        format!(
            "{error}\nThe key is made, but it can't be used before it is counted in {data}. Stop \
             `validator run`, and run this command again: it takes only seconds now"
        )
    })?;
    let mut counter = Counter::open(data, keeper.network(), &[])?;
    // It may have been counted right before a crash.
    if counter.next(key).is_none() {
        counter.add(key, leaves)?;
    }
    Ok(())
}

/// Makes a key, or goes on with it. For a key that is there but has lost its caches, it makes
/// them again.
pub fn make(wish: &Wish) -> Result<(), String> {
    let name = wish.name;
    if name.is_empty() || name.starts_with('.') || name.contains('/') {
        return Err(format!("{name} can't be the name of a key"));
    }
    if wish.height.is_some_and(|height| height > HEIGHT as u32) {
        return Err(format!("--height is at most {HEIGHT}"));
    }
    if !has_journal(wish.data) {
        return Err(format!(
            "{} has no slashing protection, which says of which network it is. Start `validator \
             run` with it first, or `import` into it",
            wish.data
        ));
    }
    for folder in [wish.keystores, wish.passwords] {
        make_folder(folder, &format!("{folder}/.."))?;
    }
    let file = |ending: &str| format!("{name}.{ending}");
    let path = |ending: &str| format!("{}/{name}.{ending}", wish.keystores);
    let finished = read(&path("json"))?;
    let is_new = finished.is_none();
    if finished.is_some() {
        let has = |cache: &str| fs::metadata(path(cache)).is_ok();
        if has(KEY_CACHE) && has(VRF_CACHE) {
            remove(wish.keystores, &path(PARTS))?;
            remove(wish.keystores, &path(UNFINISHED))?;
            return Err(format!("{} is there already", path("json")));
        }
    }
    let ending = if is_new { UNFINISHED } else { "json" };
    if is_new && read(&path(UNFINISHED))?.is_none() {
        begin(wish, &file(UNFINISHED))?;
    }
    let source = path(ending);
    let opened = File::open(&source).map_err(|error| format!("{source}: {error}"))?;
    let _lock = lock(opened, &source)?;
    let Some((text, keystore)) = read(&source)? else {
        return Err(format!("{source} has gone"));
    };
    if !keystore.pubkey.as_ref().is_some_and(is_pq) {
        return Err(format!("{source} has a BLS key"));
    }
    let height = match (height_of(&keystore), wish.height) {
        (Some(height), Some(wanted)) if height != wanted => {
            return Err(format!("{source} was begun with --height {height}"));
        }
        (Some(height), _) | (None, Some(height)) => height,
        (None, None) => HEIGHT as u32,
    };
    let (password, _) = password_of(wish.passwords, name)?;
    let secrets = keystore
        .open_pq(&password)
        .map_err(|error| format!("{source}: {error:?}"))?;
    if height < HEIGHT as u32 {
        log("this key has fewer leaves and slots than it should: use it only on a test network");
    }
    let mut hasher = Hasher::new();
    hasher.update(&text);
    let work = Work {
        secrets,
        height,
        keys: xmss::parts(height),
        trees: trees_for(height),
        id: hasher.finish(),
    };
    let nodes = make_all(&work, wish.keystores, &file(PARTS), wish.threads)?;
    let Some((key, tree)) = work.join(&nodes) else {
        return Err("the parts don't fit together".to_string());
    };
    let made = PqSecrets {
        public_key: key.public_key(),
        vrf_root: tree.root(),
        ..work.secrets
    };
    if is_new {
        count(wish.data, &made.public_key, 1 << height.min(HEIGHT as u32))?;
    } else if made.public_key != keystore_key(&keystore) {
        return Err(format!("{source} has a key with another --height"));
    }
    save(wish.keystores, &file(KEY_CACHE), &key.cache())?;
    save(wish.keystores, &file(VRF_CACHE), &tree.cache())?;
    if is_new {
        let keystore = seal(&made, &password)?;
        save(wish.keystores, &file("json"), keystore.to_json().as_bytes())?;
        remove(wish.keystores, &path(UNFINISHED))?;
    }
    remove(wish.keystores, &path(PARTS))?;
    let data = [made.public_key, made.vrf_root].concat();
    let text = format!(
        "{} has the key {}\n\
         To register it (EIP-8483), the validator's withdrawal address sends these 80 bytes as \
         pq_data:\n{}\n",
        path("json"),
        json::to_hex(&made.public_key),
        json::to_hex(&data)
    );
    stdout()
        .write_all(text.as_bytes())
        .map_err(|error| format!("stdout: {error}"))
}

/// The key in the name that a keystore has.
fn keystore_key(keystore: &Keystore) -> [u8; xmss::PUBLIC_KEY] {
    let name = keystore.pubkey.unwrap_or([0; 48]);
    let mut key = [0; xmss::PUBLIC_KEY];
    key.copy_from_slice(&name[8..]);
    key
}
