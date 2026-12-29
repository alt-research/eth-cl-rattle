// The keys, and all that is signed with them.
//
// A key is local, opened from a keystore, or remote, in a signer that speaks the Remote Signing
// API. Either way, it signs two kinds of things only: what `Keeper` has approved, and what is
// harmless. Keys can come and go while the program runs, through the key manager.
//
// From Izar on, validators have post-quantum keys. Those are local, and come only when the
// program starts. Each signature takes a leaf that `Counter` has on the disk as used. A key of
// either kind signs only messages of its own forks.
//
// A remote signer is asked only after all local keys have signed, so a signer that is slow or
// away holds up nobody but its own keys, and those only until the duty's end. Each signer gets
// threads of its own. What it answers is used only if it is a signature of the right root by
// the right key, and only if the key is still here.

use crate::clock::now;
use crate::connection::Connection;
use crate::counter::{Counter, why_not};
use crate::keeper::{Approved, lock};
use crate::locks::Mutex;
use crate::threads::both;
use bls::{PublicKey, SecretKey, verify};
use http::{Address, post_to};
use keystore::{Keystore, PqSecrets, is_pq, pq_name};
use std::fs::{self, File};
use std::sync::Arc;
use table::Table;
use types::{PqPubkey, Pubkey, Reveal, Root, Signature, key_in};
use validator_core::exits::Leaving;
use validator_core::leaves::Leaf;
use validator_core::post_quantum::{Seeds, Signer, Unopened, open_keys, reveal};
use validator_core::remote::{read_signature, request, sign_path};
use validator_core::signing::{Chain, Harmless, Message, Seal};

/// The name of a keystore in a folder of its own, which most clients give it.
pub const FILE: &str = "voting-keystore.json";

/// What the caches of a post-quantum key are named, after its keystore without `.json`. They
/// hold no secret, but take hours to make again.
pub const KEY_CACHE: &str = "xmss-cache";
pub const VRF_CACHE: &str = "vrf-cache";

/// How many requests go to one signer at once.
const WAYS: usize = 8;
/// The most connections that are kept open for later.
const MOST_KEPT: usize = 64;
/// The longest answer of a signer.
const MOST_BODY: usize = 64 << 10;
/// How often the signatures that came from signers are handed over, in milliseconds.
pub const LOOK_MS: u64 = 5;

/// Where a key is.
#[derive(Clone)]
pub enum Place {
    /// The key itself, and the files that it came from, if any.
    Local {
        secret: SecretKey,
        keystore: Option<String>,
        password: Option<String>,
        /// As the keystore says.
        derivation_path: String,
    },
    Remote(Remote),
    /// What a validator has from Izar on.
    PostQuantum(Arc<PostQuantum>),
}

/// A validator's post-quantum key, and its tree of secrets for RANDAO.
pub struct PostQuantum {
    public_key: PqPubkey,
    pub signer: Mutex<Signer>,
    secrets: vrf::Tree,
}

/// A key in a signer.
#[derive(Clone)]
pub struct Remote {
    pub signer: Address,
    /// The signer's address as it was given.
    pub url: String,
    pub key: PublicKey,
    /// Given when the program started, so the key manager can't remove it.
    pub is_fixed: bool,
}

struct Entry {
    // A signing job keeps this exact registration, even if the key is
    // removed and re-added. Never acquire the table while holding this lock.
    active: Mutex<bool>,
    place: Place,
    /// Each key that comes gets a new number, so that an answer for a key that has gone in the
    /// meantime, and perhaps come back, is never taken.
    number: u64,
}

struct Set {
    keys: Table<Pubkey, Arc<Entry>>,
    next: u64,
}

pub struct Keys {
    set: Mutex<Set>,
    /// Connections to signers that are free.
    connections: Mutex<Vec<Connection>>,
    /// How long a signer has for one signature.
    pub timeout_ms: u64,
    /// Where the keystores and their passwords are.
    pub folder: String,
    pub passwords: String,
    /// Keystores of post-quantum keys, until `start_post_quantum`.
    later: Vec<(String, PqSecrets)>,
    /// The leaves that these keys have used. `None` if there are none.
    counter: Mutex<Option<Counter>>,
    /// How many of them sign at once.
    threads: usize,
    /// Another program that asks can't use the same keystores.
    _lock: File,
}

/// What a key is asked to sign. Only an `Approved`, a `Harmless` or a `Leaving` makes one.
#[derive(Clone, Copy)]
pub struct Job<'a> {
    pubkey: Pubkey,
    signing_root: Root,
    message: &'a Message,
}

impl<'a> Job<'a> {
    /// A block or a vote. `message` is what was approved.
    pub fn approved(approved: &Approved, message: &'a Message) -> Job<'a> {
        Job {
            pubkey: *approved.pubkey(),
            signing_root: *approved.signing_root(),
            message,
        }
    }

    pub fn harmless(pubkey: &Pubkey, harmless: &'a Harmless) -> Job<'a> {
        Job {
            pubkey: *pubkey,
            signing_root: *harmless.signing_root(),
            message: harmless.message(),
        }
    }

    /// An exit, which only `validator exit` and the key manager ask for.
    pub fn leaving(pubkey: &Pubkey, leaving: &'a Leaving) -> Job<'a> {
        Job {
            pubkey: *pubkey,
            signing_root: *leaving.signing_root(),
            message: leaving.message(),
        }
    }
}

/// A job for a remote key: its place in the list, the key, and the key's number.
pub struct Asked {
    place: usize,
    remote: Remote,
    number: u64,
}

/// Signatures for some jobs, by their places.
pub type Turn = Vec<(usize, Seal)>;

/// What came of some jobs at once: the signatures of local keys, the jobs for signers, and
/// those that failed, and why.
pub struct Local {
    pub signed: Turn,
    pub asked: Vec<Asked>,
    pub failed: Vec<(usize, String)>,
}

/// A job for a post-quantum key, which has no leaf yet.
struct Waiting {
    place: usize,
    key: Arc<PostQuantum>,
    root: Root,
    pubkey: Pubkey,
    number: u64,
}

/// What a post-quantum key signs, and where.
struct Task {
    place: usize,
    key: Arc<PostQuantum>,
    root: Root,
    leaf: Leaf,
}

/// Signs at leaves that the disk has as used, on up to so many threads. Each takes some 20 ms.
fn sign_tasks(mut tasks: Vec<Task>, threads: usize) -> Vec<(usize, Result<Seal, String>)> {
    let half = tasks.len() / 2;
    if threads < 2 || half == 0 {
        let mut signed = Vec::with_capacity(tasks.len());
        for task in tasks {
            let seal = task.key.signer.lock().sign(task.leaf, &task.root);
            let seal = seal.map_err(|_| "its key has no such leaf".to_string());
            signed.push((task.place, seal));
        }
        return signed;
    }
    let right = tasks.split_off(half);
    let (mut signed, more) = both(
        move || sign_tasks(right, threads - threads / 2),
        move || sign_tasks(tasks, threads / 2),
    );
    signed.extend(more);
    signed
}

/// What the signers have answered so far.
pub struct Ready {
    signed: Turn,
    failed: Vec<(usize, String)>,
    is_done: bool,
}

impl Ready {
    pub fn new() -> Mutex<Ready> {
        Mutex::new(Ready {
            signed: Vec::new(),
            failed: Vec::new(),
            is_done: false,
        })
    }

    /// The signatures that have come since the last look, and whether all signers have answered.
    pub fn take(ready: &Mutex<Ready>) -> (Turn, bool) {
        let mut ready = ready.lock();
        let signed = std::mem::take(&mut ready.signed);
        (signed, ready.is_done)
    }

    /// The jobs that failed, and why.
    pub fn failed(ready: &Mutex<Ready>) -> Vec<(usize, String)> {
        std::mem::take(&mut ready.lock().failed)
    }
}

/// Signs jobs, and hands the signatures to `take` in turns: first those of all local keys
/// together, then those of the remote ones as they come, until `end` at the latest. So no key
/// waits for a signer that is slow. Gives the places of the jobs that weren't signed by a key
/// that is here, and why. Jobs whose keys aren't here are left out.
///
/// This is a macro and not a generic function, so that each caller's threads have a `take` of
/// a type that is known, and the proofs see that it doesn't panic.
macro_rules! sign_in_turns {
    ($keys:expr, $chain:expr, $jobs:expr, $end:expr, $take:expr) => {{
        let keys: &crate::keys::Keys = $keys;
        let chain: &validator_core::signing::Chain = $chain;
        let jobs: &[crate::keys::Job] = $jobs;
        let end: u64 = $end;
        let mut take = $take;
        let crate::keys::Local {
            signed,
            asked,
            mut failed,
        } = keys.sign_local(chain, jobs);
        if !signed.is_empty() {
            take(signed);
        }
        if !asked.is_empty() {
            let ready = crate::keys::Ready::new();
            crate::threads::both(
                || keys.sign_remote(chain, jobs, asked, end, &ready),
                || loop {
                    crate::clock::pause(crate::keys::LOOK_MS);
                    let (signed, is_done) = crate::keys::Ready::take(&ready);
                    if !signed.is_empty() {
                        take(signed);
                    }
                    if is_done {
                        break;
                    }
                },
            );
            failed.extend(crate::keys::Ready::failed(&ready));
        }
        failed
    }};
}

/// A keystore and its password. Neither is ever printed.
pub struct Sealed {
    pub path: String,
    pub keystore: Keystore,
    pub password: String,
    pub password_path: String,
}

/// Where a folder says that keystores are: `NAME/voting-keystore.json` or `NAME.json`.
fn find(folder: &str) -> Result<Vec<(String, String)>, String> {
    let told = |error| format!("{folder}: {error}");
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).map_err(told)? {
        let entry = entry.map_err(told)?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(stem) = name.strip_suffix(".json") {
            found.push((format!("{folder}/{name}"), stem.to_string()));
            continue;
        }
        let path = format!("{folder}/{name}/{FILE}");
        if fs::metadata(&path).is_ok() {
            found.push((path, name));
        }
    }
    found.sort();
    Ok(found)
}

/// What a keystore holds.
pub enum Unsealed {
    Bls(SecretKey),
    /// What a validator has from Izar on.
    PostQuantum(PqSecrets),
}

/// Opens a keystore with its password.
fn unseal(sealed: &Sealed) -> Result<(Pubkey, Unsealed), String> {
    let told = |error| format!("{}: {error:?}", sealed.path);
    if sealed.keystore.pubkey.as_ref().is_some_and(is_pq) {
        let secrets = sealed.keystore.open_pq(&sealed.password).map_err(told)?;
        return Ok((pq_name(&secrets.public_key), Unsealed::PostQuantum(secrets)));
    }
    let secret = sealed.keystore.open_key(&sealed.password).map_err(told)?;
    let Some(key) = SecretKey::from_bytes(&secret) else {
        return Err(format!("{} has no key", sealed.path));
    };
    Ok((key.public_key().to_bytes(), Unsealed::Bls(key)))
}

/// Opens keystores on up to so many threads, and gives the keys in their order. Each takes
/// about a second.
pub fn unseal_all(sealed: &[Sealed], threads: usize) -> Vec<Result<(Pubkey, Unsealed), String>> {
    let half = sealed.len() / 2;
    let (Some(left), Some(right)) = (sealed.get(..half), sealed.get(half..)) else {
        return Vec::new();
    };
    if threads < 2 || half == 0 {
        let mut opened = Vec::with_capacity(sealed.len());
        for one in sealed {
            opened.push(unseal(one));
        }
        return opened;
    }
    let (mut opened, more) = both(
        || unseal_all(left, threads / 2),
        || unseal_all(right, threads - threads / 2),
    );
    opened.extend(more);
    opened
}

/// A cache of a post-quantum key, beside its keystore.
pub fn cache_path(keystore: &str, cache: &str) -> String {
    let name = keystore.strip_suffix(".json").unwrap_or(keystore);
    format!("{name}.{cache}")
}

/// Opens a post-quantum key with the caches beside its keystore. `next` is the leaf where it
/// signs next.
pub fn load(keystore: &str, secrets: &PqSecrets, next: u64) -> Result<PostQuantum, String> {
    let (key_path, vrf_path) = (
        cache_path(keystore, KEY_CACHE),
        cache_path(keystore, VRF_CACHE),
    );
    let read = |path: &str| fs::read(path).map_err(|error| format!("{path}: {error}"));
    let seeds = Seeds {
        key_seed: &secrets.key_seed,
        vrf_seed: &secrets.vrf_seed,
        public_key: &secrets.public_key,
        vrf_root: &secrets.vrf_root,
    };
    let opened = open_keys(seeds, &read(&key_path)?, &read(&vrf_path)?, next);
    let (signer, tree) = opened.map_err(|unopened| {
        let path = match unopened {
            Unopened::KeyCache => key_path,
            Unopened::VrfCache => vrf_path,
        };
        format!("{path} isn't of the key in {keystore}")
    })?;
    Ok(PostQuantum {
        public_key: secrets.public_key,
        signer: Mutex::new(signer),
        secrets: tree,
    })
}

/// Opens post-quantum keys on up to so many threads, and gives them in their order. Each reads
/// 80 MB, and takes some seconds.
fn load_all(
    found: &[(String, PqSecrets)],
    counter: &Counter,
    threads: usize,
) -> Vec<Result<PostQuantum, String>> {
    let half = found.len() / 2;
    let (Some(left), Some(right)) = (found.get(..half), found.get(half..)) else {
        return Vec::new();
    };
    if threads < 2 || half == 0 {
        let mut loaded = Vec::with_capacity(found.len());
        for (keystore, secrets) in found {
            let next = counter.next(&secrets.public_key).unwrap_or(0);
            loaded.push(load(keystore, secrets, next));
        }
        return loaded;
    }
    let (mut loaded, more) = both(
        || load_all(left, counter, threads / 2),
        || load_all(right, counter, threads - threads / 2),
    );
    loaded.extend(more);
    loaded
}

/// The password of a keystore `NAME`, in the file `NAME` or `NAME.txt`.
pub fn password_of(passwords: &str, name: &str) -> Result<(String, String), String> {
    let mut path = format!("{passwords}/{name}");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => {
            path = format!("{passwords}/{name}.txt");
            fs::read(&path).map_err(|error| format!("{passwords}/{name}: {error}"))?
        }
    };
    let Ok(password) = String::from_utf8(bytes) else {
        return Err(format!("{passwords}/{name} isn't text"));
    };
    Ok((password.trim_end_matches(['\r', '\n']).to_string(), path))
}

/// Asks a signer once.
pub fn ask(
    connection: &mut Connection,
    chain: &Chain,
    job: &Job,
    remote: &Remote,
    end: u64,
) -> Result<Signature, String> {
    let body = request(chain, job.message, &job.signing_root);
    let fields = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ];
    let path = sign_path(&job.pubkey);
    let asked = post_to(&remote.signer, &path, &fields, &body);
    let answer = connection.ask(&asked, MOST_BODY, end)?;
    match answer.status {
        200 => {}
        404 => return Err("the signer doesn't have the key".to_string()),
        412 => return Err("the signer's own slashing protection refuses".to_string()),
        status => return Err(format!("the signer answered {status}")),
    }
    let Some(signature) = read_signature(&answer.body) else {
        return Err("the signer's answer isn't a signature".to_string());
    };
    if !verify(&remote.key, &job.signing_root, &signature) {
        return Err("the signer gave a signature that isn't the key's".to_string());
    }
    Ok(signature)
}

impl Keys {
    /// Opens all keystores of a folder. The password for `NAME` is in the file `NAME` or
    /// `NAME.txt` of the other folder. The folder may have none. A signer has so long for
    /// each signature.
    pub fn open(
        folder: &str,
        passwords: &str,
        threads: usize,
        timeout_ms: u64,
    ) -> Result<Keys, String> {
        let file = File::open(folder).map_err(|error| format!("{folder}: {error}"))?;
        let lock = lock(file, folder)?;
        let mut sealed = Vec::new();
        for (path, name) in find(folder)? {
            let text = fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
            let keystore =
                Keystore::from_json(&text).map_err(|error| format!("{path}: {error:?}"))?;
            let (password, password_path) = password_of(passwords, &name)?;
            sealed.push(Sealed {
                path,
                keystore,
                password,
                password_path,
            });
        }
        let mut set = Set {
            keys: Table::new(),
            next: 0,
        };
        let mut later = Vec::new();
        for (one, opened) in sealed.iter().zip(unseal_all(&sealed, threads)) {
            let (pubkey, secret) = match opened? {
                (pubkey, Unsealed::Bls(secret)) => (pubkey, secret),
                (_, Unsealed::PostQuantum(secrets)) => {
                    later.push((one.path.clone(), secrets));
                    continue;
                }
            };
            // The key manager deletes one file of a key, and the other would sign again after
            // a restart.
            if let Some(entry) = set.keys.get(&pubkey) {
                let other = match &entry.place {
                    Place::Local {
                        keystore: Some(other),
                        ..
                    } => other.as_str(),
                    _ => "another keystore",
                };
                return Err(format!("{} has the same key as {other}", one.path));
            }
            let place = Place::Local {
                secret,
                keystore: Some(one.path.clone()),
                password: Some(one.password_path.clone()),
                derivation_path: one.keystore.path.clone(),
            };
            set.add(pubkey, place);
        }
        Ok(Keys {
            set: Mutex::new(set),
            connections: Mutex::new(Vec::new()),
            timeout_ms,
            folder: folder.to_string(),
            passwords: passwords.to_string(),
            later,
            counter: Mutex::new(None),
            threads,
            _lock: lock,
        })
    }

    /// How many post-quantum keys wait for `start_post_quantum`.
    pub fn waiting(&self) -> usize {
        self.later.len()
    }

    /// Opens the post-quantum keys that `open` has found, once it's known which network this
    /// is, with the file in the data folder that says which of their leaves are used. If one
    /// can't be opened, none may sign.
    pub fn start_post_quantum(&mut self, folder: &str, network: &Root) -> Result<(), String> {
        let later = std::mem::take(&mut self.later);
        if later.is_empty() {
            return Ok(());
        }
        let mut names = Vec::with_capacity(later.len());
        for (path, secrets) in &later {
            if names.contains(&secrets.public_key) {
                return Err(format!("{path} has a key that is there twice"));
            }
            names.push(secrets.public_key);
        }
        let counter = Counter::open(folder, network, &names)?;
        for loaded in load_all(&later, &counter, self.threads) {
            let key = loaded?;
            let pubkey = pq_name(&key.public_key);
            self.add(pubkey, Place::PostQuantum(Arc::new(key)));
        }
        *self.counter.lock() = Some(counter);
        Ok(())
    }

    /// Makes what the next signatures of the post-quantum keys need, so that they don't have
    /// to wait for it. Mostly it's there already. Gives the keys that have no leaf left.
    pub fn prepare(&self) -> Vec<Pubkey> {
        let mut found = Vec::new();
        for (pubkey, entry) in self.set.lock().keys.entries() {
            if let Place::PostQuantum(key) = &entry.place {
                found.push((*pubkey, key.clone()));
            }
        }
        let mut spent = Vec::new();
        for (pubkey, key) in found {
            if !key.signer.lock().prepare() {
                spent.push(pubkey);
            }
        }
        spent
    }

    /// What a post-quantum key reveals in its block of a slot, which takes some 40 ms. `None`
    /// if the key isn't one, or its tree doesn't reach that far.
    pub fn reveal(&self, pubkey: &Pubkey, slot: u64) -> Option<Reveal> {
        let key = match self.set.lock().keys.get(pubkey).map(Arc::as_ref) {
            Some(Entry {
                place: Place::PostQuantum(key),
                ..
            }) => key.clone(),
            _ => return None,
        };
        reveal(&key.secrets, slot)
    }

    pub fn len(&self) -> usize {
        self.set.lock().keys.len()
    }

    pub fn has(&self, pubkey: &Pubkey) -> bool {
        self.set.lock().keys.contains(pubkey)
    }

    pub fn pubkeys(&self) -> Vec<Pubkey> {
        let set = self.set.lock();
        let mut pubkeys = Vec::with_capacity(set.keys.len());
        for (pubkey, _) in set.keys.entries() {
            pubkeys.push(*pubkey);
        }
        pubkeys
    }

    /// The keys that sign from Izar on, or those until then.
    pub fn pubkeys_of(&self, is_izar: bool) -> Vec<Pubkey> {
        let mut pubkeys = self.pubkeys();
        pubkeys.retain(|pubkey| key_in(pubkey).is_some() == is_izar);
        pubkeys
    }

    /// The local keys that the key manager can change, with their derivation paths.
    pub fn locals(&self) -> Vec<(Pubkey, String)> {
        let set = self.set.lock();
        let mut found = Vec::new();
        for (pubkey, entry) in set.keys.entries() {
            if let Place::Local {
                derivation_path, ..
            } = &entry.place
            {
                found.push((*pubkey, derivation_path.clone()));
            }
        }
        found
    }

    pub fn remotes(&self) -> Vec<(Pubkey, Remote)> {
        let set = self.set.lock();
        let mut found = Vec::new();
        for (pubkey, entry) in set.keys.entries() {
            if let Place::Remote(remote) = &entry.place {
                found.push((*pubkey, remote.clone()));
            }
        }
        found
    }

    /// Adds a key, unless it is here already. Gives whether it was added.
    pub fn add(&self, pubkey: Pubkey, place: Place) -> bool {
        let mut set = self.set.lock();
        if set.keys.contains(&pubkey) {
            return false;
        }
        set.add(pubkey, place);
        true
    }

    /// Takes keys away, if they are of the kind `is_remote` says, and none that are post-quantum.
    /// From when this returns, they sign nothing. Gives where each was.
    pub fn remove(&self, pubkeys: &[Pubkey], is_remote: bool) -> Vec<Option<Place>> {
        let mut set = self.set.lock();
        let mut removed = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            let is_kind = match set.keys.get(pubkey).map(|entry| &entry.place) {
                Some(Place::Remote(_)) => is_remote,
                Some(Place::Local { .. }) => !is_remote,
                Some(Place::PostQuantum(_)) | None => false,
            };
            if !is_kind {
                removed.push(None);
                continue;
            }
            removed.push(set.keys.get(pubkey).map(|entry| {
                // Wait for an in-flight local signature and cancel queued ones.
                *entry.active.lock() = false;
                entry.place.clone()
            }));
            set.keys.retain(|key, _| key != pubkey);
        }
        removed
    }

    /// Signs with the local keys, and gives the places of the jobs whose keys are remote. A key
    /// that isn't of the message's fork signs nothing.
    pub fn sign_local(&self, chain: &Chain, jobs: &[Job]) -> Local {
        let mut out = Local {
            signed: Vec::with_capacity(jobs.len()),
            asked: Vec::new(),
            failed: Vec::new(),
        };
        let mut waiting = Vec::new();
        let mut local = Vec::new();
        {
            let set = self.set.lock();
            let mut next: usize = 0;
            for job in jobs {
                let place = next;
                next = next.saturating_add(1);
                let Some(entry) = set.keys.get(&job.pubkey) else {
                    continue;
                };
                let is_new = matches!(entry.place, Place::PostQuantum(_));
                if !chain.is_for(is_new, job.message) {
                    let reason = "a key of its kind doesn't sign this".to_string();
                    out.failed.push((place, reason));
                    continue;
                }
                match &entry.place {
                    Place::Local { .. } => local.push((place, Arc::clone(entry), job.signing_root)),
                    Place::Remote(remote) => out.asked.push(Asked {
                        place,
                        remote: remote.clone(),
                        number: entry.number,
                    }),
                    Place::PostQuantum(key) => waiting.push(Waiting {
                        place,
                        key: key.clone(),
                        root: job.signing_root,
                        pubkey: job.pubkey,
                        number: entry.number,
                    }),
                }
            }
        }
        // Epoch duty batches must not block proposals or unrelated key
        // lookups for the duration of all the local signatures.
        for (place, entry, root) in local {
            if let Some(seal) = entry.sign_local(&root) {
                out.signed.push((place, seal));
            } else {
                out.failed
                    .push((place, "the key has been removed".to_string()));
            }
        }
        if !waiting.is_empty() {
            self.sign_post_quantum(waiting, &mut out);
        }
        out
    }

    /// Gives each job a leaf of its own, all with one write, and signs at them.
    fn sign_post_quantum(&self, waiting: Vec<Waiting>, out: &mut Local) {
        let mut names = Vec::with_capacity(waiting.len());
        for one in &waiting {
            names.push(one.key.public_key);
        }
        // From here on, the disk has the leaves as used.
        let taken = match self.counter.lock().as_mut() {
            Some(counter) => counter.take(&names),
            None => Err("nobody counts the leaves of its key".to_string()),
        };
        let leaves = match taken {
            Ok(leaves) => leaves,
            Err(reason) => {
                for one in &waiting {
                    out.failed.push((one.place, reason.clone()));
                }
                return;
            }
        };
        let mut tasks = Vec::with_capacity(waiting.len());
        for (one, leaf) in waiting.iter().zip(leaves) {
            match leaf {
                Ok(leaf) => tasks.push(Task {
                    place: one.place,
                    key: one.key.clone(),
                    root: one.root,
                    leaf,
                }),
                Err(refused) => out.failed.push((one.place, why_not(refused))),
            }
        }
        let signed = sign_tasks(tasks, self.threads);
        let set = self.set.lock();
        for (place, seal) in signed {
            let is_here = waiting.iter().any(|one| {
                one.place == place
                    && set.keys.get(&one.pubkey).map(|entry| entry.number) == Some(one.number)
            });
            match seal {
                Ok(_) if !is_here => {
                    let reason = "the key has been removed".to_string();
                    out.failed.push((place, reason));
                }
                Ok(seal) => out.signed.push((place, seal)),
                Err(reason) => out.failed.push((place, reason)),
            }
        }
    }

    /// A free connection to a signer.
    fn connection(&self, signer: &Address) -> Connection {
        let mut free = self.connections.lock();
        let mut kept = Vec::with_capacity(free.len());
        let mut found = None;
        for connection in free.drain(..) {
            if found.is_none() && connection.address == *signer {
                found = Some(connection);
            } else {
                kept.push(connection);
            }
        }
        *free = kept;
        match found {
            Some(connection) => connection,
            None => Connection::new(signer.clone()),
        }
    }

    fn give_back(&self, connection: Connection) {
        let mut free = self.connections.lock();
        if free.len() < MOST_KEPT {
            free.push(connection);
        }
    }

    /// Asks the signers, each on threads of its own, and puts what comes for keys that are still
    /// here into `ready` at once.
    pub fn sign_remote(
        &self,
        chain: &Chain,
        jobs: &[Job],
        asked: Vec<Asked>,
        end: u64,
        ready: &Mutex<Ready>,
    ) {
        // Those of each signer together.
        let mut groups: Vec<Vec<Asked>> = Vec::new();
        for one in asked {
            let mut group = None;
            for other in groups.iter_mut() {
                if other.first().map(|first| &first.remote.signer) == Some(&one.remote.signer) {
                    group = Some(other);
                    break;
                }
            }
            match group {
                Some(group) => group.push(one),
                None => groups.push(vec![one]),
            }
        }
        self.ask_groups(chain, jobs, &groups, end, ready);
        ready.lock().is_done = true;
    }

    /// Asks the signers of some groups, each on threads of its own.
    fn ask_groups(
        &self,
        chain: &Chain,
        jobs: &[Job],
        groups: &[Vec<Asked>],
        end: u64,
        ready: &Mutex<Ready>,
    ) {
        let half = groups.len() / 2;
        let (Some(left), Some(right)) = (groups.get(..half), groups.get(half..)) else {
            return;
        };
        if half == 0 {
            for group in groups {
                self.ask_some(chain, jobs, group, WAYS, end, ready);
            }
            return;
        }
        both(
            || self.ask_groups(chain, jobs, left, end, ready),
            || self.ask_groups(chain, jobs, right, end, ready),
        );
    }

    /// Asks for some signatures, up to `ways` at once.
    fn ask_some(
        &self,
        chain: &Chain,
        jobs: &[Job],
        asked: &[Asked],
        ways: usize,
        end: u64,
        ready: &Mutex<Ready>,
    ) {
        let half = asked.len() / 2;
        let (Some(left), Some(right)) = (asked.get(..half), asked.get(half..)) else {
            return;
        };
        if ways < 2 || half == 0 {
            for one in asked {
                self.ask_one(chain, jobs, one, end, ready);
            }
            return;
        }
        both(
            || self.ask_some(chain, jobs, left, ways / 2, end, ready),
            || self.ask_some(chain, jobs, right, ways - ways / 2, end, ready),
        );
    }

    /// Asks for one signature, and puts it into `ready` if its key is still here.
    fn ask_one(&self, chain: &Chain, jobs: &[Job], one: &Asked, end: u64, ready: &Mutex<Ready>) {
        let Some(job) = jobs.get(one.place) else {
            return;
        };
        let end = end.min(now().saturating_add(self.timeout_ms));
        let mut connection = self.connection(&one.remote.signer);
        let answer = ask(&mut connection, chain, job, &one.remote, end);
        self.give_back(connection);
        // A key that was removed or added once more meanwhile signs nothing more.
        let set = self.set.lock();
        let is_here = match set.keys.get(&job.pubkey) {
            Some(entry) => entry.number == one.number,
            None => false,
        };
        let mut ready = ready.lock();
        match answer {
            Ok(_) if !is_here => ready
                .failed
                .push((one.place, "the key has been removed".to_string())),
            Ok(signature) => ready.signed.push((one.place, Seal::new(signature))),
            Err(reason) => ready.failed.push((one.place, reason)),
        }
    }

    /// Signs one job.
    pub fn sign(&self, chain: &Chain, job: &Job, end: u64) -> Result<Seal, String> {
        let mut found = Err("its key is missing".to_string());
        let jobs = [*job];
        let failed = sign_in_turns!(self, chain, &jobs, end, |mut signed: crate::keys::Turn| {
            if let Some((_, seal)) = signed.pop() {
                found = Ok(seal);
            }
        });
        for (_, reason) in failed {
            found = Err(reason);
        }
        found
    }

    /// Signs all jobs, and gives the signatures in their order. A key that is missing or that
    /// failed gives `None`.
    pub fn sign_all(&self, chain: &Chain, jobs: &[Job], end: u64) -> Vec<Option<Seal>> {
        let mut found = vec![None; jobs.len()];
        sign_in_turns!(self, chain, jobs, end, |signed: crate::keys::Turn| {
            for (place, seal) in signed {
                if let Some(slot) = found.get_mut(place) {
                    *slot = Some(seal);
                }
            }
        });
        found
    }
}

impl Entry {
    fn sign_local(&self, root: &Root) -> Option<Seal> {
        let Place::Local { secret, .. } = &self.place else {
            return None;
        };
        let active = self.active.lock();
        if !*active {
            return None;
        }
        Some(Seal::new(secret.sign(root).to_bytes()))
    }
}

impl Set {
    fn add(&mut self, pubkey: Pubkey, place: Place) {
        let number = self.next;
        self.next = self.next.saturating_add(1);
        self.keys.insert(
            pubkey,
            Arc::new(Entry {
                active: Mutex::new(true),
                place,
                number,
            }),
        );
    }
}

#[cfg(test)]
#[test]
fn queued_signature_cannot_follow_a_key_across_removal() {
    let mut set = Set {
        keys: Table::new(),
        next: 0,
    };
    let pubkey = [1; 48];
    let local = || Place::Local {
        secret: SecretKey::from_bytes(&[1; 32]).unwrap(),
        keystore: None,
        password: None,
        derivation_path: String::new(),
    };
    set.add(pubkey, local());
    let queued = set.keys.get(&pubkey).unwrap().clone();
    assert!(queued.sign_local(&[2; 32]).is_some());
    *queued.active.lock() = false;
    set.keys.retain(|key, _| key != &pubkey);
    set.add(pubkey, local());
    assert!(queued.sign_local(&[2; 32]).is_none());
    assert!(
        set.keys
            .get(&pubkey)
            .unwrap()
            .sign_local(&[2; 32])
            .is_some()
    );
}
