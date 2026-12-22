// The keys, and all that is signed with them.
//
// A key is local, opened from a keystore, or remote, in a signer that speaks the Remote Signing
// API. Either way, it signs two kinds of things only: what `Keeper` has approved, and what is
// harmless. Keys can come and go while the program runs, through the key manager.
//
// A remote signer is asked only after all local keys have signed, so a signer that is slow or
// away holds up nobody but its own keys, and those only until the duty's end. Each signer gets
// threads of its own. What it answers is used only if it is a signature of the right root by
// the right key, and only if the key is still here.

use crate::clock::now;
use crate::connection::Connection;
use crate::keeper::{Approved, lock};
use crate::locks::Mutex;
use crate::threads::both;
use bls::{PublicKey, SecretKey, verify};
use http::{Address, post_to};
use keystore::Keystore;
use std::fs::{self, File};
use table::Table;
use types::{Pubkey, Root, Signature};
use validator_core::exits::Leaving;
use validator_core::remote::{read_signature, request, sign_path};
use validator_core::signing::{Chain, Harmless, Message};

/// The name of a keystore in a folder of its own, which most clients give it.
pub const FILE: &str = "voting-keystore.json";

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

#[derive(Clone)]
struct Entry {
    place: Place,
    /// Each key that comes gets a new number, so that an answer for a key that has gone in the
    /// meantime, and perhaps come back, is never taken.
    number: u64,
}

struct Set {
    keys: Table<Pubkey, Entry>,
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
pub type Turn = Vec<(usize, Signature)>;

/// What the signers have answered so far.
pub struct Ready {
    signed: Vec<(usize, Signature)>,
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
    pub fn take(ready: &Mutex<Ready>) -> (Vec<(usize, Signature)>, bool) {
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
        let (signed, asked) = keys.sign_local(jobs);
        if !signed.is_empty() {
            take(signed);
        }
        if asked.is_empty() {
            Vec::new()
        } else {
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
            crate::keys::Ready::failed(&ready)
        }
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

/// Opens a keystore with its password.
fn unseal(sealed: &Sealed) -> Result<(Pubkey, SecretKey), String> {
    let told = |error| format!("{}: {error:?}", sealed.path);
    let secret = sealed.keystore.open_key(&sealed.password).map_err(told)?;
    let Some(key) = SecretKey::from_bytes(&secret) else {
        return Err(format!("{} has no key", sealed.path));
    };
    Ok((key.public_key().to_bytes(), key))
}

/// Opens keystores on up to so many threads, and gives the keys in their order. Each takes
/// about a second.
pub fn unseal_all(sealed: &[Sealed], threads: usize) -> Vec<Result<(Pubkey, SecretKey), String>> {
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

/// The password of a keystore `NAME`, in the file `NAME` or `NAME.txt`.
fn password_of(passwords: &str, name: &str) -> Result<(String, String), String> {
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
        for (one, opened) in sealed.iter().zip(unseal_all(&sealed, threads)) {
            let (pubkey, secret) = opened?;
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
            _lock: lock,
        })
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

    /// The local keys, with their derivation paths.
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

    /// Takes keys away, if they are of the kind `is_remote` says. From when this returns, they
    /// sign nothing. Gives where each was.
    pub fn remove(&self, pubkeys: &[Pubkey], is_remote: bool) -> Vec<Option<Place>> {
        let mut set = self.set.lock();
        let mut removed = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            let is_kind = match set.keys.get(pubkey) {
                Some(entry) => matches!(entry.place, Place::Remote(_)) == is_remote,
                None => false,
            };
            if !is_kind {
                removed.push(None);
                continue;
            }
            removed.push(set.keys.get(pubkey).map(|entry| entry.place.clone()));
            set.keys.retain(|key, _| key != pubkey);
        }
        removed
    }

    /// Signs with the local keys, and gives the places of the jobs whose keys are remote.
    pub fn sign_local(&self, jobs: &[Job]) -> (Vec<(usize, Signature)>, Vec<Asked>) {
        let set = self.set.lock();
        let mut signed = Vec::with_capacity(jobs.len());
        let mut asked = Vec::new();
        let mut place: usize = 0;
        for job in jobs {
            let Some(entry) = set.keys.get(&job.pubkey) else {
                place = place.saturating_add(1);
                continue;
            };
            match &entry.place {
                Place::Local { secret, .. } => {
                    signed.push((place, secret.sign(&job.signing_root).to_bytes()));
                }
                Place::Remote(remote) => asked.push(Asked {
                    place,
                    remote: remote.clone(),
                    number: entry.number,
                }),
            }
            place = place.saturating_add(1);
        }
        (signed, asked)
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
            Ok(signature) => ready.signed.push((one.place, signature)),
            Err(reason) => ready.failed.push((one.place, reason)),
        }
    }

    /// Signs one job.
    pub fn sign(&self, chain: &Chain, job: &Job, end: u64) -> Result<Signature, String> {
        let mut found = Err("its key is missing".to_string());
        let jobs = [*job];
        let failed = sign_in_turns!(self, chain, &jobs, end, |mut signed: Vec<(
            usize,
            Signature
        )>| {
            if let Some((_, signature)) = signed.pop() {
                found = Ok(signature);
            }
        });
        for (_, reason) in failed {
            found = Err(reason);
        }
        found
    }

    /// Signs all jobs, and gives the signatures in their order. A key that is missing or that
    /// failed gives `None`.
    pub fn sign_all(&self, chain: &Chain, jobs: &[Job], end: u64) -> Vec<Option<Signature>> {
        let mut found = vec![None; jobs.len()];
        sign_in_turns!(self, chain, jobs, end, |signed: crate::keys::Turn| {
            for (place, signature) in signed {
                if let Some(slot) = found.get_mut(place) {
                    *slot = Some(signature);
                }
            }
        });
        found
    }
}

impl Set {
    fn add(&mut self, pubkey: Pubkey, place: Place) {
        let number = self.next;
        self.next = self.next.saturating_add(1);
        self.keys.insert(pubkey, Entry { place, number });
    }
}
