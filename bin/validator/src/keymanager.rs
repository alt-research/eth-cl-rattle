// The key manager API: lists, adds and removes keys while the program runs, with what they
// have signed, and sets the fee recipient, the gas limit and the graffiti of single keys.
//
// It is off unless asked for, listens on 127.0.0.1 unless told otherwise, and wants the token
// of a file with each request. Requests are handled one after the other, on a thread of their
// own, so an import that takes seconds holds up no duty.
//
// A key that is deleted signs nothing from the moment that `Keys::remove` returns. Only then is
// what it has signed read from the journal, and only after its files are gone does the answer
// go out. So a signature that it made before is in that answer, and after a crash the key
// either is still here, or the answer can be had again: what a key has signed stays in the
// journal.
//
// An import writes what the keys have signed to the journal first, then each password, then
// each keystore under its own name, and only then are the keys used. A crash in between
// leaves a key unused, and the import can be sent again.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::files::{folder_of, make_folder, random, remove, save};
use crate::keys::{FILE, Place, Remote, Sealed, Unsealed, unseal_all};
use crate::secure::{Files, Stream};
use beacon_api::{Parsed, parse_request, refuses};
use bls::PublicKey;
use http::Address;
use json::to_hex;
use keystore::Keystore;
use std::fs;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;
use types::{Pubkey, key_in};
use validator_core::keymanager::{
    Asked, Import, Refusal, Setting, Status, Value, check_token, deleted, error, keystores,
    read_remote_file, read_request, remote_file, remote_keys_list, setting, statuses,
};
use validator_core::per_key::Choices;

/// Where remote keys that the key manager added are kept, in the data folder.
pub const REMOTE_KEYS: &str = "remote-keys.json";
/// Where the choices for single keys are kept.
pub const PER_KEY: &str = "per-key.json";

/// How long to wait before looking for a client again.
const LOOK_MS: u64 = 50;
/// How long a client has for its request, and to take the answer.
const CLIENT_MS: u64 = 10_000;
/// The longest request: keystores and what they signed, for thousands of keys.
const MOST_REQUEST: usize = 16 << 20;
/// The port of the signer if its address has none.
const SIGNER_PORT: u16 = 9000;

pub struct Manager<'a> {
    pub board: &'a Board,
    pub listener: TcpListener,
    pub token: String,
    /// If not every name of this machine will do, those that do besides its own.
    pub hosts: Option<Vec<String>>,
    /// The data folder.
    pub folder: String,
    /// The signer of remote keys that are added without one.
    pub signer: Option<String>,
    /// The files of TLS for signers
    pub signer_tls: Files,
    pub threads: usize,
    /// For TLS
    pub tls: Option<tls::ServerConfig>,
}

/// Opens the socket.
pub fn listen(address: &str, port: u16) -> Result<TcpListener, String> {
    let at = format!("{address}:{port}");
    let listener = TcpListener::bind(at.as_str()).map_err(|error| format!("{at}: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("{at}: {error}"))?;
    Ok(listener)
}

/// Reads the token from its file, or makes one there if there is none. It is 32 random bytes in
/// hexadecimal.
pub fn token(path: &str) -> Result<String, String> {
    if let Ok(found) = fs::metadata(path)
        && found.mode() & 0o007 != 0
    {
        return Err(format!(
            "{path} is open to all users of this machine: give it the rights 0600, or 0640"
        ));
    }
    match fs::read(path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) if !text.trim().is_empty() => return Ok(text.trim().to_string()),
            _ => return Err(format!("{path} has no token")),
        },
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{path}: {error}")),
    }
    let token = json::to_hex(&random::<32>()?);
    let name = path.rsplit('/').next().unwrap_or(path);
    save(folder_of(path), name, token.as_bytes())?;
    Ok(token)
}

/// The value of a field in the head of a request.
fn field(head: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    for line in text.split("\r\n") {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(name)
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

/// The whole answer, with its head.
fn answer(status: u16, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let mut out = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    if status != 204 {
        out.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if status != 204 {
        bytes.extend_from_slice(body);
    }
    bytes
}

fn refused(refusal: &Refusal) -> (u16, Vec<u8>) {
    (refusal.0, error(&refusal.1))
}

/// The time until a moment, or none if it is over.
fn until(end: u64) -> Option<Duration> {
    match end.checked_sub(now()) {
        Some(left) if left > 0 => Some(Duration::from_millis(left)),
        _ => None,
    }
}

/// Reads a whole request, or gives the answer to a bad one.
fn receive(stream: &mut Stream, end: u64) -> Result<(Vec<u8>, beacon_api::Request), Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        match parse_request(&bytes) {
            Parsed::Done { request, .. } => return Ok((bytes, request)),
            Parsed::Bad(status, reason) => return Err(answer(status, &error(reason))),
            Parsed::More => {}
        }
        if bytes.len() > MOST_REQUEST {
            return Err(answer(413, &error("the request is too long")));
        }
        let Some(left) = until(end) else {
            return Err(Vec::new());
        };
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut buffer) {
            Ok(0) => return Err(Vec::new()),
            Ok(count) => bytes.extend_from_slice(buffer.get(..count).unwrap_or(&[])),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(Vec::new()),
        }
    }
}

/// The address of a signer, as it is written.
pub fn signer_address(url: &str, tls: &Files) -> Result<Address, String> {
    Address::parse(url.trim(), SIGNER_PORT)
        .map(|address| tls.apply(address))
        .ok_or_else(|| format!("{url} isn't an address like http://HOST:PORT or https://HOST"))
}

/// A remote key, if its signer's address and the key itself can be read.
pub fn remote(pubkey: &Pubkey, url: &str, is_fixed: bool, tls: &Files) -> Result<Remote, String> {
    let Some(key) = PublicKey::from_bytes(pubkey) else {
        return Err(format!("{} isn't a public key", to_hex(pubkey)));
    };
    Ok(Remote {
        signer: signer_address(url, tls)?,
        url: url.trim().to_string(),
        key,
        is_fixed,
    })
}

/// Reads the remote keys that the key manager added before.
pub fn read_remote_keys(folder: &str, tls: &Files) -> Result<Vec<(Pubkey, Remote)>, String> {
    let path = format!("{folder}/{REMOTE_KEYS}");
    let text = match fs::read(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{path}: {error}")),
    };
    let Some(keys) = read_remote_file(&text) else {
        return Err(format!("{path} can't be read"));
    };
    let mut found = Vec::with_capacity(keys.len());
    for (pubkey, url) in keys {
        found.push((
            pubkey,
            remote(&pubkey, &url, false, tls).map_err(|e| format!("{path}: {e}"))?,
        ));
    }
    Ok(found)
}

impl Manager<'_> {
    pub fn run(&self) {
        while !self.board.is_over() {
            match self.listener.accept() {
                Ok((stream, _)) => self.serve(stream),
                Err(_) => pause(LOOK_MS),
            }
        }
    }

    fn serve(&self, tcp: TcpStream) {
        let end = now().saturating_add(CLIENT_MS);
        let _ = tcp.set_nonblocking(false);
        let mut stream = match &self.tls {
            None => Stream::Plain(tcp),
            Some(config) => match Stream::accept(tcp, config, end) {
                Ok(stream) => stream,
                Err(_) => return,
            },
        };
        let out = match receive(&mut stream, end) {
            Ok((bytes, request)) => {
                let (status, body) = self.handle(&bytes, &request);
                answer(status, &body)
            }
            Err(out) => out,
        };
        if let Some(left) = until(end) {
            let _ = stream.set_write_timeout(Some(left));
            let _ = stream.write_all(&out);
            stream.finish();
        }
    }

    fn handle(&self, bytes: &[u8], request: &beacon_api::Request) -> (u16, Vec<u8>) {
        if let Some(names) = &self.hosts
            && let Some(reason) = refuses(bytes, names)
        {
            return (403, error(reason));
        }
        let head_end = bytes.len().saturating_sub(request.body.len());
        let head = bytes.get(..head_end).unwrap_or(&[]);
        if let Err(refusal) = check_token(field(head, "authorization").as_deref(), &self.token) {
            return refused(&refusal);
        }
        let asked = match read_request(&request.method, &request.target, &request.body) {
            Ok(asked) => asked,
            Err(refusal) => return refused(&refusal),
        };
        match asked {
            Asked::Keystores => (200, self.list()),
            Asked::ImportKeystores(import) => match self.import(&import) {
                Ok(done) => (200, statuses(&done)),
                Err(refusal) => refused(&refusal),
            },
            Asked::DeleteKeystores(pubkeys) => self.delete(&pubkeys),
            Asked::RemoteKeys => (200, self.list_remote()),
            Asked::ImportRemoteKeys(keys) => (200, statuses(&self.import_remote(&keys))),
            Asked::DeleteRemoteKeys(pubkeys) => (200, statuses(&self.delete_remote(&pubkeys))),
            Asked::Get(which, pubkey) => self.get(which, &pubkey),
            Asked::Set(pubkey, value) => self.set(&pubkey, Some(value), None),
            Asked::Forget(which, pubkey) => self.set(&pubkey, None, Some(which)),
            Asked::Exit(pubkey, epoch) => self.sign_exit(&pubkey, epoch),
        }
    }

    fn list(&self) -> Vec<u8> {
        let mut found = Vec::new();
        for (pubkey, path) in self.board.keys.locals() {
            found.push((pubkey, path, false));
        }
        keystores(&found)
    }

    /// Imports keystores, and what their keys have signed before.
    fn import(&self, import: &Import) -> Result<Vec<Status>, Refusal> {
        let board = self.board;
        let keys = &board.keys;
        // Nothing is written before all can be read.
        let mut sealed = Vec::with_capacity(import.keystores.len());
        let mut done = Vec::with_capacity(import.keystores.len());
        for (text, password) in import.keystores.iter().zip(&import.passwords) {
            match Keystore::from_json(text.as_bytes()) {
                Ok(keystore) => {
                    sealed.push(Sealed {
                        path: String::new(),
                        keystore,
                        password: password.clone(),
                        password_path: String::new(),
                    });
                    done.push(None);
                }
                Err(error) => done.push(Some(Status::Error(format!("{error:?}")))),
            }
        }
        let opened = unseal_all(&sealed, self.threads);
        if let Some(text) = &import.slashing_protection {
            board
                .keeper
                .lock()
                .import(text.as_bytes())
                .map_err(|reason| (400, format!("slashing_protection: {reason}")))?;
        }
        let mut opened = sealed.iter().zip(opened);
        let mut was_added = false;
        for (status, text) in done.iter_mut().zip(&import.keystores) {
            if status.is_some() {
                continue;
            }
            let Some((one, result)) = opened.next() else {
                continue;
            };
            *status = Some(match result {
                Err(reason) => Status::Error(reason),
                Ok((pubkey, _)) if keys.has(&pubkey) => Status::Duplicate,
                Ok((_, Unsealed::PostQuantum(_))) => Status::Error(
                    "a post-quantum key comes only when the program starts".to_string(),
                ),
                Ok((pubkey, Unsealed::Bls(secret))) => {
                    match self.store(&pubkey, text, &one.password) {
                        Err(reason) => Status::Error(reason),
                        Ok((keystore, password)) => {
                            let place = Place::Local {
                                secret,
                                keystore: Some(keystore),
                                password: Some(password),
                                derivation_path: one.keystore.path.clone(),
                            };
                            // It may have signed elsewhere since it was last here.
                            board.facts.lock().lookout.forget(&pubkey);
                            if keys.add(pubkey, place) {
                                was_added = true;
                                log(&format!("the key manager added {}", to_hex(&pubkey)));
                                Status::Imported
                            } else {
                                Status::Duplicate
                            }
                        }
                    }
                }
            });
        }
        if was_added {
            board.keys_have_changed();
        }
        let mut out = Vec::with_capacity(done.len());
        for status in done {
            out.push(status.unwrap_or(Status::Error("it wasn't read".to_string())));
        }
        Ok(out)
    }

    /// Writes the password of a key, and then its keystore. Gives where they are.
    fn store(
        &self,
        pubkey: &Pubkey,
        keystore: &str,
        password: &str,
    ) -> Result<(String, String), String> {
        let keys = &self.board.keys;
        let name = to_hex(pubkey);
        save(&keys.passwords, &name, password.as_bytes())?;
        let folder = format!("{}/{name}", keys.folder);
        make_folder(&folder, &keys.folder)?;
        save(&folder, FILE, keystore.as_bytes())?;
        Ok((
            format!("{folder}/{FILE}"),
            format!("{}/{name}", keys.passwords),
        ))
    }

    /// Deletes keys, and gives what they have signed.
    fn delete(&self, pubkeys: &[Pubkey]) -> (u16, Vec<u8>) {
        let board = self.board;
        // From here on, they sign nothing.
        let removed = board.keys.remove(pubkeys, false);
        let (_, known) = match board.keeper.lock().export_of(pubkeys) {
            Ok(found) => found,
            Err(reason) => return (500, error(&reason)),
        };
        let mut done = Vec::with_capacity(pubkeys.len());
        let mut handed = Vec::new();
        for ((pubkey, place), is_known) in pubkeys.iter().zip(removed).zip(known) {
            let status = match place {
                Some(Place::Local {
                    keystore, password, ..
                }) => match forget_files(keystore.as_deref(), password.as_deref()) {
                    Ok(()) => {
                        log(&format!("the key manager deleted {}", to_hex(pubkey)));
                        Status::Deleted
                    }
                    Err(reason) => Status::Error(format!("its keystore is still there: {reason}")),
                },
                Some(_) => Status::Error("it isn't a local key".to_string()),
                None if board.keys.has(pubkey) && key_in(pubkey).is_some() => Status::Error(
                    "it is a post-quantum key, which signs on until the program ends".to_string(),
                ),
                None if board.keys.has(pubkey) => {
                    Status::Error("it is a remote key, which signs on".to_string())
                }
                None if is_known => Status::NotActive,
                None => Status::NotFound,
            };
            if matches!(status, Status::Deleted | Status::NotActive) {
                handed.push(*pubkey);
            }
            done.push(status);
        }
        let mut per_key = board.per_key.lock();
        for pubkey in &handed {
            per_key.set(pubkey, Choices::default());
        }
        let _ = save(&self.folder, PER_KEY, per_key.to_json().as_bytes());
        drop(per_key);
        board.keys_have_changed();
        match board.keeper.lock().export_of(&handed) {
            Ok((text, _)) => (200, deleted(&done, &text)),
            Err(reason) => (500, error(&reason)),
        }
    }

    fn list_remote(&self) -> Vec<u8> {
        let mut found = Vec::new();
        for (pubkey, remote) in self.board.keys.remotes() {
            found.push((pubkey, remote.url, remote.is_fixed));
        }
        remote_keys_list(&found)
    }

    /// Writes the remote keys that the key manager has added.
    fn save_remote(&self) -> Result<(), String> {
        let mut kept = Vec::new();
        for (pubkey, remote) in self.board.keys.remotes() {
            if !remote.is_fixed {
                kept.push((pubkey, remote.url));
            }
        }
        save(&self.folder, REMOTE_KEYS, remote_file(&kept).as_bytes())
    }

    fn import_remote(&self, asked: &[(Pubkey, Option<String>)]) -> Vec<Status> {
        let keys = &self.board.keys;
        let mut done = Vec::with_capacity(asked.len());
        let mut added = Vec::new();
        for (pubkey, url) in asked {
            let url = match (url, &self.signer) {
                (Some(url), _) | (None, Some(url)) => url,
                (None, None) => {
                    done.push(Status::Error("there is no signer for it".to_string()));
                    continue;
                }
            };
            done.push(match remote(pubkey, url, false, &self.signer_tls) {
                Err(reason) => Status::Error(reason),
                Ok(_) if keys.has(pubkey) => Status::Duplicate,
                Ok(remote) => {
                    self.board.facts.lock().lookout.forget(pubkey);
                    if keys.add(*pubkey, Place::Remote(remote)) {
                        added.push(*pubkey);
                        Status::Imported
                    } else {
                        Status::Duplicate
                    }
                }
            });
        }
        if added.is_empty() {
            return done;
        }
        if let Err(reason) = self.save_remote() {
            // They would be gone after a restart, so they aren't used.
            keys.remove(&added, true);
            for status in done.iter_mut() {
                if *status == Status::Imported {
                    *status = Status::Error(reason.clone());
                }
            }
            return done;
        }
        for pubkey in &added {
            log(&format!(
                "the key manager added the remote key {}",
                to_hex(pubkey)
            ));
        }
        self.board.keys_have_changed();
        done
    }

    fn delete_remote(&self, pubkeys: &[Pubkey]) -> Vec<Status> {
        let keys = &self.board.keys;
        let mut asked = Vec::with_capacity(pubkeys.len());
        let mut done = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            let is_fixed = keys
                .remotes()
                .iter()
                .any(|(key, remote)| key == pubkey && remote.is_fixed);
            if is_fixed {
                done.push(Some(Status::Error(
                    "it was given when the program started".to_string(),
                )));
            } else {
                asked.push(*pubkey);
                done.push(None);
            }
        }
        let removed = keys.remove(&asked, true);
        let mut gone = Vec::new();
        for (pubkey, place) in asked.iter().zip(&removed) {
            if let Some(place) = place {
                gone.push((*pubkey, place.clone()));
            }
        }
        let mut removed = removed.into_iter();
        let mut out = Vec::with_capacity(done.len());
        for status in done {
            out.push(match status {
                Some(status) => status,
                None => match removed.next() {
                    Some(Some(_)) => Status::Deleted,
                    _ => Status::NotFound,
                },
            });
        }
        if gone.is_empty() {
            return out;
        }
        if let Err(reason) = self.save_remote() {
            // After a restart they would sign again from the old list, so they aren't deleted:
            // they come back, and their owner hears that they weren't.
            log(&format!("the remote keys can't be written: {reason}"));
            for (pubkey, place) in gone {
                keys.add(pubkey, place);
            }
            for status in out.iter_mut() {
                if *status == Status::Deleted {
                    *status = Status::Error(format!(
                        "the list of remote keys can't be written: {reason}"
                    ));
                }
            }
            return out;
        }
        self.board.keys_have_changed();
        out
    }

    fn get(&self, which: Setting, pubkey: &Pubkey) -> (u16, Vec<u8>) {
        if !self.board.keys.has(pubkey) {
            return (404, error("there is no such key"));
        }
        let per_key = self.board.per_key.lock();
        let value = match which {
            Setting::FeeRecipient => Value::FeeRecipient(per_key.fee_recipient(pubkey)),
            Setting::GasLimit => Value::GasLimit(per_key.gas_limit(pubkey)),
            Setting::Graffiti => Value::Graffiti(per_key.graffiti(pubkey)),
        };
        (200, setting(pubkey, &value))
    }

    /// Sets a value, or forgets a setting.
    fn set(
        &self,
        pubkey: &Pubkey,
        value: Option<Value>,
        forget: Option<Setting>,
    ) -> (u16, Vec<u8>) {
        if !self.board.keys.has(pubkey) {
            return (404, error("there is no such key"));
        }
        let mut per_key = self.board.per_key.lock();
        let mut choices = per_key.get(pubkey);
        match value {
            Some(Value::FeeRecipient(address)) => choices.fee_recipient = Some(address),
            Some(Value::GasLimit(limit)) => choices.gas_limit = Some(limit),
            Some(Value::Graffiti(graffiti)) => choices.graffiti = Some(graffiti),
            None => {}
        }
        match forget {
            Some(Setting::FeeRecipient) => choices.fee_recipient = None,
            Some(Setting::GasLimit) => choices.gas_limit = None,
            Some(Setting::Graffiti) => choices.graffiti = None,
            None => {}
        }
        let before = per_key.get(pubkey);
        per_key.set(pubkey, choices);
        if let Err(reason) = save(&self.folder, PER_KEY, per_key.to_json().as_bytes()) {
            per_key.set(pubkey, before);
            return (500, error(&reason));
        }
        drop(per_key);
        self.board.keys_have_changed();
        if value.is_some() {
            (202, Vec::new())
        } else {
            (204, Vec::new())
        }
    }
}

/// Removes the keystore of a key first, and then its password, so that a crash never leaves a
/// keystore without one. The folder of the keystore goes too, if it is the key's own.
fn forget_files(keystore: Option<&str>, password: Option<&str>) -> Result<(), String> {
    if let Some(path) = keystore {
        let folder = folder_of(path);
        remove(folder, path)?;
        if path.ends_with(&format!("/{FILE}")) && fs::remove_dir(folder).is_ok() {
            let _ = crate::files::sync_folder(folder_of(folder));
        }
    }
    if let Some(path) = password {
        remove(folder_of(path), path)?;
    }
    Ok(())
}
