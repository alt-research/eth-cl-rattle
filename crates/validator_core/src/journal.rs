// The file with all that was signed, which is on the disk before a signature leaves.
//
// It begins with everything up to when it was made, and then comes a frame for each time that
// something was signed. A frame can hold many messages, so that all votes of a slot need one
// sync. This makes the bytes and reads them; `bin/validator` writes them.
//
// A crash can only hurt the last frame, since each one is on the disk before the next is
// written. Its signatures never left then, so it doesn't count. A frame that is broken with
// another after it means that the disk lost something, and then nothing may be signed.

use crate::signing::{Promise, Saying};
use hashes::Hasher;
use slashing_protection::{Danger, Protection, Pubkey, Root};

const MAGIC: &[u8] = b"validator journal 1\n";
/// Before each frame: its mark, and then how long its content is.
const MARK: usize = 8;
const HEAD: usize = MARK + 4;
/// After each frame.
const CHECK: usize = 8;

const BLOCK: u8 = 1;
const VOTE: u8 = 2;

/// Why a journal can't be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Broken {
    /// It isn't a journal, or its beginning is lost.
    Start,
    /// This frame can't be read, although others come after it.
    Frame(u64),
    /// It has a message that slashing protection would never have let through.
    Contradiction,
}

/// What a journal says.
pub struct Recovered {
    pub protection: Protection,
    /// Whether there was something after the last frame that counts.
    pub was_cut: bool,
}

/// What each frame starts with. It says which one it is, and no two journals share it.
fn mark(network: &Root, number: u64) -> [u8; MARK] {
    let mut hasher = Hasher::new();
    hasher.update(b"mark");
    hasher.update(network);
    hasher.update(&number.to_le_bytes());
    beginning(&hasher.finish())
}

fn check(mark: &[u8; MARK], content: &[u8]) -> [u8; CHECK] {
    let mut hasher = Hasher::new();
    hasher.update(mark);
    hasher.update(&(content.len() as u64).to_le_bytes());
    hasher.update(content);
    beginning(&hasher.finish())
}

fn beginning(hash: &[u8; 32]) -> [u8; 8] {
    let mut out = [0; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

fn frame(network: &Root, number: u64, content: &[u8]) -> Vec<u8> {
    let mark = mark(network, number);
    let mut out = Vec::with_capacity(content.len().saturating_add(HEAD + CHECK));
    out.extend_from_slice(&mark);
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
    out.extend_from_slice(&check(&mark, content));
    out
}

/// A new journal, which starts with all that is known.
pub fn start(network: &Root, protection: &Protection) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(network);
    out.extend_from_slice(&frame(network, 0, protection.export().as_bytes()));
    out
}

/// The frame for some messages. The first one after the start has the number 1.
pub fn next(network: &Root, number: u64, promises: &[Promise]) -> Vec<u8> {
    let mut content = Vec::new();
    for promise in promises {
        match promise.saying {
            Saying::Block { slot } => {
                content.push(BLOCK);
                content.extend_from_slice(&promise.pubkey);
                content.extend_from_slice(&slot.to_le_bytes());
            }
            Saying::Vote { source, target } => {
                content.push(VOTE);
                content.extend_from_slice(&promise.pubkey);
                content.extend_from_slice(&source.to_le_bytes());
                content.extend_from_slice(&target.to_le_bytes());
            }
        }
        content.extend_from_slice(&promise.signing_root);
    }
    frame(network, number, &content)
}

/// Notes a message, if slashing protection lets it through.
pub fn note(protection: &mut Protection, promise: &Promise) -> Result<(), Danger> {
    let root = &promise.signing_root;
    match promise.saying {
        Saying::Block { slot } => protection.sign_block(&promise.pubkey, slot, root),
        Saying::Vote { source, target } => {
            protection.sign_attestation(&promise.pubkey, source, target, root)
        }
    }
}

/// Takes bytes from the front.
struct Bytes<'a> {
    rest: &'a [u8],
}

impl<'a> Bytes<'a> {
    fn slice(&mut self, count: usize) -> Option<&'a [u8]> {
        let (first, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(first)
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        <[u8; N]>::try_from(self.slice(N)?).ok()
    }

    fn number(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take()?))
    }

    /// The content of the frame with this number, if it is there and whole.
    fn frame(&mut self, network: &Root, number: u64) -> Option<&'a [u8]> {
        let found: [u8; MARK] = self.take()?;
        if found != mark(network, number) {
            return None;
        }
        let length = u32::from_le_bytes(self.take()?) as usize;
        let content = self.slice(length)?;
        let sum: [u8; CHECK] = self.take()?;
        if sum != check(&found, content) {
            return None;
        }
        Some(content)
    }

    fn promise(&mut self) -> Option<Promise> {
        let [kind] = self.take::<1>()?;
        let pubkey: Pubkey = self.take()?;
        let first = self.number()?;
        let saying = match kind {
            BLOCK => Saying::Block { slot: first },
            VOTE => Saying::Vote {
                source: first,
                target: self.number()?,
            },
            _ => return None,
        };
        Some(Promise {
            pubkey,
            saying,
            signing_root: self.take()?,
        })
    }
}

/// Whether some bytes hold a mark.
fn has_mark(bytes: &[u8], mark: &[u8; MARK]) -> bool {
    for i in 0..bytes.len() {
        if let Some(rest) = bytes.get(i..)
            && rest.starts_with(mark)
        {
            return true;
        }
    }
    false
}

/// Reads a journal, whose network is in it.
pub fn read(bytes: &[u8]) -> Result<(Root, Recovered), Broken> {
    let rest = bytes.strip_prefix(MAGIC).ok_or(Broken::Start)?;
    let mut left = Bytes { rest };
    let network: Root = left.take().ok_or(Broken::Start)?;
    let text = left.frame(&network, 0).ok_or(Broken::Start)?;
    let mut protection = Protection::new(network);
    protection.import(text).map_err(|_| Broken::Start)?;
    let mut was_cut = false;
    // Each turn reads at least one byte.
    for i in 0..bytes.len() {
        if left.rest.is_empty() {
            break;
        }
        let number = (i as u64).saturating_add(1);
        let before = left.rest;
        let Some(content) = left.frame(&network, number) else {
            if has_mark(before, &mark(&network, number.saturating_add(1))) {
                return Err(Broken::Frame(number));
            }
            was_cut = true;
            break;
        };
        let mut messages = Bytes { rest: content };
        for _ in 0..content.len() {
            if messages.rest.is_empty() {
                break;
            }
            let promise = messages.promise().ok_or(Broken::Contradiction)?;
            note(&mut protection, &promise).map_err(|_| Broken::Contradiction)?;
        }
    }
    let recovered = Recovered {
        protection,
        was_cut,
    };
    Ok((network, recovered))
}
