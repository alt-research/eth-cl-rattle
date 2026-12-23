// The file with all that was signed, which is on the disk before a signature leaves.
//
// It begins with everything up to when it was made, and then comes a frame for each time that
// something was signed. A frame can hold many messages, so that all votes of a slot need one
// sync. This makes the bytes and reads them; `bin/validator` writes them.
//
// A crash can only hurt the last frame, since each one is on the disk before the next is
// written. Its signatures never left then, so it doesn't count. A frame that is broken with
// another after it means that the disk lost something, and then nothing may be signed.

use crate::frames::{self, Bytes, has_mark, mark};
use crate::signing::{Promise, Saying};
use slashing_protection::{Danger, Protection, Pubkey, Root};

const MAGIC: &[u8] = b"validator journal 1\n";
/// What the marks of its frames are made from.
const TAG: &[u8] = b"mark";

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

fn frame(network: &Root, number: u64, content: &[u8]) -> Vec<u8> {
    frames::frame(TAG, network, number, content)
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

fn promise(bytes: &mut Bytes) -> Option<Promise> {
    let [kind] = bytes.take::<1>()?;
    let pubkey: Pubkey = bytes.take()?;
    let first = bytes.number()?;
    let saying = match kind {
        BLOCK => Saying::Block { slot: first },
        VOTE => Saying::Vote {
            source: first,
            target: bytes.number()?,
        },
        _ => return None,
    };
    Some(Promise {
        pubkey,
        saying,
        signing_root: bytes.take()?,
    })
}

/// Reads a journal, whose network is in it.
pub fn read(bytes: &[u8]) -> Result<(Root, Recovered), Broken> {
    let rest = bytes.strip_prefix(MAGIC).ok_or(Broken::Start)?;
    let mut left = Bytes { rest };
    let network: Root = left.take().ok_or(Broken::Start)?;
    let text = left.frame(TAG, &network, 0).ok_or(Broken::Start)?;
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
        let Some(content) = left.frame(TAG, &network, number) else {
            if has_mark(before, &mark(TAG, &network, number.saturating_add(1))) {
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
            let promise = promise(&mut messages).ok_or(Broken::Contradiction)?;
            note(&mut protection, &promise).map_err(|_| Broken::Contradiction)?;
        }
    }
    let recovered = Recovered {
        protection,
        was_cut,
    };
    Ok((network, recovered))
}
