// The frames of the files that have to be on the disk before a signature leaves: the
// journal of what was signed, and the leaves that post-quantum keys have used.
//
// A frame starts with a mark, which says which file and which frame it is, then how long
// its content is, and ends with a check of both. A crash can only cut the last frame, since
// each one is on the disk before the next is written.

use hashes::Hasher;
use slashing_protection::Root;

/// Before each frame: its mark, and then how long its content is.
pub(crate) const MARK: usize = 8;
const HEAD: usize = MARK + 4;
/// After each frame.
const CHECK: usize = 8;

/// What each frame starts with. It says which one it is, and no two files share it.
pub(crate) fn mark(tag: &[u8], network: &Root, number: u64) -> [u8; MARK] {
    let mut hasher = Hasher::new();
    hasher.update(tag);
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

pub(crate) fn frame(tag: &[u8], network: &Root, number: u64, content: &[u8]) -> Vec<u8> {
    let mark = mark(tag, network, number);
    let mut out = Vec::with_capacity(content.len().saturating_add(HEAD + CHECK));
    out.extend_from_slice(&mark);
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
    out.extend_from_slice(&check(&mark, content));
    out
}

/// Takes bytes from the front.
pub(crate) struct Bytes<'a> {
    pub(crate) rest: &'a [u8],
}

impl<'a> Bytes<'a> {
    pub(crate) fn slice(&mut self, count: usize) -> Option<&'a [u8]> {
        let (first, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(first)
    }

    pub(crate) fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        <[u8; N]>::try_from(self.slice(N)?).ok()
    }

    pub(crate) fn number(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take()?))
    }

    /// The content of the frame with this number, if it is there and whole.
    pub(crate) fn frame(&mut self, tag: &[u8], network: &Root, number: u64) -> Option<&'a [u8]> {
        let found: [u8; MARK] = self.take()?;
        if found != mark(tag, network, number) {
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
}

/// Whether some bytes hold a mark.
pub(crate) fn has_mark(bytes: &[u8], mark: &[u8; MARK]) -> bool {
    for i in 0..bytes.len() {
        if let Some(rest) = bytes.get(i..)
            && rest.starts_with(mark)
        {
            return true;
        }
    }
    false
}
