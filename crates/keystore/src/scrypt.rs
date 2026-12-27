// scrypt (RFC 7914), which needs much memory on purpose, so that guessing
// passwords is expensive.

use crate::hmac::pbkdf2;

/// 64 bytes, as little-endian words.
type Block = [u32; 16];

/// How much memory it may take, which is `128 * n * r` bytes. Keystores have
/// 256 MiB, and the largest example of the RFC 1 GiB.
const MOST_MEMORY: u64 = 1 << 30;
/// The same for all of its `p` parts together, one after the other.
const MOST_WORK: u64 = 1 << 32;
/// How many bytes the `p` parts may have together, `128 * r * p`. They are held twice, before
/// and after they are mixed, beside the memory. Keystores have 1 KiB, and the examples of
/// the RFC 16 KiB at most.
const MOST_PARTS: u64 = 1 << 24;

/// The cost of a guess.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cost {
    /// How many blocks of memory it takes, a power of two.
    pub n: u32,
    /// The size of those, in 128 bytes.
    pub r: u32,
    /// How often all of it is done.
    pub p: u32,
}

impl Cost {
    /// Whether the numbers have a meaning, and are small enough to try.
    pub fn is_fine(&self) -> bool {
        if self.n < 2 || !self.n.is_power_of_two() || self.r == 0 || self.p == 0 {
            return false;
        }
        // The RFC also wants `n < 2^(16 r)`.
        if self.r == 1 && self.n >= 1 << 16 {
            return false;
        }
        let memory = (self.n as u64)
            .saturating_mul(self.r as u64)
            .saturating_mul(128);
        let parts = (self.r as u64)
            .saturating_mul(128)
            .saturating_mul(self.p as u64);
        memory <= MOST_MEMORY
            && memory.saturating_mul(self.p as u64) <= MOST_WORK
            && parts <= MOST_PARTS
    }
}

/// `length` bytes from a password, or `None` if the cost isn't fine.
pub fn scrypt(password: &[u8], salt: &[u8], cost: &Cost, length: usize) -> Option<Vec<u8>> {
    if !cost.is_fine() {
        return None;
    }
    let part = (cost.r as usize).saturating_mul(128);
    let whole = part.saturating_mul(cost.p as usize);
    let start = pbkdf2(password, salt, 1, whole);
    let mut mixed = Vec::with_capacity(whole);
    for bytes in start.chunks(part.max(1)) {
        let mut blocks = read_blocks(bytes);
        mix_with_memory(&mut blocks, cost.n as usize);
        write_blocks(&blocks, &mut mixed);
    }
    Some(pbkdf2(password, &mixed, 1, length))
}

/// scryptROMix: fills the memory with `n` steps of `mix`, and then goes on
/// with what it finds at places that depend on each step before.
fn mix_with_memory(x: &mut Vec<Block>, n: usize) {
    let width = x.len();
    let mut memory: Vec<Block> = Vec::with_capacity(n.saturating_mul(width));
    let mut spare = x.clone();
    for _ in 0..n {
        memory.extend_from_slice(x);
        mix(x, &mut spare);
        std::mem::swap(x, &mut spare);
    }
    for _ in 0..n {
        let last = match x.last() {
            Some(last) => last[0] as usize,
            None => 0,
        };
        // `n` is a power of two of at most 32 bits, so the lowest word says it all.
        let place = (last & n.saturating_sub(1)).saturating_mul(width);
        if let Some(kept) = memory.get(place..place.saturating_add(width)) {
            for (block, other) in x.iter_mut().zip(kept) {
                xor(block, other);
            }
        }
        mix(x, &mut spare);
        std::mem::swap(x, &mut spare);
    }
}

/// scryptBlockMix: mixes each block into the next. Those at even places come
/// first in `out`, which is as long as `blocks`.
fn mix(blocks: &[Block], out: &mut [Block]) {
    let mut x = match blocks.last() {
        Some(last) => *last,
        None => return,
    };
    let half = blocks.len() / 2;
    for i in 0..blocks.len() {
        if let Some(block) = blocks.get(i) {
            xor(&mut x, block);
        }
        salsa(&mut x);
        let place = if i % 2 == 0 {
            i / 2
        } else {
            half.saturating_add(i / 2)
        };
        if let Some(slot) = out.get_mut(place) {
            *slot = x;
        }
    }
}

fn xor(x: &mut Block, other: &Block) {
    for i in 0..16 {
        x[i] ^= other[i];
    }
}

/// Salsa20/8: eight rounds, in turn over columns and over rows.
pub(crate) fn salsa(x: &mut Block) {
    let [
        mut x0,
        mut x1,
        mut x2,
        mut x3,
        mut x4,
        mut x5,
        mut x6,
        mut x7,
        ..,
    ] = *x;
    let [
        ..,
        mut x8,
        mut x9,
        mut x10,
        mut x11,
        mut x12,
        mut x13,
        mut x14,
        mut x15,
    ] = *x;
    macro_rules! quarter {
        ($a:ident, $b:ident, $c:ident, $d:ident) => {
            $b ^= $a.wrapping_add($d).rotate_left(7);
            $c ^= $b.wrapping_add($a).rotate_left(9);
            $d ^= $c.wrapping_add($b).rotate_left(13);
            $a ^= $d.wrapping_add($c).rotate_left(18);
        };
    }
    for _ in 0..4 {
        quarter!(x0, x4, x8, x12);
        quarter!(x5, x9, x13, x1);
        quarter!(x10, x14, x2, x6);
        quarter!(x15, x3, x7, x11);
        quarter!(x0, x1, x2, x3);
        quarter!(x5, x6, x7, x4);
        quarter!(x10, x11, x8, x9);
        quarter!(x15, x12, x13, x14);
    }
    let y = [
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
    ];
    for i in 0..16 {
        x[i] = x[i].wrapping_add(y[i]);
    }
}

fn read_blocks(bytes: &[u8]) -> Vec<Block> {
    let mut blocks = Vec::with_capacity(bytes.len() / 64);
    let mut rest = bytes;
    while let Some((chunk, after)) = rest.split_first_chunk::<64>() {
        blocks.push(read_block(chunk));
        rest = after;
    }
    blocks
}

fn read_block(bytes: &[u8; 64]) -> Block {
    let mut block = [0u32; 16];
    for i in 0..16 {
        let at = 4 * i;
        block[i] = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    }
    block
}

fn write_blocks(blocks: &[Block], out: &mut Vec<u8>) {
    for block in blocks {
        for word in block {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
}
