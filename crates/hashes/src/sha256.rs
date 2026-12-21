// SHA-256 (FIPS 180-4), with a short cut for the 64-byte inputs that Merkle
// trees are made of.

pub(crate) const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub(crate) const START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Extends sixteen words to the schedule of all 64 rounds, with the round
/// constants added.
pub(crate) fn schedule(words: &[u32; 16]) -> [u32; 64] {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        w[i] = words[i];
        i += 1;
    }
    while i < 64 {
        let a = w[i - 15];
        let b = w[i - 2];
        let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
        let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    i = 0;
    while i < 64 {
        w[i] = w[i].wrapping_add(K[i]);
        i += 1;
    }
    w
}

/// The schedule of the second block of every 64-byte message, which holds a one
/// bit, zeros and the length.
pub(crate) const PADDING: [u32; 64] = [
    0xc28a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf374,
    0x649b69c1, 0xf0fe4786, 0x0fe1edc6, 0x240cf254, 0x4fe9346f, 0x6cc984be, 0x61b9411e, 0x16f988fa,
    0xf2c65152, 0xa88e5a6d, 0xb019fc65, 0xb9d99ec7, 0x9a1231c3, 0xe70eeaa0, 0xfdb1232b, 0xc7353eb0,
    0x3069bad5, 0xcb976d5f, 0x5a0f118f, 0xdc1eeefd, 0x0a35b689, 0xde0b7a04, 0x58f4ca9d, 0xe15d5b16,
    0x007f3e86, 0x37088980, 0xa507ea32, 0x6fab9537, 0x17406110, 0x0d8cd6f1, 0xcdaa3b6d, 0xc0bbbe37,
    0x83613bda, 0xdb48a363, 0x0b02e931, 0x6fd15ca7, 0x521afaca, 0x31338431, 0x6ed41a95, 0x6d437890,
    0xc39c91f2, 0x9eccabbd, 0xb5c9a0e6, 0x532fb63c, 0xd2c741c6, 0x07237ea3, 0xa4954b68, 0x4c191d76,
];

/// Runs the 64 rounds. Each pass of the loop does eight, after which the
/// eight variables are back in their places, so nothing has to be moved.
fn rounds(state: &mut [u32; 8], w: &[u32; 64]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $i:expr) => {
            let t = $h
                .wrapping_add($e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25))
                .wrapping_add($g ^ ($e & ($f ^ $g)))
                .wrapping_add(w[$i]);
            $d = $d.wrapping_add(t);
            $h = t
                .wrapping_add($a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22))
                .wrapping_add(($a & $b) | ($c & ($a | $b)));
        };
    }
    let mut i = 0;
    while i < 64 {
        round!(a, b, c, d, e, f, g, h, i);
        round!(h, a, b, c, d, e, f, g, i + 1);
        round!(g, h, a, b, c, d, e, f, i + 2);
        round!(f, g, h, a, b, c, d, e, i + 3);
        round!(e, f, g, h, a, b, c, d, i + 4);
        round!(d, e, f, g, h, a, b, c, i + 5);
        round!(c, d, e, f, g, h, a, b, i + 6);
        round!(b, c, d, e, f, g, h, a, i + 7);
        i += 8;
    }
    let v = [a, b, c, d, e, f, g, h];
    i = 0;
    while i < 8 {
        state[i] = state[i].wrapping_add(v[i]);
        i += 1;
    }
}

/// Joins four bytes to a big-endian word.
fn word(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) << 24 | (b as u32) << 16 | (c as u32) << 8 | d as u32
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut words = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let at = 4 * i;
        words[i] = word(block[at], block[at + 1], block[at + 2], block[at + 3]);
        i += 1;
    }
    rounds(state, &schedule(&words));
}

fn digest(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let bytes = state[i].to_be_bytes();
        out[4 * i] = bytes[0];
        out[4 * i + 1] = bytes[1];
        out[4 * i + 2] = bytes[2];
        out[4 * i + 3] = bytes[3];
        i += 1;
    }
    out
}

/// The hash of two nodes of a Merkle tree, one after the other.
pub fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut words = [0u32; 16];
    let mut i = 0;
    while i < 8 {
        let at = 4 * i;
        words[i] = word(left[at], left[at + 1], left[at + 2], left[at + 3]);
        words[8 + i] = word(right[at], right[at + 1], right[at + 2], right[at + 3]);
        i += 1;
    }
    let mut state = START;
    rounds(&mut state, &schedule(&words));
    rounds(&mut state, &PADDING);
    digest(&state)
}

/// Hashes a message that comes in pieces.
#[derive(Clone)]
pub struct Hasher {
    state: [u32; 8],
    /// What doesn't fill a block yet.
    waiting: Vec<u8>,
    total: u64,
}

impl Hasher {
    pub fn new() -> Hasher {
        Hasher {
            state: START,
            waiting: Vec::new(),
            total: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.waiting.is_empty() {
            let rest = compress_all(&mut self.state, data);
            self.waiting.extend_from_slice(rest);
            return;
        }
        self.waiting.extend_from_slice(data);
        if self.waiting.len() >= 64 {
            let rest = compress_all(&mut self.state, &self.waiting).to_vec();
            self.waiting = rest;
        }
    }

    pub fn finish(mut self) -> [u8; 32] {
        // A one bit, zeros, and the length in bits.
        let mut tail = self.waiting;
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(&self.total.wrapping_mul(8).to_be_bytes());
        compress_all(&mut self.state, &tail);
        digest(&self.state)
    }
}

/// Takes in all whole blocks, and gives the rest.
fn compress_all<'a>(state: &mut [u32; 8], data: &'a [u8]) -> &'a [u8] {
    let mut rest = data;
    while let Some((block, after)) = rest.split_first_chunk::<64>() {
        compress(state, block);
        rest = after;
    }
    rest
}

impl Default for Hasher {
    fn default() -> Hasher {
        Hasher::new()
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finish()
}

/// The MAC of a message with HMAC-SHA256 (RFC 2104), as the Engine API's
/// tokens use it.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let hashed;
    let key = if key.len() > 64 {
        hashed = sha256(key);
        &hashed[..]
    } else {
        key
    };
    let mut inner_pad = [0x36; 64];
    let mut outer_pad = [0x5c; 64];
    let mut i = 0;
    for byte in key {
        if let (Some(inner), Some(outer)) = (inner_pad.get_mut(i), outer_pad.get_mut(i)) {
            *inner ^= *byte;
            *outer ^= *byte;
        }
        i = i.saturating_add(1);
    }
    let mut inner = Hasher::new();
    inner.update(&inner_pad);
    inner.update(message);
    let mut outer = Hasher::new();
    outer.update(&outer_pad);
    outer.update(&inner.finish());
    outer.finish()
}

/// The first eight bytes of a hash as a number.
pub fn low_word(hash: &[u8; 32]) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(bytes)
}
