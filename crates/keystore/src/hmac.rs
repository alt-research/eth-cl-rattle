// HMAC-SHA256 (RFC 2104), and the two functions that stretch keys with it: PBKDF2
// (RFC 8018) and HKDF (RFC 5869).

use hashes::Hasher;

/// The length of a block of SHA-256, and of its hash.
const BLOCK: usize = 64;
const HASH: usize = 32;

/// A key, with the first block of both hashes already taken in. Copies of it
/// make many codes with one key fast.
#[derive(Clone)]
pub struct Hmac {
    inner: Hasher,
    outer: Hasher,
}

impl Hmac {
    pub fn new(key: &[u8]) -> Hmac {
        let digest = hashes::sha256(key);
        let short = if key.len() > BLOCK { &digest[..] } else { key };
        let mut inner_pad = [0x36u8; BLOCK];
        let mut outer_pad = [0x5cu8; BLOCK];
        for i in 0..BLOCK {
            if let Some(byte) = short.get(i) {
                inner_pad[i] ^= *byte;
                outer_pad[i] ^= *byte;
            }
        }
        let mut inner = Hasher::new();
        inner.update(&inner_pad);
        let mut outer = Hasher::new();
        outer.update(&outer_pad);
        Hmac { inner, outer }
    }

    /// Takes in more of the message.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finish(self) -> [u8; HASH] {
        let mut outer = self.outer;
        outer.update(&self.inner.finish());
        outer.finish()
    }

    /// The code of a message, without changing this.
    pub fn code(&self, message: &[u8]) -> [u8; HASH] {
        let mut hmac = self.clone();
        hmac.update(message);
        hmac.finish()
    }
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; HASH] {
    Hmac::new(key).code(message)
}

/// PBKDF2 with HMAC-SHA256: `length` bytes from a password, where each 32 of
/// them take `rounds` steps. No rounds count as one.
pub fn pbkdf2(password: &[u8], salt: &[u8], rounds: u32, length: usize) -> Vec<u8> {
    let key = Hmac::new(password);
    let mut salted = key.clone();
    salted.update(salt);
    let mut out = Vec::new();
    let mut block: u32 = 0;
    while block < u32::MAX && out.len() < length {
        block += 1;
        out.extend_from_slice(&pbkdf2_block(&key, &salted, block, rounds));
    }
    out.truncate(length);
    out
}

/// 32 of the bytes. `salted` is `key` with the salt taken in.
fn pbkdf2_block(key: &Hmac, salted: &Hmac, block: u32, rounds: u32) -> [u8; HASH] {
    let mut last = salted.code(&block.to_be_bytes());
    let mut sum = last;
    for _ in 1..rounds {
        last = key.code(&last);
        xor(&mut sum, &last);
    }
    sum
}

/// Adds `other` to `sum`, bit by bit without carries.
fn xor(sum: &mut [u8; HASH], other: &[u8; HASH]) {
    for i in 0..HASH {
        sum[i] ^= other[i];
    }
}

/// HKDF's first step: a key from any secret.
pub fn hkdf_extract(salt: &[u8], secret: &[u8]) -> [u8; HASH] {
    hmac_sha256(salt, secret)
}

/// HKDF's second step: `length` bytes from a key, which are at most 255 hashes.
pub fn hkdf_expand(key: &[u8; HASH], info: &[u8], length: usize) -> Vec<u8> {
    let hmac = Hmac::new(key);
    let mut out = Vec::new();
    let mut last = Vec::new();
    let mut i: u8 = 0;
    while i < 255 && out.len() < length {
        i += 1;
        let mut next = hmac.clone();
        next.update(&last);
        next.update(info);
        next.update(&[i]);
        last = next.finish().to_vec();
        out.extend_from_slice(&last);
    }
    out.truncate(length);
    out
}
