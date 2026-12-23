// Signing a message at a leaf.
//
// The digest of a message has to have digits that add up to 160, which one random number in
// about 75,000 gives. So the signer tries one number after another, from one that only it can
// know, and takes the first that works. That makes a signature the same each time, so signing
// a message at a leaf again gives nothing away. Each try is one Keccak permutation, of a block
// that is the same but for the random number, so the block is made once and only the number
// is put in for each try.

use crate::hash::{FRAME, chain, first_random, starts};
use crate::keys::Key;
use crate::verify::digits;
use crate::{CHAINS, HEIGHT, MESSAGE, NODE, Node, SIGNATURE};
use hashes::keccak::{padded, permute};

/// How many random numbers are tried at most. All of them failing is as likely as guessing a
/// key.
pub const TRIES: u64 = 1 << 32;

/// What the digits of a word's bytes add up to, two bits each.
fn digit_sum(word: u64) -> u32 {
    let pairs = (word & 0x3333_3333_3333_3333) + ((word >> 2) & 0x3333_3333_3333_3333);
    let bytes = (pairs & 0x0f0f_0f0f_0f0f_0f0f) + ((pairs >> 4) & 0x0f0f_0f0f_0f0f_0f0f);
    (bytes.wrapping_mul(0x0101_0101_0101_0101) >> 56) as u32
}

/// The random number of a try: the first one, a big-endian number, and the try's number
/// added, both of 160 bits.
fn random_at(first: &Node, tries: u64) -> Node {
    let mut high = [0; 4];
    high.copy_from_slice(&first[..4]);
    let mut low = [0; 16];
    low.copy_from_slice(&first[4..]);
    let (low, carry) = u128::from_be_bytes(low).overflowing_add(tries as u128);
    let high = u32::from_be_bytes(high).wrapping_add(carry as u32);
    let mut random = [0; NODE];
    random[..4].copy_from_slice(&high.to_be_bytes());
    random[4..].copy_from_slice(&low.to_be_bytes());
    random
}

/// The first 16 bytes of a random number, as the first two words of a Keccak state.
fn high_words(high: u128) -> (u64, u64) {
    let bytes = high.to_be_bytes();
    let mut first = [0; 8];
    first.copy_from_slice(&bytes[..8]);
    let mut second = [0; 8];
    second.copy_from_slice(&bytes[8..]);
    (u64::from_le_bytes(first), u64::from_le_bytes(second))
}

/// How many tries after `first` the first random number comes whose digest has digits that
/// add up to 160, at a leaf of a key. `None` if none of them does.
///
/// A try only changes the last four bytes of the number, which are the low half of the third
/// word of the state, but once, when they carry over into the others.
pub(crate) fn search(
    own: &Node,
    root: &Node,
    leaf: u32,
    message: &[u8; MESSAGE],
    first: &Node,
) -> Option<u64> {
    let mut block = [0; 4 * NODE + MESSAGE + 4];
    block[20..40].copy_from_slice(own);
    block[40..60].copy_from_slice(root);
    block[60..80].copy_from_slice(&FRAME);
    block[80..120].copy_from_slice(message);
    block[120..].copy_from_slice(&leaf.to_be_bytes());
    // The block with the random number zero, padded: it fills less than one.
    let empty = padded(&block, 1);
    let mut high = [0; 16];
    high.copy_from_slice(&first[..16]);
    let high = u128::from_be_bytes(high);
    let mut low = [0; 4];
    low.copy_from_slice(&first[16..]);
    let low = u32::from_be_bytes(low);
    let mut with_high = [empty, empty];
    let mut k = 0;
    while k < 2 {
        let (a, b) = high_words(high.wrapping_add(k as u128));
        with_high[k][0] ^= a;
        with_high[k][1] ^= b;
        k += 1;
    }
    let mut tries: u64 = 0;
    while tries < TRIES {
        let last = low.wrapping_add(tries as u32);
        let mut state = with_high[(last < low) as usize];
        state[2] ^= u32::from_le_bytes(last.to_be_bytes()) as u64;
        permute(&mut state);
        // The first 20 bytes of the digest.
        let sum = digit_sum(state[0])
            .wrapping_add(digit_sum(state[1]))
            .wrapping_add(digit_sum(state[2] & 0xffff_ffff));
        if sum == 160 {
            return Some(tries);
        }
        tries += 1;
    }
    None
}

impl Key {
    /// The signature of a message at a leaf. A leaf must never sign two messages: whoever
    /// sees both can sign others with it. Signing the same message again gives the same
    /// signature. `None` if the key has no such leaf.
    pub fn sign(&mut self, leaf: u32, message: &[u8; MESSAGE]) -> Option<Vec<u8>> {
        if leaf as u64 >= self.leaves() {
            return None;
        }
        let own = *self.own();
        let root = *self.root();
        let first = first_random(self.prf(), &own, leaf, message);
        let tries = search(&own, &root, leaf, message, &first)?;
        let random = random_at(&first, tries);
        let digits = digits(&own, &root, leaf, message, &random)?;
        let path = self.path(leaf)?;
        let starts = starts(&own, self.seed(), leaf);
        let mut signature = Vec::with_capacity(SIGNATURE);
        signature.extend_from_slice(&leaf.to_be_bytes());
        signature.extend_from_slice(&random);
        let mut i = 0;
        while i < CHAINS {
            let value = chain(&own, leaf, i as u32, 0, digits[i], starts[i]);
            signature.extend_from_slice(&value);
            i += 1;
        }
        let mut z = 0;
        while z < HEIGHT {
            signature.extend_from_slice(&path[z]);
            z += 1;
        }
        Some(signature)
    }
}
