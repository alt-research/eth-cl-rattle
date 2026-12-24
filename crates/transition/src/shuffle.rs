// The swap-or-not shuffle, which picks proposers and committees.

use crate::math::remainder;
use hashes::{Hasher, low_word, sha256, sha256_blocks};
use types::Root;

/// The order that a seed gives to some number of things.
pub struct Shuffle {
    seed: Root,
    count: u64,
    pivots: Vec<u64>,
}

/// The hash of a seed, the number of a round, and perhaps more.
fn round_hash(seed: &Root, round: usize, bucket: Option<u32>) -> Root {
    let mut message = [0; 37];
    message[..32].copy_from_slice(seed);
    message[32] = round as u8;
    match bucket {
        Some(bucket) => {
            message[33..].copy_from_slice(&bucket.to_le_bytes());
            sha256(&message)
        }
        None => sha256(&message[..33]),
    }
}

fn bit_of(hash: &Root, position: u64) -> bool {
    hash[(position % 256 / 8) as usize] >> (position % 8) & 1 == 1
}

impl Shuffle {
    /// `rounds` is at most 256.
    pub fn new(seed: Root, count: u64, rounds: u64) -> Shuffle {
        let mut pivots = Vec::new();
        let mut round = 0;
        while round < rounds as usize {
            let word = low_word(&round_hash(&seed, round, None));
            pivots.push(remainder(word, count));
            round += 1;
        }
        Shuffle {
            seed,
            count,
            pivots,
        }
    }

    /// Where the element comes from that the shuffle puts in place `index`.
    pub fn at(&self, index: u64) -> u64 {
        let mut index = index;
        let mut round = 0usize;
        for pivot in &self.pivots {
            // Both are less than the count, and that is much less than 2^63.
            let sum = pivot.wrapping_add(self.count).wrapping_sub(index);
            let flip = remainder(sum, self.count);
            let position = index.max(flip);
            let source = round_hash(&self.seed, round, Some((position / 256) as u32));
            if bit_of(&source, position) {
                index = flip;
            }
            round = round.saturating_add(1);
        }
        index
    }

    /// Shuffles a whole list of `count` elements, which is much faster than one
    /// element at a time.
    ///
    /// Each round swaps pairs. An element goes through the rounds in order to
    /// find where it comes from, so here they go backwards.
    pub fn apply(&self, items: &mut [u64]) {
        let pivots = &self.pivots[..];
        let last = (self.count as usize).saturating_sub(1);
        let mut sources = Vec::new();
        let mut round = pivots.len();
        while round > 0 {
            round -= 1;
            self.round_hashes(round, last / 256 + 1, &mut sources);
            let pivot = pivots[round] as usize;
            // Places that add up to the pivot.
            self.swap_pairs(items, &sources, round, 0, pivot);
            // Places that add up to the pivot and the count.
            self.swap_pairs(items, &sources, round, pivot.saturating_add(1), last);
        }
    }

    /// Puts the hashes of a round with each of the first buckets in a list, in order.
    /// They are hashed eight at a time, so there can be a few more.
    fn round_hashes(&self, round: usize, buckets: usize, hashes: &mut Vec<Root>) {
        hashes.clear();
        // The message of `round_hash` takes 37 bytes. With its padding it fills a block.
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&self.seed);
        block[32] = round as u8;
        block[37] = 0x80;
        block[56..].copy_from_slice(&(37u64 * 8).to_be_bytes());
        let mut blocks = [block; 8];
        let mut bucket = 0usize;
        while bucket < buckets {
            let mut lane = 0;
            while lane < 8 {
                let number = bucket.wrapping_add(lane) as u32;
                blocks[lane][33..37].copy_from_slice(&number.to_le_bytes());
                lane += 1;
            }
            hashes.extend_from_slice(&sha256_blocks(&blocks));
            bucket = bucket.saturating_add(8);
        }
    }

    /// Goes from both ends to the middle, and swaps where the higher place's
    /// bit says so.
    fn swap_pairs(
        &self,
        items: &mut [u64],
        sources: &[Root],
        round: usize,
        first: usize,
        last: usize,
    ) {
        if last >= items.len() {
            return;
        }
        let mut low = first;
        let mut high = last;
        let mut bucket = usize::MAX;
        let mut source = [0; 32];
        while low < high {
            if high / 256 != bucket {
                bucket = high / 256;
                source = match sources.get(bucket) {
                    Some(source) => *source,
                    None => round_hash(&self.seed, round, Some(bucket as u32)),
                };
            }
            // Half of all pairs are swapped, and nobody can guess which, so a branch would cost
            // more than doing it with arithmetic.
            let byte = source[high % 256 / 8] as u64;
            let mask = 0u64.wrapping_sub(byte >> (high % 8) & 1);
            let change = (items[low] ^ items[high]) & mask;
            items[low] ^= change;
            items[high] ^= change;
            low += 1;
            high -= 1;
        }
    }
}

/// Random numbers that a seed gives, 32 bytes at a time.
pub struct Randomness {
    seed: Root,
    block: u64,
    bytes: Root,
}

impl Randomness {
    pub fn new(seed: Root) -> Randomness {
        Randomness {
            seed,
            block: u64::MAX,
            bytes: [0; 32],
        }
    }

    fn load(&mut self, block: u64) {
        if self.block != block {
            let mut hasher = Hasher::new();
            hasher.update(&self.seed);
            hasher.update(&block.to_le_bytes());
            self.bytes = hasher.finish();
            self.block = block;
        }
    }

    pub fn byte(&mut self, i: u64) -> u64 {
        self.load(i / 32);
        self.bytes[(i % 32) as usize] as u64
    }

    /// 16 bits.
    pub fn pair(&mut self, i: u64) -> u64 {
        self.load(i / 16);
        let at = (i % 16 * 2) as usize;
        self.bytes[at] as u64 | (self.bytes[at + 1] as u64) << 8
    }
}
