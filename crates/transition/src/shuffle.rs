// The swap-or-not shuffle, which picks proposers and committees.

use crate::math::remainder;
use hashes::{Hasher, low_word, sha256, sha256_blocks};
use std::mem::take;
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

    /// The place that a round may swap with place `index`.
    fn flip(&self, pivot: u64, index: u64) -> u64 {
        // Both are less than the count, and that is much less than 2^63.
        let sum = pivot.wrapping_add(self.count).wrapping_sub(index);
        remainder(sum, self.count)
    }

    /// Where the element comes from that the shuffle puts in place `index`.
    pub fn at(&self, index: u64) -> u64 {
        let mut index = index;
        let mut round = 0usize;
        for pivot in &self.pivots {
            let flip = self.flip(*pivot, index);
            let position = index.max(flip);
            let source = round_hash(&self.seed, round, Some((position / 256) as u32));
            if bit_of(&source, position) {
                index = flip;
            }
            round = round.saturating_add(1);
        }
        index
    }

    /// The same as `at` for eight places in a row from `first` on, counted round the list. Their
    /// hashes are made side by side.
    pub fn eight_from(&self, first: u64) -> [u64; 8] {
        let mut indices = [0; 8];
        let mut place = first;
        for index in indices.iter_mut() {
            *index = remainder(place, self.count);
            place = place.wrapping_add(1);
        }
        let mut round = 0usize;
        for pivot in &self.pivots {
            let mut flips = [0; 8];
            let mut blocks = [self.round_block(round); 8];
            for ((index, flip), block) in indices.iter().zip(&mut flips).zip(&mut blocks) {
                *flip = self.flip(*pivot, *index);
                let bucket = ((*index).max(*flip) / 256) as u32;
                block[33..37].copy_from_slice(&bucket.to_le_bytes());
            }
            let sources = sha256_blocks(&blocks);
            for ((index, flip), source) in indices.iter_mut().zip(&flips).zip(&sources) {
                if bit_of(source, (*index).max(*flip)) {
                    *index = *flip;
                }
            }
            round = round.saturating_add(1);
        }
        indices
    }

    /// Shuffles a whole list of `count` elements, which is much faster than one
    /// element at a time.
    ///
    /// Each round swaps pairs. An element goes through the rounds in order to
    /// find where it comes from, so here they go backwards.
    pub fn apply(&self, items: &mut [u32]) {
        let count = items.len();
        let pivots = &self.pivots[..];
        let mut sources = Vec::new();
        let mut round = pivots.len();
        while round > 0 {
            round -= 1;
            self.round_hashes(round, count / 256 + 1, &mut sources);
            let middle = (pivots[round] as usize).saturating_add(1).min(count);
            let (first, second) = items.split_at_mut(middle);
            // Places that add up to the pivot.
            swap_pairs(first, &sources, middle);
            // Places that add up to the pivot and the count.
            swap_pairs(second, &sources, count);
        }
    }

    /// What is hashed for a round's bucket 0. The message of `round_hash` takes 37 bytes. With its
    /// padding it fills a block.
    fn round_block(&self, round: usize) -> [u8; 64] {
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&self.seed);
        block[32] = round as u8;
        block[37] = 0x80;
        block[56..].copy_from_slice(&(37u64 * 8).to_be_bytes());
        block
    }

    /// Puts the hashes of a round with each of the first buckets in a list, in order.
    /// They are hashed eight at a time, so there can be a few more.
    fn round_hashes(&self, round: usize, buckets: usize, hashes: &mut Vec<Root>) {
        hashes.clear();
        let mut blocks = [self.round_block(round); 8];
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
}

/// The eight bits of a round for the places from `first` on, a multiple of eight.
fn bits_at(sources: &[Root], first: usize) -> u8 {
    match sources.get(first / 256) {
        Some(source) => source[first % 256 / 8],
        // There is a hash for each place.
        None => 0,
    }
}

/// Goes from both ends of a part of the list to its middle, and swaps where the higher place's
/// bit says so. The part ends before the place `end`.
fn swap_pairs(items: &mut [u32], sources: &[Root], end: usize) {
    let (mut low, mut high) = items.split_at_mut(items.len() / 2);
    let mut end = end;
    // One pair at a time until the higher places are those of a whole byte.
    while end % 8 != 0
        && let Some((left, after)) = take(&mut low).split_first_mut()
        && let Some((right, before)) = take(&mut high).split_last_mut()
    {
        end = end.saturating_sub(1);
        swap_pair(left, right, bits_at(sources, end / 8 * 8) >> (end % 8));
        low = after;
        high = before;
    }
    while low.len() >= 8
        && let Some((left, after)) = take(&mut low).split_first_chunk_mut::<8>()
        && let Some((before, right)) = take(&mut high).split_last_chunk_mut::<8>()
    {
        end = end.saturating_sub(8);
        swap_eight(left, right, bits_at(sources, end));
        low = after;
        high = before;
    }
    while let Some((left, after)) = take(&mut low).split_first_mut()
        && let Some((right, before)) = take(&mut high).split_last_mut()
    {
        end = end.saturating_sub(1);
        swap_pair(left, right, bits_at(sources, end / 8 * 8) >> (end % 8));
        low = after;
        high = before;
    }
}

/// Swaps two elements if a number is odd. Half of all pairs are swapped, and nobody can guess
/// which, so a branch would cost more than doing it with arithmetic.
fn swap_pair(left: &mut u32, right: &mut u32, bits: u8) {
    let change = (*left ^ *right) & 0u32.wrapping_sub(bits as u32 & 1);
    *left ^= change;
    *right ^= change;
}

/// The same for eight pairs, the first on the left with the last on the right, whose bit is the
/// highest. The compiler makes a vector of them.
fn swap_eight(left: &mut [u32; 8], right: &mut [u32; 8], bits: u8) {
    let mut i = 0;
    while i < 8 {
        let is_swapped = (bits as u32) >> (7 - i as u32) & 1;
        let change = (left[i] ^ right[7 - i]) & 0u32.wrapping_sub(is_swapped);
        left[i] ^= change;
        right[7 - i] ^= change;
        i += 1;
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
