// Whether many points of the curve are all in G1, checked together.
//
// If all of the points are in G1, then so is any sum of them. The other way
// around, take a point that isn't in G1, and any sum of the others. The sum with
// the point and the sum without it differ by that point, so at most one of the
// two is in G1. A sum over a random half of the points is therefore outside G1
// at least half of the time, if any point is.
//
// So 128 such sums miss a point outside G1 less than once in 2^128 times. Which
// points are in which sum comes from a hash of all the points, so someone who
// chooses the points would need about 2^128 tries to find some that fit.
//
// Making the sums costs 16 additions for each point, where checking it alone
// costs over a hundred doublings. The points go into buckets by eight random
// bits at a time, and each bucket is added up once for eight of the sums. With
// few points, most of the work would be to add up the 256 buckets. Then they
// go into 16 buckets by four bits at a time, which costs 32 additions for each.

use crate::curve::Affine;
use crate::g1::G1Affine;
use crate::msm::add_up;
use hashes::{Hasher, sha256_blocks};

/// How many random bits one pass over many points uses. With few, it uses half of them.
const BITS: usize = 8;

/// How many passes there are over many points. Each uses its own byte of a point's random
/// bytes.
pub const PASSES: usize = 16;

/// How many there are over few points. Each uses half a byte.
pub const PASSES_OF_FEW: usize = PASSES * 2;

/// How many buckets a pass has.
const BUCKETS: usize = 1 << BITS;

/// From so many points on, eight bits at a time take fewer additions than four.
pub const MANY: usize = 1024;

/// With fewer points than this, checking them one by one is less work, since
/// the 128 sums have to be checked too.
pub const WORTH_TOGETHER: usize = 224;

/// A hash of all the points.
fn seed_of(points: &[G1Affine]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(b"G1 batch");
    hasher.update(&(points.len() as u64).to_be_bytes());
    for point in points {
        for limb in &point.x.0 {
            hasher.update(&limb.to_be_bytes());
        }
        for limb in &point.y.0 {
            hasher.update(&limb.to_be_bytes());
        }
    }
    hasher.finish()
}

/// A hash for every two of `count` points: 16 bytes for each point. They are
/// the hashes of the seed with a number.
fn random_bytes(seed: &[u8; 32], count: usize) -> Vec<[u8; 32]> {
    // The message takes 40 bytes. With its padding it fills a block.
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(seed);
    block[40] = 0x80;
    block[56..].copy_from_slice(&(40u64 * 8).to_be_bytes());
    let mut blocks = [block; 8];
    // Eight hashes at a time, which is enough for 16 points.
    let rounds = (count / 16).saturating_add(1);
    let mut hashes = Vec::with_capacity(rounds.saturating_mul(8));
    let mut round = 0usize;
    while round < rounds {
        let mut lane = 0;
        while lane < 8 {
            let number = (round as u64).wrapping_mul(8).wrapping_add(lane as u64);
            blocks[lane][32..40].copy_from_slice(&number.to_be_bytes());
            lane += 1;
        }
        hashes.extend_from_slice(&sha256_blocks(&blocks));
        round += 1;
    }
    hashes
}

/// The bucket of a point in a pass.
#[inline(always)]
pub fn bucket_of(random: &[[u8; 32]], point: usize, pass: usize, are_many: bool) -> usize {
    let place = if are_many { pass } else { pass / 2 };
    let byte = (point % 2).wrapping_mul(PASSES).wrapping_add(place);
    match random.get(point / 2) {
        Some(hash) => match hash.get(byte) {
            Some(byte) => {
                let byte = *byte as usize;
                if are_many {
                    byte
                } else if pass % 2 == 0 {
                    byte % 16
                } else {
                    byte / 16
                }
            }
            None => 0,
        },
        None => 0,
    }
}

/// Whether all sums of one pass are in G1. `sorted` is as long as `points`, and
/// only there to be written to.
fn pass_is_in_subgroup(
    points: &[G1Affine],
    sorted: &mut [G1Affine],
    random: &[[u8; 32]],
    pass: usize,
) -> bool {
    let are_many = points.len() >= MANY;
    let mut counts = [0usize; BUCKETS];
    let mut i = 0;
    while i < points.len() {
        if let Some(count) = counts.get_mut(bucket_of(random, i, pass, are_many)) {
            *count = count.saturating_add(1);
        }
        i += 1;
    }
    let mut starts = [0usize; BUCKETS];
    let mut start = 0usize;
    let mut bucket = 0;
    while bucket < BUCKETS {
        starts[bucket] = start;
        start = start.saturating_add(counts[bucket]);
        bucket += 1;
    }
    let mut next = starts;
    let mut j = 0;
    while j < points.len() {
        if let Some(place) = next.get_mut(bucket_of(random, j, pass, are_many)) {
            if let Some(slot) = sorted.get_mut(*place) {
                *slot = points[j];
            }
            *place = place.saturating_add(1);
        }
        j += 1;
    }
    add_up(sorted, &starts, &mut counts);
    // The sum of a bucket is now in its first place. For each bit, the sums of the
    // buckets with that bit make a group.
    let mut chosen = Vec::with_capacity(BITS * BUCKETS / 2);
    let mut group_starts = [0usize; BITS];
    let mut group_counts = [0usize; BITS];
    let mut bit = 0;
    while bit < BITS {
        let first = chosen.len();
        let mut b = 0;
        while b < BUCKETS {
            if b.wrapping_shr(bit as u32) & 1 == 1 && counts[b] > 0 {
                if let Some(sum) = sorted.get(starts[b]) {
                    chosen.push(*sum);
                }
            }
            b += 1;
        }
        if let Some(start) = group_starts.get_mut(bit) {
            *start = first;
        }
        if let Some(count) = group_counts.get_mut(bit) {
            *count = chosen.len().saturating_sub(first);
        }
        bit += 1;
    }
    add_up(&mut chosen, &group_starts, &mut group_counts);
    let mut group = 0;
    while group < BITS {
        if group_counts[group] > 0 {
            if let Some(sum) = chosen.get(group_starts[group]) {
                if !sum.is_in_subgroup() {
                    return false;
                }
            }
        }
        group += 1;
    }
    true
}

/// Whether all of these points of the curve are in G1. It says yes for points
/// that aren't less than once in 2^128 times.
pub fn are_in_subgroup(points: &[G1Affine]) -> bool {
    let random = random_bytes(&seed_of(points), points.len());
    if random.len().saturating_mul(2) < points.len() {
        // A point without random bytes would be in none of the sums.
        return false;
    }
    let mut sorted = vec![Affine::infinity(); points.len()];
    let passes = if points.len() >= MANY {
        PASSES
    } else {
        PASSES_OF_FEW
    };
    let mut pass = 0;
    while pass < passes {
        if !pass_is_in_subgroup(points, &mut sorted, &random, pass) {
            return false;
        }
        pass += 1;
    }
    true
}
