// SHA-256 of eight pairs of tree nodes at once, each in its own lane of a vector.
// Hashing a state is mostly this.

#[cfg(not(feature = "simd"))]
use crate::lanes::{Lanes, load, store};
use crate::sha256::{K, PADDING, START, sha256_pair};
#[cfg(feature = "simd")]
use crate::vectors::{Lanes, load, store};

/// Turns each lane right by some bits, fewer than 32.
fn rotate(x: Lanes, by: u32) -> Lanes {
    x >> by | x << 32u32.wrapping_sub(by)
}

/// Sixteen rounds of eight hashes. The eight variables are back in their places after
/// eight of them, so nothing has to be moved. `$word` is a macro that gives a round's word
/// with its constant.
macro_rules! sixteen_rounds {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $word:ident) => {
        round!($a, $b, $c, $d, $e, $f, $g, $h, $word!(0));
        round!($h, $a, $b, $c, $d, $e, $f, $g, $word!(1));
        round!($g, $h, $a, $b, $c, $d, $e, $f, $word!(2));
        round!($f, $g, $h, $a, $b, $c, $d, $e, $word!(3));
        round!($e, $f, $g, $h, $a, $b, $c, $d, $word!(4));
        round!($d, $e, $f, $g, $h, $a, $b, $c, $word!(5));
        round!($c, $d, $e, $f, $g, $h, $a, $b, $word!(6));
        round!($b, $c, $d, $e, $f, $g, $h, $a, $word!(7));
        round!($a, $b, $c, $d, $e, $f, $g, $h, $word!(8));
        round!($h, $a, $b, $c, $d, $e, $f, $g, $word!(9));
        round!($g, $h, $a, $b, $c, $d, $e, $f, $word!(10));
        round!($f, $g, $h, $a, $b, $c, $d, $e, $word!(11));
        round!($e, $f, $g, $h, $a, $b, $c, $d, $word!(12));
        round!($d, $e, $f, $g, $h, $a, $b, $c, $word!(13));
        round!($c, $d, $e, $f, $g, $h, $a, $b, $word!(14));
        round!($b, $c, $d, $e, $f, $g, $h, $a, $word!(15));
    };
}

macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $word:expr) => {
        let t = $h
            + (rotate($e, 6) ^ rotate($e, 11) ^ rotate($e, 25))
            + ($g ^ ($e & ($f ^ $g)))
            + $word;
        $d = $d + t;
        $h = t + (rotate($a, 2) ^ rotate($a, 13) ^ rotate($a, 22)) + (($a & $b) | ($c & ($a | $b)));
    };
}

/// The hashes' next state after one block each. Only sixteen of the 64 words are there at a
/// time: the next sixteen take their places.
fn compress(state: &[Lanes; 8], words: &[Lanes; 16]) -> [Lanes; 8] {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut w = *words;
    let mut i = 0;
    macro_rules! word {
        ($k:expr) => {
            w[$k] + Lanes::splat(K[i + $k])
        };
    }
    macro_rules! renew {
        ($($k:literal: $second:literal $tenth:literal $last:literal;)*) => {$(
            let (x, y) = (w[$second], w[$last]);
            w[$k] = w[$k]
                + (rotate(x, 7) ^ rotate(x, 18) ^ (x >> 3))
                + w[$tenth]
                + (rotate(y, 17) ^ rotate(y, 19) ^ (y >> 10));
        )*};
    }
    while i < 64 {
        sixteen_rounds!(a, b, c, d, e, f, g, h, word);
        i += 16;
        if i < 64 {
            renew! {
                0: 1 9 14; 1: 2 10 15; 2: 3 11 0; 3: 4 12 1;
                4: 5 13 2; 5: 6 14 3; 6: 7 15 4; 7: 8 0 5;
                8: 9 1 6; 9: 10 2 7; 10: 11 3 8; 11: 12 4 9;
                12: 13 5 10; 13: 14 6 11; 14: 15 7 12; 15: 0 8 13;
            }
        }
    }
    plus(state, &[a, b, c, d, e, f, g, h])
}

/// The hashes' last state: a pair fills one block, and the padding has one of its own, which is
/// always the same.
fn pad(state: &[Lanes; 8]) -> [Lanes; 8] {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut i = 0;
    macro_rules! word {
        ($k:expr) => {
            Lanes::splat(PADDING[i + $k])
        };
    }
    while i < 64 {
        sixteen_rounds!(a, b, c, d, e, f, g, h, word);
        i += 16;
    }
    plus(state, &[a, b, c, d, e, f, g, h])
}

/// The sums of two states.
fn plus(x: &[Lanes; 8], y: &[Lanes; 8]) -> [Lanes; 8] {
    [
        x[0] + y[0],
        x[1] + y[1],
        x[2] + y[2],
        x[3] + y[3],
        x[4] + y[4],
        x[5] + y[5],
        x[6] + y[6],
        x[7] + y[7],
    ]
}

/// The state that every hash starts from.
fn start() -> [Lanes; 8] {
    [
        Lanes::splat(START[0]),
        Lanes::splat(START[1]),
        Lanes::splat(START[2]),
        Lanes::splat(START[3]),
        Lanes::splat(START[4]),
        Lanes::splat(START[5]),
        Lanes::splat(START[6]),
        Lanes::splat(START[7]),
    ]
}

/// Makes rows of columns: lane `i` of row `k` becomes lane `k` of row `i`. Each step shuffles
/// all 64 lanes like cards, and three times that is a turn.
fn turn(rows: &[Lanes; 8]) -> [Lanes; 8] {
    shuffle(&shuffle(&shuffle(rows)))
}

fn shuffle(rows: &[Lanes; 8]) -> [Lanes; 8] {
    let (a, b) = rows[0].interleave(rows[4]);
    let (c, d) = rows[1].interleave(rows[5]);
    let (e, f) = rows[2].interleave(rows[6]);
    let (g, h) = rows[3].interleave(rows[7]);
    [a, b, c, d, e, f, g, h]
}

/// The hashes that the lanes of a state hold.
fn digests(state: &[Lanes; 8]) -> [[u8; 32]; 8] {
    let rows = turn(state);
    [
        store(rows[0]),
        store(rows[1]),
        store(rows[2]),
        store(rows[3]),
        store(rows[4]),
        store(rows[5]),
        store(rows[6]),
        store(rows[7]),
    ]
}

/// The state after a block of each hash. Its first half is one node, and its second half
/// another.
fn first_block(left: &[Lanes; 8], right: &[Lanes; 8]) -> [Lanes; 8] {
    let [a, b, c, d, e, f, g, h] = turn(left);
    let [i, j, k, l, m, n, o, p] = turn(right);
    compress(&start(), &[a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p])
}

/// The hashes of eight pairs: of the first two nodes, the next two, and so on.
pub fn sha256_pairs(nodes: &[[u8; 32]; 16]) -> [[u8; 32]; 8] {
    let left = [
        load(&nodes[0]),
        load(&nodes[2]),
        load(&nodes[4]),
        load(&nodes[6]),
        load(&nodes[8]),
        load(&nodes[10]),
        load(&nodes[12]),
        load(&nodes[14]),
    ];
    let right = [
        load(&nodes[1]),
        load(&nodes[3]),
        load(&nodes[5]),
        load(&nodes[7]),
        load(&nodes[9]),
        load(&nodes[11]),
        load(&nodes[13]),
        load(&nodes[15]),
    ];
    digests(&pad(&first_block(&left, &right)))
}

/// The hashes of eight messages that each fill one block, with their padding.
pub fn sha256_blocks(blocks: &[[u8; 64]; 8]) -> [[u8; 32]; 8] {
    let mut words = [Lanes::splat(0); 16];
    let mut i = 0;
    while i < 16 {
        let mut lanes = [0u32; 8];
        let mut lane = 0;
        while lane < 8 {
            let block = &blocks[lane];
            lanes[lane] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
            lane += 1;
        }
        words[i] = Lanes::from_array(lanes);
        i += 1;
    }
    digests(&compress(&start(), &words))
}

/// From so many pairs on, eight lanes take less time than one pair after another, also if some
/// of the lanes have nothing to do.
const FEWEST_PAIRS: usize = 3;

/// Adds the parents of a tree's level to `above`. If the level has an odd number of
/// nodes, `spare` is the last one's sibling.
pub fn sha256_level(below: &[[u8; 32]], spare: &[u8; 32], above: &mut Vec<[u8; 32]>) {
    let mut rest = below;
    while let Some((nodes, after)) = rest.split_first_chunk::<16>() {
        above.extend_from_slice(&sha256_pairs(nodes));
        rest = after;
    }
    let pairs = rest.len().div_ceil(2);
    if pairs >= FEWEST_PAIRS {
        let mut nodes = [*spare; 16];
        nodes[..rest.len()].copy_from_slice(rest);
        above.extend_from_slice(&sha256_pairs(&nodes)[..pairs]);
        return;
    }
    while let Some((nodes, after)) = rest.split_first_chunk::<2>() {
        above.push(sha256_pair(&nodes[0], &nodes[1]));
        rest = after;
    }
    if let Some(last) = rest.first() {
        above.push(sha256_pair(last, spare));
    }
}
