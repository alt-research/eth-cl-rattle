// SHA-256 of eight pairs of tree nodes at once, each in its own lane of a vector.
// Hashing a state is mostly this.

#[cfg(not(feature = "simd"))]
use crate::lanes::Lanes;
use crate::sha256::{K, PADDING, START, sha256_pair};
#[cfg(feature = "simd")]
use std::simd::u32x8 as Lanes;

/// Turns each lane right by some bits, fewer than 32.
fn rotate(x: Lanes, by: u32) -> Lanes {
    x >> by | x << 32u32.wrapping_sub(by)
}

/// As `schedule` for one hash.
fn schedule(words: &[Lanes; 16]) -> [Lanes; 64] {
    let mut w = [Lanes::splat(0); 64];
    let mut i = 0;
    while i < 16 {
        w[i] = words[i];
        i += 1;
    }
    while i < 64 {
        let a = w[i - 15];
        let b = w[i - 2];
        let s0 = rotate(a, 7) ^ rotate(a, 18) ^ (a >> 3);
        let s1 = rotate(b, 17) ^ rotate(b, 19) ^ (b >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        i += 1;
    }
    i = 0;
    while i < 64 {
        w[i] = w[i] + Lanes::splat(K[i]);
        i += 1;
    }
    w
}

/// As `rounds` for one hash.
fn rounds(state: &mut [Lanes; 8], w: &[Lanes; 64]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $i:expr) => {
            let t = $h
                + (rotate($e, 6) ^ rotate($e, 11) ^ rotate($e, 25))
                + ($g ^ ($e & ($f ^ $g)))
                + w[$i];
            $d = $d + t;
            $h = t
                + (rotate($a, 2) ^ rotate($a, 13) ^ rotate($a, 22))
                + (($a & $b) | ($c & ($a | $b)));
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
        state[i] = state[i] + v[i];
        i += 1;
    }
}

/// The state that every hash starts from.
fn start() -> [Lanes; 8] {
    let mut state = [Lanes::splat(0); 8];
    let mut i = 0;
    while i < 8 {
        state[i] = Lanes::splat(START[i]);
        i += 1;
    }
    state
}

/// The hashes that the lanes of a state hold.
fn digests(state: &[Lanes; 8]) -> [[u8; 32]; 8] {
    let mut out = [[0u8; 32]; 8];
    let mut i = 0;
    while i < 8 {
        let lanes = state[i].to_array();
        let mut lane = 0;
        while lane < 8 {
            let bytes = lanes[lane].to_be_bytes();
            out[lane][4 * i] = bytes[0];
            out[lane][4 * i + 1] = bytes[1];
            out[lane][4 * i + 2] = bytes[2];
            out[lane][4 * i + 3] = bytes[3];
            lane += 1;
        }
        i += 1;
    }
    out
}

/// The hashes of eight pairs: of the first two nodes, the next two, and so on.
pub fn sha256_pairs(nodes: &[[u8; 32]; 16]) -> [[u8; 32]; 8] {
    let mut words = [Lanes::splat(0); 16];
    let mut i = 0;
    while i < 16 {
        // A pair's word `i` is in its left node, or in its right one from 8 on.
        let side = i / 8;
        let at = 4 * (i % 8);
        let mut lanes = [0u32; 8];
        let mut pair = 0;
        while pair < 8 {
            let node = &nodes[2 * pair + side];
            lanes[pair] = u32::from_be_bytes([node[at], node[at + 1], node[at + 2], node[at + 3]]);
            pair += 1;
        }
        words[i] = Lanes::from_array(lanes);
        i += 1;
    }
    let mut state = start();
    rounds(&mut state, &schedule(&words));
    let mut padding = [Lanes::splat(0); 64];
    i = 0;
    while i < 64 {
        padding[i] = Lanes::splat(PADDING[i]);
        i += 1;
    }
    rounds(&mut state, &padding);
    digests(&state)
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
    let mut state = start();
    rounds(&mut state, &schedule(&words));
    digests(&state)
}

/// Adds the parents of a tree's level to `above`. If the level has an odd number of
/// nodes, `spare` is the last one's sibling.
pub fn sha256_level(below: &[[u8; 32]], spare: &[u8; 32], above: &mut Vec<[u8; 32]>) {
    let mut rest = below;
    while let Some((nodes, after)) = rest.split_first_chunk::<16>() {
        above.extend_from_slice(&sha256_pairs(nodes));
        rest = after;
    }
    while let Some((nodes, after)) = rest.split_first_chunk::<2>() {
        above.push(sha256_pair(&nodes[0], &nodes[1]));
        rest = after;
    }
    if let Some(last) = rest.first() {
        above.push(sha256_pair(last, spare));
    }
}
