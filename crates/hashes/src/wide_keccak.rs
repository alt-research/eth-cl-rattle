// Keccak-256 of four messages at once, each in its own lane of a vector. Checking the
// signatures from Izar on is mostly this.

use crate::keccak::{RATE, ROUND_CONSTANTS, keccak256};
#[cfg(not(feature = "simd"))]
use crate::lanes::{FOUR_ARE_FASTER, LongLanes};
#[cfg(feature = "simd")]
use crate::vectors::{FOUR_ARE_FASTER, LongLanes};

/// The words of a block.
const WORDS: usize = RATE / 8;

/// Turns each lane left by 1 to 63 bits.
fn turn(x: LongLanes, by: u64) -> LongLanes {
    x << by | x >> 64u64.wrapping_sub(by)
}

/// The rounds of `keccak::permute` for four states. A processor has only sixteen registers for
/// vectors, so each round reads one state and writes another, row by row. The columns' sums
/// for the next round are taken along the way.
fn permute(lanes: &mut [LongLanes; 25]) {
    let a = lanes;
    let mut e = *a;
    let mut c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    let mut c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    let mut c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    let mut c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    let mut c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    macro_rules! row {
        ($to:ident, $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr,
         $k0:literal $k1:literal $k2:literal $k3:literal $k4:literal) => {
            let (b0, b1, b2, b3, b4) = ($b0, $b1, $b2, $b3, $b4);
            let x = b0 ^ (!b1 & b2);
            $to[$k0] = x;
            c0 = c0 ^ x;
            let x = b1 ^ (!b2 & b3);
            $to[$k1] = x;
            c1 = c1 ^ x;
            let x = b2 ^ (!b3 & b4);
            $to[$k2] = x;
            c2 = c2 ^ x;
            let x = b3 ^ (!b4 & b0);
            $to[$k3] = x;
            c3 = c3 ^ x;
            let x = b4 ^ (!b0 & b1);
            $to[$k4] = x;
            c4 = c4 ^ x;
        };
    }
    macro_rules! round {
        ($from:ident, $to:ident, $constant:expr) => {
            let d0 = c4 ^ turn(c1, 1);
            let d1 = c0 ^ turn(c2, 1);
            let d2 = c1 ^ turn(c3, 1);
            let d3 = c2 ^ turn(c4, 1);
            let d4 = c3 ^ turn(c0, 1);
            let b0 = $from[0] ^ d0;
            let b1 = turn($from[6] ^ d1, 44);
            let b2 = turn($from[12] ^ d2, 43);
            let b3 = turn($from[18] ^ d3, 21);
            let b4 = turn($from[24] ^ d4, 14);
            c0 = b0 ^ (!b1 & b2) ^ LongLanes::splat($constant);
            $to[0] = c0;
            c1 = b1 ^ (!b2 & b3);
            $to[1] = c1;
            c2 = b2 ^ (!b3 & b4);
            $to[2] = c2;
            c3 = b3 ^ (!b4 & b0);
            $to[3] = c3;
            c4 = b4 ^ (!b0 & b1);
            $to[4] = c4;
            row!(
                $to,
                turn($from[3] ^ d3, 28),
                turn($from[9] ^ d4, 20),
                turn($from[10] ^ d0, 3),
                turn($from[16] ^ d1, 45),
                turn($from[22] ^ d2, 61),
                5 6 7 8 9
            );
            row!(
                $to,
                turn($from[1] ^ d1, 1),
                turn($from[7] ^ d2, 6),
                turn($from[13] ^ d3, 25),
                turn($from[19] ^ d4, 8),
                turn($from[20] ^ d0, 18),
                10 11 12 13 14
            );
            row!(
                $to,
                turn($from[4] ^ d4, 27),
                turn($from[5] ^ d0, 36),
                turn($from[11] ^ d1, 10),
                turn($from[17] ^ d2, 15),
                turn($from[23] ^ d3, 56),
                15 16 17 18 19
            );
            row!(
                $to,
                turn($from[2] ^ d2, 62),
                turn($from[8] ^ d3, 55),
                turn($from[14] ^ d4, 39),
                turn($from[15] ^ d0, 41),
                turn($from[21] ^ d1, 2),
                20 21 22 23 24
            );
        };
    }
    let mut i = 0;
    while i < 24 {
        round!(a, e, ROUND_CONSTANTS[i]);
        round!(e, a, ROUND_CONSTANTS[i + 1]);
        i += 2;
    }
}

/// The last word of a message with the first byte of its padding, from the fewer than eight
/// bytes that are left.
fn last_word(rest: &[u8]) -> u64 {
    let mut word = 0;
    let mut by = 0u32;
    for byte in rest {
        word |= (*byte as u64).wrapping_shl(by);
        by = by.wrapping_add(8);
    }
    word | 1u64.wrapping_shl(by)
}

/// The hashes of four messages.
fn hash_four<const N: usize>(messages: [&[u8; N]; 4]) -> [[u8; 32]; 4] {
    let mut state = [LongLanes::splat(0); 25];
    let mut w = 0;
    let [mut a, mut b, mut c, mut d]: [&[u8]; 4] =
        [messages[0], messages[1], messages[2], messages[3]];
    while let (Some((a0, a1)), Some((b0, b1)), Some((c0, c1)), Some((d0, d1))) = (
        a.split_first_chunk::<8>(),
        b.split_first_chunk::<8>(),
        c.split_first_chunk::<8>(),
        d.split_first_chunk::<8>(),
    ) {
        let words = [
            u64::from_le_bytes(*a0),
            u64::from_le_bytes(*b0),
            u64::from_le_bytes(*c0),
            u64::from_le_bytes(*d0),
        ];
        state[w] = state[w] ^ LongLanes::from_array(words);
        (a, b, c, d) = (a1, b1, c1, d1);
        w += 1;
        if w == WORDS {
            permute(&mut state);
            w = 0;
        }
    }
    let words = [last_word(a), last_word(b), last_word(c), last_word(d)];
    state[w] = state[w] ^ LongLanes::from_array(words);
    state[WORDS - 1] = state[WORDS - 1] ^ LongLanes::splat(1 << 63);
    permute(&mut state);
    let words = [
        state[0].to_array(),
        state[1].to_array(),
        state[2].to_array(),
        state[3].to_array(),
    ];
    let mut hashes = [[0; 32]; 4];
    let mut lane = 0;
    while lane < 4 {
        let hash = &mut hashes[lane];
        hash[..8].copy_from_slice(&words[0][lane].to_le_bytes());
        hash[8..16].copy_from_slice(&words[1][lane].to_le_bytes());
        hash[16..24].copy_from_slice(&words[2][lane].to_le_bytes());
        hash[24..].copy_from_slice(&words[3][lane].to_le_bytes());
        lane += 1;
    }
    hashes
}

/// Adds the hash of each message to `hashes`. All messages are of the same length.
pub fn keccak256_each<const N: usize>(messages: &[[u8; N]], hashes: &mut Vec<[u8; 32]>) {
    if FOUR_ARE_FASTER {
        side_by_side(messages, hashes);
        return;
    }
    for message in messages {
        hashes.push(keccak256(message));
    }
}

/// The same, always four at a time.
pub(crate) fn side_by_side<const N: usize>(messages: &[[u8; N]], hashes: &mut Vec<[u8; 32]>) {
    let mut rest = messages;
    while let Some(([a, b, c, d], after)) = rest.split_first_chunk::<4>() {
        hashes.extend_from_slice(&hash_four([a, b, c, d]));
        rest = after;
    }
    // Four take less time than two one after the other, also if some of them are the same.
    match rest {
        [] => {}
        [a] => hashes.push(keccak256(a)),
        [a, b] => {
            let [x, y, _, _] = hash_four([a, b, a, b]);
            hashes.extend_from_slice(&[x, y]);
        }
        [a, b, c, ..] => {
            let [x, y, z, _] = hash_four([a, b, c, a]);
            hashes.extend_from_slice(&[x, y, z]);
        }
    }
}
