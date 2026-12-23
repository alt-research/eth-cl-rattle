// Keccak-256, the hash function of the execution layer, and SHAKE256. They and SHA3-256
// differ only in how a message is padded, and in how much they give.

/// How many bytes are mixed in at a time.
pub const RATE: usize = 136;

/// What breaks the symmetry between rounds.
pub(crate) const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// The 24 rounds. In each, a word takes in two whole columns, turns and goes to another place,
/// and then each row is mixed, which is the only step that isn't linear. The word at
/// `x + 5 y` goes to `y + 5 ((2 x + 3 y) mod 5)`. It is written out word by word, since that
/// is several times faster, and the tests have it as a loop.
pub fn permute(lanes: &mut [u64; 25]) {
    let a = lanes;
    let mut round = 0;
    while round < 24 {
        let c = [
            a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20],
            a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21],
            a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22],
            a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23],
            a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24],
        ];
        let d = [
            c[4] ^ turn(c[1], 1),
            c[0] ^ turn(c[2], 1),
            c[1] ^ turn(c[3], 1),
            c[2] ^ turn(c[4], 1),
            c[3] ^ turn(c[0], 1),
        ];
        let b0 = a[0] ^ d[0];
        let b1 = turn(a[6] ^ d[1], 44);
        let b2 = turn(a[12] ^ d[2], 43);
        let b3 = turn(a[18] ^ d[3], 21);
        let b4 = turn(a[24] ^ d[4], 14);
        let b5 = turn(a[3] ^ d[3], 28);
        let b6 = turn(a[9] ^ d[4], 20);
        let b7 = turn(a[10] ^ d[0], 3);
        let b8 = turn(a[16] ^ d[1], 45);
        let b9 = turn(a[22] ^ d[2], 61);
        let b10 = turn(a[1] ^ d[1], 1);
        let b11 = turn(a[7] ^ d[2], 6);
        let b12 = turn(a[13] ^ d[3], 25);
        let b13 = turn(a[19] ^ d[4], 8);
        let b14 = turn(a[20] ^ d[0], 18);
        let b15 = turn(a[4] ^ d[4], 27);
        let b16 = turn(a[5] ^ d[0], 36);
        let b17 = turn(a[11] ^ d[1], 10);
        let b18 = turn(a[17] ^ d[2], 15);
        let b19 = turn(a[23] ^ d[3], 56);
        let b20 = turn(a[2] ^ d[2], 62);
        let b21 = turn(a[8] ^ d[3], 55);
        let b22 = turn(a[14] ^ d[4], 39);
        let b23 = turn(a[15] ^ d[0], 41);
        let b24 = turn(a[21] ^ d[1], 2);
        a[0] = b0 ^ (!b1 & b2);
        a[1] = b1 ^ (!b2 & b3);
        a[2] = b2 ^ (!b3 & b4);
        a[3] = b3 ^ (!b4 & b0);
        a[4] = b4 ^ (!b0 & b1);
        a[5] = b5 ^ (!b6 & b7);
        a[6] = b6 ^ (!b7 & b8);
        a[7] = b7 ^ (!b8 & b9);
        a[8] = b8 ^ (!b9 & b5);
        a[9] = b9 ^ (!b5 & b6);
        a[10] = b10 ^ (!b11 & b12);
        a[11] = b11 ^ (!b12 & b13);
        a[12] = b12 ^ (!b13 & b14);
        a[13] = b13 ^ (!b14 & b10);
        a[14] = b14 ^ (!b10 & b11);
        a[15] = b15 ^ (!b16 & b17);
        a[16] = b16 ^ (!b17 & b18);
        a[17] = b17 ^ (!b18 & b19);
        a[18] = b18 ^ (!b19 & b15);
        a[19] = b19 ^ (!b15 & b16);
        a[20] = b20 ^ (!b21 & b22);
        a[21] = b21 ^ (!b22 & b23);
        a[22] = b22 ^ (!b23 & b24);
        a[23] = b23 ^ (!b24 & b20);
        a[24] = b24 ^ (!b20 & b21);
        a[0] ^= ROUND_CONSTANTS[round];
        round += 1;
    }
}

/// Turns a word left by 1 to 63 bits.
fn turn(x: u64, by: u32) -> u64 {
    x.rotate_left(by)
}

/// Mixes in up to `RATE` bytes, a word at a time.
fn absorb(lanes: &mut [u64; 25], block: &[u8]) {
    let mut rest = block;
    let mut w = 0;
    while let Some((word, after)) = rest.split_first_chunk::<8>() {
        if w == RATE / 8 {
            return;
        }
        lanes[w] ^= u64::from_le_bytes(*word);
        rest = after;
        w += 1;
    }
    let mut k = 0;
    while k < rest.len() && w < RATE / 8 {
        lanes[w] ^= (rest[k] as u64) << (8 * k);
        k += 1;
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    digest(data, 1)
}

/// The first bytes of what SHAKE256 gives, up to 136 of them.
pub fn shake256<const N: usize>(data: &[u8]) -> [u8; N] {
    digest(data, 0x1f)
}

/// What SHAKE256 gives, as many bytes as `out` holds.
pub fn shake256_into(data: &[u8], out: &mut [u8]) {
    let mut lanes = padded(data, 0x1f);
    let mut rest = out;
    while !rest.is_empty() {
        permute(&mut lanes);
        let count = rest.len().min(RATE);
        let (now, later) = rest.split_at_mut(count);
        squeeze(&lanes, now);
        rest = later;
    }
}

/// The state with all of a message in it but its last block, and that block with its padding,
/// which is then still to be permuted. `ending` is the first byte after the message.
pub fn padded(data: &[u8], ending: u64) -> [u64; 25] {
    let mut lanes = [0; 25];
    let mut rest = data;
    while rest.len() >= RATE {
        absorb(&mut lanes, &rest[..RATE]);
        permute(&mut lanes);
        rest = &rest[RATE..];
    }
    absorb(&mut lanes, rest);
    let end = rest.len();
    lanes[end / 8] ^= ending << (8 * (end % 8));
    lanes[RATE / 8 - 1] ^= 1 << 63;
    lanes
}

/// The first bytes of a state, as many as `out` holds, up to `RATE`.
fn squeeze(lanes: &[u64; 25], out: &mut [u8]) {
    let mut w = 0;
    let mut rest = out;
    while w < RATE / 8 && !rest.is_empty() {
        let bytes = lanes[w].to_le_bytes();
        let count = rest.len().min(8);
        let (now, later) = rest.split_at_mut(count);
        now.copy_from_slice(&bytes[..count]);
        rest = later;
        w += 1;
    }
}

/// `ending` is the first byte after the message.
fn digest<const N: usize>(data: &[u8], ending: u64) -> [u8; N] {
    let mut lanes = padded(data, ending);
    permute(&mut lanes);
    let mut hash = [0; N];
    squeeze(&lanes, &mut hash);
    hash
}
