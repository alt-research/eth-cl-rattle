// Keccak-256, the hash function of the execution layer, and SHAKE256. They and SHA3-256
// differ only in how a message is padded, and in how much they give.

/// How many bytes are mixed in at a time.
const RATE: usize = 136;

/// What breaks the symmetry between rounds.
const ROUND_CONSTANTS: [u64; 24] = [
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

/// By how much each lane turns, at `x + 5 * y`.
const TURNS: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn permute(lanes: &mut [u64; 25]) {
    let mut round = 0;
    while round < 24 {
        // Each lane takes in two whole columns.
        let mut columns = [0; 5];
        let mut x = 0;
        while x < 5 {
            columns[x] = lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20];
            x += 1;
        }
        let mut i = 0;
        while i < 25 {
            x = i % 5;
            lanes[i] ^= columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            i += 1;
        }
        // Lanes turn, and go to other places.
        let mut moved = [0; 25];
        i = 0;
        while i < 25 {
            let (x, y) = (i % 5, i / 5);
            moved[y + 5 * ((2 * x + 3 * y) % 5)] = lanes[i].rotate_left(TURNS[i]);
            i += 1;
        }
        // Each row is mixed, which is the only step that isn't linear.
        i = 0;
        while i < 25 {
            let (x, row) = (i % 5, i / 5 * 5);
            lanes[i] = moved[i] ^ (!moved[row + (x + 1) % 5] & moved[row + (x + 2) % 5]);
            i += 1;
        }
        lanes[0] ^= ROUND_CONSTANTS[round];
        round += 1;
    }
}

/// Mixes in up to `RATE` bytes.
fn absorb(lanes: &mut [u64; 25], block: &[u8]) {
    let mut i = 0;
    while i < block.len() && i < RATE {
        lanes[i / 8] ^= (block[i] as u64) << (8 * (i % 8));
        i += 1;
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    digest(data, 1)
}

/// The first bytes of what SHAKE256 gives, up to 136 of them.
pub fn shake256<const N: usize>(data: &[u8]) -> [u8; N] {
    digest(data, 0x1f)
}

/// `ending` is the first byte after the message.
fn digest<const N: usize>(data: &[u8], ending: u64) -> [u8; N] {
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
    permute(&mut lanes);
    let mut hash = [0; N];
    let mut i = 0;
    while i < N && i < RATE {
        hash[i] = (lanes[i / 8] >> (8 * (i % 8))) as u8;
        i += 1;
    }
    hash
}
