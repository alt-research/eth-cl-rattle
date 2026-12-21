// AES with keys of 128 bits (FIPS 197) in counter mode (NIST SP 800-38A).
//
// A keystore has two blocks at most, so this is written to be short and not
// fast. It computes the S-box, since looking it up in a table would tell others
// on the same machine about the key through their caches.

const BLOCK: usize = 16;
const ROUNDS: usize = 10;

type Block = [u8; BLOCK];

/// The product of two polynomials modulo `x^8 + x^4 + x^3 + x + 1`.
fn times(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut product = 0;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        a = a << 1 ^ 0x1b & 0u8.wrapping_sub(a >> 7);
        b >>= 1;
    }
    product
}

/// The S-box: the inverse, which is the power of 254, and an affine map.
pub(crate) fn substitute(x: u8) -> u8 {
    let mut power = x;
    let mut inverse = 1;
    for _ in 0..7 {
        power = times(power, power);
        inverse = times(inverse, power);
    }
    let turned = inverse.rotate_left(1)
        ^ inverse.rotate_left(2)
        ^ inverse.rotate_left(3)
        ^ inverse.rotate_left(4);
    inverse ^ turned ^ 0x63
}

/// The keys of all rounds, and the one before them.
fn round_keys(key: &Block) -> [Block; ROUNDS + 1] {
    let mut keys = [*key; ROUNDS + 1];
    let mut last = *key;
    let mut constant = 1;
    for round in 1..ROUNDS + 1 {
        let mut next = last;
        next[0] ^= substitute(last[13]) ^ constant;
        next[1] ^= substitute(last[14]);
        next[2] ^= substitute(last[15]);
        next[3] ^= substitute(last[12]);
        for i in 4..BLOCK {
            next[i] ^= next[i - 4];
        }
        keys[round] = next;
        last = next;
        constant = times(constant, 2);
    }
    keys
}

fn add(block: &mut Block, other: &Block) {
    for i in 0..BLOCK {
        block[i] ^= other[i];
    }
}

/// Puts each byte through the S-box, and turns row `r` by `r` columns.
fn substitute_and_shift(block: &Block) -> Block {
    let mut out = [0; BLOCK];
    for i in 0..BLOCK {
        out[i] = substitute(block[(i + 4 * (i % 4)) % BLOCK]);
    }
    out
}

fn mix_columns(block: &Block) -> Block {
    let mut out = [0; BLOCK];
    for i in 0..BLOCK {
        let column = i - i % 4;
        let a = block[i];
        let b = block[column + (i + 1) % 4];
        let c = block[column + (i + 2) % 4];
        let d = block[column + (i + 3) % 4];
        out[i] = times(a, 2) ^ times(b, 3) ^ c ^ d;
    }
    out
}

fn encrypt_with(keys: &[Block; ROUNDS + 1], block: &Block) -> Block {
    let mut state = *block;
    add(&mut state, &keys[0]);
    for round in 1..ROUNDS + 1 {
        state = substitute_and_shift(&state);
        if round < ROUNDS {
            state = mix_columns(&state);
        }
        add(&mut state, &keys[round]);
    }
    state
}

/// Encrypts or decrypts `data`, which is the same. All 128 bits of the counter
/// count, starting at `start`.
pub fn aes128_ctr(key: &Block, start: &Block, data: &[u8]) -> Vec<u8> {
    let keys = round_keys(key);
    let mut counter = u128::from_be_bytes(*start);
    let mut out = Vec::with_capacity(data.len());
    for part in data.chunks(BLOCK) {
        let mask = encrypt_with(&keys, &counter.to_be_bytes());
        for (byte, other) in part.iter().zip(&mask) {
            out.push(*byte ^ *other);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

#[cfg(test)]
pub(crate) fn encrypt(key: &Block, block: &Block) -> Block {
    encrypt_with(&round_keys(key), block)
}
