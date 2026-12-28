// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::keccak::{keccak256, shake256};
use crate::sha256::{Hasher, PADDING, schedule, sha256, sha256_pair};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn standard_messages() {
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let two_blocks = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    let million = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(hex(&sha256(b"")), empty);
    assert_eq!(hex(&sha256(b"abc")), abc);
    let text = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(hex(&sha256(text)), two_blocks);
    assert_eq!(hex(&sha256(&vec![b'a'; 1_000_000])), million);
}

#[test]
fn the_padding_is_a_schedule() {
    let mut block = [0; 16];
    block[0] = 0x80000000;
    block[15] = 512;
    assert_eq!(schedule(&block), PADDING);
}

#[test]
fn pairs_and_pieces_agree_with_the_whole() {
    let data: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
    let left: [u8; 32] = data[..32].try_into().unwrap();
    let right: [u8; 32] = data[32..64].try_into().unwrap();
    assert_eq!(sha256_pair(&left, &right), sha256(&data[..64]));
    for cut in 0..data.len() {
        let mut hasher = Hasher::new();
        hasher.update(&data[..cut]);
        hasher.update(&data[cut..]);
        assert_eq!(hasher.finish(), sha256(&data));
    }
}

#[test]
fn levels_are_hashed_like_single_pairs() {
    let mut nodes = Vec::new();
    for i in 0..75u32 {
        nodes.push(crate::sha256(&i.to_le_bytes()));
    }
    let spare = crate::sha256(b"spare");
    for count in [0, 1, 2, 15, 16, 17, 32, 33, 75] {
        let mut above = Vec::new();
        crate::sha256_level(&nodes[..count], &spare, &mut above);
        assert_eq!(above.len(), count.div_ceil(2));
        for (i, parent) in above.iter().enumerate() {
            let right = nodes[..count].get(2 * i + 1).unwrap_or(&spare);
            assert_eq!(*parent, crate::sha256_pair(&nodes[2 * i], right));
        }
    }
}

#[test]
fn blocks_are_hashed_like_short_messages() {
    let mut blocks = [[0u8; 64]; 8];
    let mut messages = Vec::new();
    for (lane, block) in blocks.iter_mut().enumerate() {
        let length = 6 * lane + 13;
        let message: Vec<u8> = (0..length).map(|i| (31 * i + 7 * lane) as u8).collect();
        block[..length].copy_from_slice(&message);
        block[length] = 0x80;
        block[56..].copy_from_slice(&(8 * length as u64).to_be_bytes());
        messages.push(message);
    }
    let hashes = crate::sha256_blocks(&blocks);
    for (hash, message) in hashes.iter().zip(&messages) {
        assert_eq!(*hash, crate::sha256(message));
    }
}

/// The test cases 1, 2 and 6 of RFC 4231: a short key, a short key with a
/// longer message, and a key longer than a block.
#[test]
fn hmac() {
    use crate::hmac_sha256;
    let cases: [(&[u8], &[u8], &str); 3] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ];
    for (key, message, expected) in cases {
        let mac = hmac_sha256(key, message);
        let mut text = String::new();
        for byte in mac {
            text.push_str(&format!("{byte:02x}"));
        }
        assert_eq!(text, expected);
    }
}

#[test]
fn shake_and_keccak() {
    // Made by Python's hashlib, for lengths around that of a block.
    let expected = [
        (
            0,
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200",
        ),
        (
            3,
            "43a0b197b976835b9874524272a43a8ecbf2891579772b66e9c32f767014a6d00b03c51dfb29e779",
        ),
        (
            135,
            "0213fc98352f009fafdf8ee1ea36391485a85aa6f6c07a5cd81266d21eb17f9af3e3a6aa4a5e0379",
        ),
        (
            136,
            "c00f43811e5b4a38e14e3c06d8a5ce34115a19cd604ce5bac6c3823b76046d5c6b149f173bef3089",
        ),
        (
            137,
            "3c983983487bcbe74feba53b35bb1e05812379cb4116d9761f78d2ce3177866edc88e750bfaf43bd",
        ),
        (
            300,
            "685d9873233fd4c7ce4bb15d7b947c9841f0e5cc18847a4ef07769ccb13022be75ab878b1c49a037",
        ),
    ];
    for (length, hash) in expected {
        let data: Vec<u8> = (0..length).map(|i: u32| (i * 7 + 3) as u8).collect();
        assert_eq!(hex(&shake256::<40>(&data)), hash, "{length}");
    }
    let empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
    assert_eq!(hex(&keccak256(b"")), empty);
}

#[test]
fn long_shake() {
    // Made by Python's hashlib: the last 40 bytes of 1600 and of 300.
    let data: Vec<u8> = (0..74).map(|i: u32| (i * 7 + 3) as u8).collect();
    let mut out = vec![0; 1600];
    crate::keccak::shake256_into(&data, &mut out);
    let last = "c23e7d77c257dab671ce210d1e34e7eecfe4aa9744c98b665c68a9d01eaf509e8c27b6a3d5e897dd";
    assert_eq!(hex(&out[1560..]), last);
    let mut out = vec![0; 300];
    crate::keccak::shake256_into(b"", &mut out);
    assert_eq!(
        hex(&out[260..]),
        "d313eacc890936c173cdcd0fab882c45755feb3aed96d477ff96390bf9a66d1368b208e21f7c10d0"
    );
    // The first bytes are those of the short one.
    assert_eq!(out[..40], shake256::<40>(b""));
}

/// The rounds of Keccak-f[1600] as the standard has them, step by step.
fn permute_by_the_book(lanes: &mut [u64; 25]) {
    const TURNS: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    for constant in crate::keccak::ROUND_CONSTANTS {
        let columns: Vec<u64> = (0..5)
            .map(|x| (0..5).fold(0, |all, y| all ^ lanes[x + 5 * y]))
            .collect();
        for i in 0..25 {
            let x = i % 5;
            lanes[i] ^= columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
        }
        let mut moved = [0; 25];
        for i in 0..25 {
            let (x, y) = (i % 5, i / 5);
            moved[y + 5 * ((2 * x + 3 * y) % 5)] = lanes[i].rotate_left(TURNS[i]);
        }
        for i in 0..25 {
            let (x, row) = (i % 5, i / 5 * 5);
            lanes[i] = moved[i] ^ (!moved[row + (x + 1) % 5] & moved[row + (x + 2) % 5]);
        }
        lanes[0] ^= constant;
    }
}

#[test]
fn the_rounds_are_the_standards() {
    let mut state = [0u64; 25];
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..50 {
        let mut expected = state;
        permute_by_the_book(&mut expected);
        crate::keccak::permute(&mut state);
        assert_eq!(state, expected);
        for i in 0..25 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state[i] ^= seed;
        }
    }
}

/// Numbers that look random, always the same ones.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 ^ self.0 >> 31
    }

    fn message<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }
}

/// Hashes up to nine messages of a length side by side, and compares each with the hash that it
/// has alone. In every other round, all messages but one are the same.
fn compare_sides<const N: usize>(numbers: &mut Numbers) {
    for count in 0..10 {
        for other in 0..count.max(1) {
            let same: [u8; N] = numbers.message();
            let mut messages: Vec<[u8; N]> = (0..count)
                .map(|_| {
                    if other % 2 == 0 {
                        numbers.message()
                    } else {
                        same
                    }
                })
                .collect();
            if let (Some(message), true) = (messages.get_mut(other), N > 0) {
                message[numbers.next() as usize % N] ^= 1 << (numbers.next() % 8);
            }
            // What is there already stays.
            let mut hashes = vec![[7; 32]];
            crate::wide_keccak::side_by_side(&messages, &mut hashes);
            let mut again = vec![[7; 32]];
            crate::keccak256_each(&messages, &mut again);
            assert_eq!(again, hashes);
            assert_eq!(hashes.len(), 1 + count);
            assert_eq!(hashes[0], [7; 32]);
            for (message, hash) in messages.iter().zip(&hashes[1..]) {
                assert_eq!(*hash, keccak256(message), "{N} bytes, {count} messages");
            }
        }
    }
}

#[test]
fn keccak_side_by_side_is_the_same_as_alone() {
    macro_rules! lengths {
        ($($length:literal)*) => {
            let mut numbers = Numbers(1);
            $(compare_sides::<$length>(&mut numbers);)*
        };
    }
    // All ends of a word, a block's last bytes, and the lengths that signatures have.
    lengths!(0 1 2 3 4 5 6 7 8 9 15 16 17 62 63 64 65 82 124 127 128 129 130 131 132 133 134 135);
    lengths!(136 137 138 143 144 145 271 272 273 407 408 409 1000 1360 1642);
}
